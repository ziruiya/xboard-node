package log3

import (
	"bytes"
	"container/heap"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ziruiya/xboard-node/internal/nlog"
)

const (
	Retention             = 72 * time.Hour
	Capacity              = 128 << 20
	TopK                  = 512
	PinTTL                = 6 * time.Hour
	MemoryBudget          = 8 << 20
	overflowReserve       = MemoryBudget / 4
	rowMemoryCost         = 512
	FlushWorkspaceReserve = 1 << 20
	foldedHashSize        = 16
	foldedLogLimit        = 1_000_000
	// Folded hash counting uses a fixed 1 MiB sorting buffer, independent of log length.
	foldedHashBufferSize = 1 << 20
)

var (
	ErrRingFull           = errors.New("ring log is full")
	ErrFoldedLogTruncated = errors.New("folded-key ring log reached its entry limit")
)

const pinStateFilename = ".pins.enc"

// maxRecordFileSize bounds the files ReadSlice and CoverageHours
// will load as ring records (NU-6 M-3456). A record is one JSON row
// plus its AEAD frame — orders of magnitude below this cap — so an
// oversized record-named file is corruption or a planted file, not
// evidence.
const maxRecordFileSize = 1 << 20

// syncDirPath flushes a directory entry change (create/rename) to
// disk; several persistence paths renamed files into place without
// it, so a crash could lose the newest state (NU-6 M-3449 family).
func syncDirPath(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// isRecordName reports whether a directory entry name has the ring
// record shape "%020d-%08d-%08d-%08d.bin". Non-record files in the
// ring directory (pin state, folded logs, sidecars, temp files)
// follow other names and must not be fed to record parsers.
func isRecordName(name string) bool {
	if !strings.HasSuffix(name, ".bin") {
		return false
	}
	part, _, ok := strings.Cut(name, "-")
	if !ok {
		return false
	}
	_, err := strconv.ParseInt(part, 10, 64)
	return err == nil
}

type RingStats struct {
	Bytes   int64
	Dropped uint64
}

type Row struct {
	WindowStartUTC  string `json:"window_start_utc"`
	NodeID          int    `json:"node_id"`
	UserID          int    `json:"user_id"`
	AgentGeneration int    `json:"agent_generation"`
	EntryMappingID  int    `json:"entry_mapping_id,omitempty"`
	EntryMappingVer int    `json:"entry_mapping_version,omitempty"`
	DestDomain      string `json:"dest_domain"`
	DestIP          string `json:"dest_ip"`
	DestPort        int    `json:"dest_port"`
	FactSource      string `json:"fact_source"`
	Sessions        int64  `json:"sessions"`
	Established     int64  `json:"established"`
	DialFail        int64  `json:"dial_fail"`
	BytesUp         int64  `json:"bytes_up"`
	BytesDown       int64  `json:"bytes_down"`
	EvidenceQuality int    `json:"evidence_quality"`
	Overflow        bool   `json:"overflow"`
	OmittedCount    int64  `json:"omitted_count"`
	Category        string `json:"category"`
	// FirstOff/LastOff are the offsets in seconds from WindowStartUTC
	// of the first and last observations folded into this row. They
	// power the BrowseLog minute-level display (design SS5.1) and are
	// deliberately excluded from the frozen canonical row JSON: they
	// persist in the browse offsets sidecar (browseoffsets.go).
	FirstOff int `json:"-"`
	LastOff  int `json:"-"`
}

type Observation struct {
	Window          time.Time
	NodeID          int
	UserID          int
	AgentGeneration int
	EntryMappingID  int
	EntryMappingVer int
	DestDomain      string
	DestIP          string
	DestPort        int
	FactSource      string
	ResolvedIPs     []string
	BytesUp         int64
	BytesDown       int64
	Sessions        int64
	Established     int64
	DialFail        int64
	EvidenceQuality int
}

func HourStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, time.UTC)
}

func validFact(s string) bool {
	switch s {
	case "requested_domain", "requested_ip", "resolved_ip", "sni_observed", "dns_query":
		return true
	default:
		return false
	}
}

func DeriveKey(machineID int, token string) ([32]byte, error) {
	var key [32]byte
	if token == "" {
		// An empty token silently derived the same well-known key
		// for every unconfigured node (NU-6 M-3455); refuse it so a
		// missing credential is a startup error, not a shared key.
		return key, fmt.Errorf("log3 machine token must not be empty")
	}
	k, err := hkdf.Key(sha256.New, []byte(token), []byte(strconv.Itoa(machineID)), "log3-ring-v1", 32)
	if err != nil {
		return key, err
	}
	copy(key[:], k)
	return key, nil
}

func Encrypt(key [32]byte, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func Decrypt(key [32]byte, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < gcm.NonceSize() {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, data := ciphertext[:gcm.NonceSize()], ciphertext[gcm.NonceSize():]
	return gcm.Open(nil, nonce, data, nil)
}

type frame struct {
	Row Row `json:"row"`
}

type Ring struct {
	mu               sync.Mutex
	dir              string
	key              [32]byte
	pins             map[string]time.Time
	pinSpecs         map[string]*pinSpec
	disabled         bool
	appendCount      uint64
	currentBytes     int64
	dropped          uint64
	accountingReady  bool
	pinStateUpdating bool
	activeRunFiles   map[string]struct{}
	removeFile       func(string) error
	renameFile       func(string, string) error
	foldedLogLimit   int64
}

type pinSpec struct {
	commandID  string
	userSetKey string
	start      time.Time
	end        time.Time
	users      map[int]bool
	until      time.Time
	payload    []byte
}

type persistedPin struct {
	Key        string    `json:"key"`
	CommandID  string    `json:"command_id"`
	UserSetKey string    `json:"user_set_key,omitempty"`
	UserIDs    []int     `json:"user_ids"`
	Start      time.Time `json:"window_start"`
	End        time.Time `json:"window_end"`
	Until      time.Time `json:"until"`
	Payload    []byte    `json:"payload,omitempty"`
}

type persistedPins struct {
	Pins []persistedPin `json:"pins"`
}

func NewRing(dir string, machineID int, token string) (*Ring, error) {
	key, err := DeriveKey(machineID, token)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	// The ring directory is the evidence store boundary (NU-6
	// M-3519): refuse a symlinked directory (the store would
	// silently live wherever the link points) and tighten an
	// existing directory that is group/other-accessible back to
	// the 0700 the store was designed for.
	if info, err := os.Lstat(dir); err != nil {
		return nil, err
	} else {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("ring log directory %q is a symlink", dir)
		}
		if info.Mode().Perm()&0o077 != 0 {
			if err := os.Chmod(dir, 0o700); err != nil {
				return nil, fmt.Errorf("tighten ring log directory permissions: %w", err)
			}
		}
	}
	migrateLegacyStateFile(dir, ".spill.log", ".folded-spill.log")
	r := &Ring{
		dir: dir, key: key, pins: make(map[string]time.Time), pinSpecs: make(map[string]*pinSpec),
		activeRunFiles: make(map[string]struct{}), foldedLogLimit: foldedLogLimit,
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			// A file that cannot even be stated must not be
			// silently excluded from capacity accounting
			// (NU-6 M-3534): the ring would under-report its
			// bytes and over-admit writes.
			return nil, fmt.Errorf("stat ring log file %q: %w", entry.Name(), err)
		}
		if info.Mode().IsRegular() {
			r.currentBytes += info.Size()
		}
	}
	r.accountingReady = true
	if err := r.loadPinsLocked(time.Now().UTC()); err != nil {
		return nil, err
	}
	return r, nil
}

func DisabledRing() *Ring {
	return &Ring{disabled: true, pins: make(map[string]time.Time), pinSpecs: make(map[string]*pinSpec)}
}

func (r *Ring) Dir() string { return r.dir }

func (r *Ring) remove(path string) error {
	if r.removeFile != nil {
		return r.removeFile(path)
	}
	return os.Remove(path)
}

func (r *Ring) rename(oldPath, newPath string) error {
	if r.renameFile != nil {
		return r.renameFile(oldPath, newPath)
	}
	return os.Rename(oldPath, newPath)
}

func (r *Ring) Append(row Row) error {
	if r.disabled {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// Append is the ring's write gate (NU-6 M-3536): a row whose
	// window does not parse would be filed under hour 0 and poison
	// every window computation downstream, and a negative user id
	// is never a real attribution.
	if _, err := time.Parse(time.RFC3339, row.WindowStartUTC); err != nil {
		return fmt.Errorf("ring record window_start_utc %q does not parse: %w", row.WindowStartUTC, err)
	}
	if row.UserID < 0 {
		return fmt.Errorf("ring record has negative user_id %d", row.UserID)
	}
	row.Category = ""
	b, err := json.Marshal(row)
	if err != nil {
		return err
	}
	ciphertext, err := Encrypt(r.key, b)
	if err != nil {
		return err
	}
	// The record name must be unique (NU-6 M-3447/M-3471): it used
	// to be derived from a single UnixNano reading, so two appends
	// in the same nanosecond (or a stepped clock) produced the
	// same name, the rename overwrote the earlier record, and
	// currentBytes was credited for both files.
	name := ""
	nano := time.Now().UnixNano()
	for attempt := int64(0); attempt < 1000; attempt++ {
		candidate := fmt.Sprintf("%020d-%08d-%08d-%08d.bin", hourUnix(row.WindowStartUTC), row.NodeID, row.UserID, nano+attempt)
		if _, err := os.Stat(filepath.Join(r.dir, candidate)); errors.Is(err, os.ErrNotExist) {
			name = candidate
			break
		} else if err != nil {
			return err
		}
	}
	if name == "" {
		return fmt.Errorf("could not allocate a unique ring record name")
	}
	recordSize := int64(len(ciphertext))
	if (r.appendCount+1)%4096 == 0 {
		if err := r.evictLocked(time.Now().UTC()); err != nil {
			return err
		}
	}
	if err := r.admitWriteLocked(recordSize); err != nil {
		if errors.Is(err, ErrRingFull) {
			r.dropped++
		}
		return err
	}
	tmp, err := os.CreateTemp(r.dir, ".append-*.tmp")
	if err != nil {
		// I/O failures after admission count as dropped too
		// (NU-6 M-3451, second half): Dropped used to cover only
		// ErrRingFull refusals.
		r.dropped++
		return err
	}
	tmpName := tmp.Name()
	removeTemp := true
	fail := func(cause error) error {
		r.dropped++
		var cleanupErr error
		if tmp != nil {
			cleanupErr = errors.Join(cleanupErr, tmp.Close())
			tmp = nil
		}
		if removeTemp {
			if err := r.remove(tmpName); err != nil && !errors.Is(err, os.ErrNotExist) {
				cleanupErr = errors.Join(cleanupErr, err)
				if info, statErr := os.Stat(tmpName); statErr == nil && info.Mode().IsRegular() {
					r.currentBytes += info.Size()
				} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
					cleanupErr = errors.Join(cleanupErr, statErr)
				}
			}
			removeTemp = false
		}
		return errors.Join(cause, cleanupErr)
	}
	if err := tmp.Chmod(0600); err != nil {
		return fail(err)
	}
	n, err := tmp.Write(ciphertext)
	if err != nil {
		return fail(err)
	}
	if n != len(ciphertext) {
		return fail(io.ErrShortWrite)
	}
	info, err := tmp.Stat()
	if err != nil {
		return fail(err)
	}
	actualSize := info.Size()
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		tmp = nil
		return fail(err)
	}
	tmp = nil
	if err := r.rename(tmpName, filepath.Join(r.dir, name)); err != nil {
		return fail(err)
	}
	removeTemp = false
	// Flush the directory entry for the renamed record (NU-6
	// M-3449/M-3482). The record itself is already written and
	// synced, so a sync failure here is logged, not returned:
	// reporting the append as failed would make the caller retry
	// and duplicate the record under a second name.
	if err := syncDirPath(r.dir); err != nil {
		nlog.Core().Warn("ring log directory sync after append failed", "error", err.Error())
	}
	r.currentBytes += actualSize
	r.appendCount++
	return nil
}

func (r *Ring) admitWriteLocked(size int64) error {
	if size < 0 {
		return fmt.Errorf("negative ring write size")
	}
	if r.currentBytes+size > Capacity {
		if err := r.evictForAppendLocked(time.Now().UTC(), size); err != nil {
			return err
		}
		if r.currentBytes+size > Capacity {
			return ErrRingFull
		}
	}
	return nil
}

func canonicalHash16(v interface{}) [foldedHashSize]byte {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	var out [foldedHashSize]byte
	copy(out[:], sum[:foldedHashSize])
	return out
}

func foldedLogName(g groupKey) string {
	if g.spill {
		return ".spill.log"
	}
	sum := canonicalHash16(g)
	return ".folded-" + hex.EncodeToString(sum[:]) + ".log"
}

func (r *Ring) appendFoldedHash(g groupKey, hash [foldedHashSize]byte) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	path := filepath.Join(r.dir, foldedLogName(g))
	info, err := os.Stat(path)
	size := int64(0)
	if err == nil {
		if !info.Mode().IsRegular() {
			// Refuse to append through a symlink or device
			// planted at the log path (NU-6 M-3456).
			return false, fmt.Errorf("folded-key log is not a regular file")
		}
		size = info.Size()
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if size%foldedHashSize != 0 {
		return false, fmt.Errorf("folded-key log has invalid size %d", size)
	}
	limit := r.foldedLogLimit
	if limit <= 0 {
		limit = foldedLogLimit
	}
	if size/foldedHashSize >= limit {
		return false, ErrFoldedLogTruncated
	}
	if err := r.admitWriteLocked(foldedHashSize); err != nil {
		return false, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return false, err
	}
	n, writeErr := f.Write(hash[:])
	// Sync before Close (NU-6 M-3459): without it a crash after a
	// successful return could lose the hash while the aggregator
	// already counted the key as persisted.
	var syncErr error
	if writeErr == nil && n == len(hash) {
		syncErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || n != len(hash) {
		// F-N-17-15: a partial append leaves the file at a size that is
		// not a multiple of foldedHashSize, which makes every later
		// call fail the size check at the top of this function. Roll
		// the file back to its pre-append size so the log stays valid.
		_ = os.Truncate(path, size)
	}
	if n > 0 {
		if info, statErr := os.Stat(path); statErr == nil && info.Mode().IsRegular() {
			r.currentBytes += info.Size() - size
		}
	}
	if writeErr != nil || syncErr != nil || n != len(hash) || closeErr != nil {
		return false, errors.Join(writeErr, syncErr, closeErr, func() error {
			if n != len(hash) {
				return io.ErrShortWrite
			}
			return nil
		}())
	}
	return true, nil
}

func (r *Ring) foldedLogSize(g groupKey) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	info, err := os.Stat(filepath.Join(r.dir, foldedLogName(g)))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() {
		return 0, fmt.Errorf("folded-key log is not a regular file")
	}
	return info.Size(), nil
}

type hashBufferSorter []byte

func (s hashBufferSorter) Len() int { return len(s) / foldedHashSize }

func (s hashBufferSorter) Less(i, j int) bool {
	i *= foldedHashSize
	j *= foldedHashSize
	return bytes.Compare(s[i:i+foldedHashSize], s[j:j+foldedHashSize]) < 0
}

func (s hashBufferSorter) Swap(i, j int) {
	i *= foldedHashSize
	j *= foldedHashSize
	var tmp [foldedHashSize]byte
	copy(tmp[:], s[i:i+foldedHashSize])
	copy(s[i:i+foldedHashSize], s[j:j+foldedHashSize])
	copy(s[j:j+foldedHashSize], tmp[:])
}

type hashRunHead struct {
	hash [foldedHashSize]byte
	file *os.File
}

type hashRunHeap []hashRunHead

func (h hashRunHeap) Len() int           { return len(h) }
func (h hashRunHeap) Less(i, j int) bool { return bytes.Compare(h[i].hash[:], h[j].hash[:]) < 0 }
func (h hashRunHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *hashRunHeap) Push(v interface{}) {
	*h = append(*h, v.(hashRunHead))
}
func (h *hashRunHeap) Pop() interface{} {
	old := *h
	last := old[len(old)-1]
	*h = old[:len(old)-1]
	return last
}

func (r *Ring) readFoldedHashes(g groupKey, size int64, extra [][foldedHashSize]byte) (distinct int64, retErr error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if size < 0 || size%foldedHashSize != 0 {
		return 0, fmt.Errorf("folded-key log has invalid size %d", size)
	}
	limit := r.foldedLogLimit
	if limit <= 0 {
		limit = foldedLogLimit
	}
	if size/foldedHashSize > limit {
		return 0, fmt.Errorf("folded-key log contains more than %d entries", limit)
	}
	if size == 0 && len(extra) == 0 {
		return 0, nil
	}
	f, err := os.Open(filepath.Join(r.dir, foldedLogName(g)))
	if err != nil && !(size == 0 && errors.Is(err, os.ErrNotExist)) {
		return 0, err
	}
	if f != nil {
		defer func() { retErr = errors.Join(retErr, f.Close()) }()
	}
	if f != nil {
		info, statErr := f.Stat()
		if statErr != nil {
			return 0, statErr
		}
		if info.Size() < size {
			return 0, io.ErrUnexpectedEOF
		}
	}

	runs := make([]string, 0, 20)
	defer func() {
		for _, path := range runs {
			retErr = errors.Join(retErr, r.removeCountRunLocked(path))
		}
	}()
	buffer := make([]byte, foldedHashBufferSize)
	writeRun := func(data []byte) error {
		if len(data) == 0 {
			return nil
		}
		sort.Sort(hashBufferSorter(data))
		uniqueBytes := foldedHashSize
		for read := foldedHashSize; read < len(data); read += foldedHashSize {
			if !bytes.Equal(data[uniqueBytes-foldedHashSize:uniqueBytes], data[read:read+foldedHashSize]) {
				copy(data[uniqueBytes:uniqueBytes+foldedHashSize], data[read:read+foldedHashSize])
				uniqueBytes += foldedHashSize
			}
		}
		data = data[:uniqueBytes]
		if err := r.admitWriteLocked(int64(len(data))); err != nil {
			return err
		}
		run, err := os.CreateTemp(r.dir, ".folded-run-*.tmp")
		if err != nil {
			return err
		}
		path := run.Name()
		if err := run.Chmod(0600); err != nil {
			_ = run.Close()
			if rmErr := os.Remove(path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				// The temp file could not be removed (NU-6
				// M-3461): register it as an active run file
				// and charge its bytes so the residue stays
				// inside capacity accounting and eviction
				// protection instead of becoming invisible.
				if info, statErr := os.Stat(path); statErr == nil && info.Mode().IsRegular() {
					r.activeRunFiles[filepath.Base(path)] = struct{}{}
					r.currentBytes += info.Size()
				}
			}
			return err
		}
		r.activeRunFiles[filepath.Base(path)] = struct{}{}
		r.currentBytes += int64(len(data))
		n, writeErr := run.Write(data)
		closeErr := run.Close()
		if writeErr != nil || n != len(data) || closeErr != nil {
			retErr := errors.Join(writeErr, closeErr)
			if n != len(data) {
				retErr = errors.Join(retErr, io.ErrShortWrite)
			}
			if info, statErr := os.Stat(path); statErr == nil {
				r.currentBytes += info.Size() - int64(len(data))
			} else if !errors.Is(statErr, os.ErrNotExist) {
				retErr = errors.Join(retErr, statErr)
			}
			retErr = errors.Join(retErr, r.removeCountRunLocked(path))
			return retErr
		}
		runs = append(runs, path)
		return nil
	}
	readEntries := func(reader io.Reader, entries int64) error {
		for entries > 0 {
			chunkEntries := int64(len(buffer) / foldedHashSize)
			if entries < chunkEntries {
				chunkEntries = entries
			}
			chunkBytes := int(chunkEntries * foldedHashSize)
			if _, err := io.ReadFull(reader, buffer[:chunkBytes]); err != nil {
				return err
			}
			if err := writeRun(buffer[:chunkBytes]); err != nil {
				return err
			}
			entries -= chunkEntries
		}
		return nil
	}
	if size > 0 {
		if err := readEntries(f, size/foldedHashSize); err != nil {
			return 0, err
		}
	}
	if err := readEntries(extraHashReader(extra), int64(len(extra))); err != nil {
		return 0, err
	}

	if len(runs) == 0 {
		return 0, nil
	}
	heads := make(hashRunHeap, 0, len(runs))
	files := make([]*os.File, 0, len(runs))
	defer func() {
		for _, file := range files {
			retErr = errors.Join(retErr, file.Close())
		}
	}()
	for _, path := range runs {
		run, err := os.Open(path)
		if err != nil {
			return 0, err
		}
		files = append(files, run)
		var head hashRunHead
		head.file = run
		if _, err := io.ReadFull(run, head.hash[:]); err != nil {
			return 0, err
		}
		heap.Push(&heads, head)
	}
	var previous [foldedHashSize]byte
	havePrevious := false
	for heads.Len() > 0 {
		head := heap.Pop(&heads).(hashRunHead)
		if !havePrevious || head.hash != previous {
			distinct++
			previous = head.hash
			havePrevious = true
		}
		if _, err := io.ReadFull(head.file, head.hash[:]); err == nil {
			heap.Push(&heads, head)
		} else if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, err
		} else if !errors.Is(err, io.EOF) {
			return 0, err
		}
	}
	return distinct, nil
}

type foldedHashSliceReader struct {
	hashes  [][foldedHashSize]byte
	offset  int
	byteOff int
}

func extraHashReader(hashes [][foldedHashSize]byte) io.Reader {
	return &foldedHashSliceReader{hashes: hashes}
}

// Read honours the io.Reader contract for any buffer size (NU-6
// M-3463): the previous implementation returned (0, nil) whenever
// the caller's buffer held less than one full hash, which makes
// io.ReadFull spin forever. Partial hashes are served across calls
// via byteOff.
func (r *foldedHashSliceReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.offset >= len(r.hashes) {
		return 0, io.EOF
	}
	n := 0
	for n < len(p) && r.offset < len(r.hashes) {
		m := copy(p[n:], r.hashes[r.offset][r.byteOff:])
		n += m
		r.byteOff += m
		if r.byteOff == foldedHashSize {
			r.offset++
			r.byteOff = 0
		}
	}
	return n, nil
}

func (r *Ring) removeCountRunLocked(path string) error {
	// Stat and remove BEFORE dropping the active-run mark (NU-6
	// M-3465): the mark used to be deleted first, so a failed
	// remove left the file on disk with neither eviction
	// protection nor a byte charge correction in the right order.
	info, statErr := os.Stat(path)
	if errors.Is(statErr, os.ErrNotExist) {
		delete(r.activeRunFiles, filepath.Base(path))
		return nil
	}
	if statErr != nil {
		return statErr
	}
	if err := r.remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	delete(r.activeRunFiles, filepath.Base(path))
	r.currentBytes -= info.Size()
	return nil
}

func (r *Ring) consumeFoldedLog(g groupKey, consumed int64) error {
	if consumed <= 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	path := filepath.Join(r.dir, foldedLogName(g))
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("folded-key log is not a regular file")
	}
	oldSize := info.Size()
	if consumed >= oldSize {
		if err := r.remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		r.currentBytes -= oldSize
		return nil
	}
	// Partial consumption replaces the log with its unconsumed tail
	// via a temp file + rename (NU-6 M-3470). The previous in-place
	// shift rewrote the head of the file before truncating, so a
	// crash mid-shift left a corrupted log that was neither the old
	// nor the new content; the rename swap is atomic, and any
	// failure before it leaves the original log untouched.
	src, err := os.Open(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(r.dir, ".folded-consume-*.tmp")
	if err != nil {
		_ = src.Close()
		return err
	}
	tmpName := tmp.Name()
	fail := func(cause error) error {
		_ = tmp.Close()
		_ = src.Close()
		_ = os.Remove(tmpName)
		return cause
	}
	buf := make([]byte, 32*1024)
	for readOffset := consumed; readOffset < oldSize; {
		n, readErr := src.ReadAt(buf, readOffset)
		if n > 0 {
			if _, err := tmp.Write(buf[:n]); err != nil {
				return fail(err)
			}
			readOffset += int64(n)
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				return fail(readErr)
			}
			break
		}
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = src.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := src.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := r.rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	r.currentBytes += (oldSize - consumed) - oldSize
	if err := syncDirPath(r.dir); err != nil {
		return err
	}
	return nil
}

func hourUnix(s string) int64 {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return 0
	}
	return t.Unix()
}

func (r *Ring) evictLocked(now time.Time) error {
	return r.evictForAppendLocked(now, 0)
}

func (r *Ring) evictForAppendLocked(now time.Time, needed int64) error {
	if r.disabled {
		return nil
	}
	expiredPins, expiredSpecs := r.removeExpiredPinsLocked(now)
	restoreExpired := func() {
		for key, until := range expiredPins {
			r.pins[key] = until
			r.pinSpecs[key] = expiredSpecs[key]
		}
	}
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		restoreExpired()
		return err
	}
	type item struct {
		name string
		mod  time.Time
		size int64
	}
	items := make([]item, 0, len(entries))
	var scannedBytes int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		st, err := e.Info()
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		scannedBytes += st.Size()
		items = append(items, item{name: e.Name(), mod: st.ModTime(), size: st.Size()})
	}
	r.currentBytes = scannedBytes
	// Persist the pin state BEFORE any file is deleted (NU-6
	// M-3472): the expired pins are already out of the in-memory
	// maps, and the previous order deleted files first and saved
	// afterwards, so a save failure "restored" pins whose records
	// were already gone. Saving first makes the restore exact:
	// when the save fails, nothing has been deleted yet.
	if len(expiredPins) > 0 {
		if err := r.savePinsLocked(); err != nil {
			restoreExpired()
			return err
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].mod.Before(items[j].mod) })
	var removeErr error
	for _, it := range items {
		mtimeExpired := now.Sub(it.mod) >= Retention
		remove := mtimeExpired
		windowExpired := false
		var row *Row
		if isRecordName(it.name) {
			// Only record files are read and decrypted, and
			// only once: the parsed row serves both the
			// window-expiry check and the pin check (NU-6
			// M-3530/M-3537). Non-record files — folded logs
			// up to the 16 MiB cap, pin state, sidecars —
			// are decided by name and mtime alone instead of
			// a full read+decrypt on every scan.
			if parsed, ok := r.readRecordRowLocked(it.name); ok {
				row = parsed
				if t, err := time.Parse(time.RFC3339, row.WindowStartUTC); err == nil && now.Sub(t) >= Retention {
					windowExpired = true
					remove = true
				}
			}
		}
		if r.currentBytes+needed > Capacity {
			remove = true
		}
		if remove && r.nonEvictableLocked(it.name, it.mod, now, row) {
			remove = false
		}
		if remove {
			if err := r.remove(filepath.Join(r.dir, it.name)); err != nil {
				// Removal goes through the remove hook and
				// its failure is reported, not swallowed
				// (NU-6 M-3476/M-3487): the caller must
				// know the ring did not shrink as planned.
				// Removals that already succeeded stand.
				if !errors.Is(err, os.ErrNotExist) && removeErr == nil {
					removeErr = fmt.Errorf("evict ring file %q: %w", it.name, err)
				}
				continue
			}
			r.currentBytes -= it.size
			if isRecordName(it.name) && !mtimeExpired && !windowExpired {
				// A record deleted before its retention
				// expiry was dropped by capacity pressure,
				// not by age, and is counted as such
				// (NU-6 M-3451).
				r.dropped++
			}
		}
	}
	return removeErr
}

// readRecordRowLocked reads and decrypts one record file. ok is
// false for unreadable or undecryptable files; callers fall back to
// the conservative name-based checks.
func (r *Ring) readRecordRowLocked(name string) (*Row, bool) {
	ct, err := os.ReadFile(filepath.Join(r.dir, name))
	if err != nil {
		return nil, false
	}
	pt, err := Decrypt(r.key, ct)
	if err != nil {
		return nil, false
	}
	var row Row
	if err := json.Unmarshal(pt, &row); err != nil {
		return nil, false
	}
	return &row, true
}

func (r *Ring) nonEvictableLocked(name string, mod time.Time, now time.Time, row *Row) bool {
	if _, active := r.activeRunFiles[name]; active {
		return true
	}
	if name == pinStateFilename && len(r.pinSpecs) > 0 {
		return true
	}
	if name == pinStateFilename && r.pinStateUpdating {
		return true
	}
	if strings.HasPrefix(name, ".folded-") && strings.HasSuffix(name, ".log") {
		// A folded-key log is the only record of its omitted
		// keys, so it stays protected inside the retention
		// window. Past it, the log only holds out-of-window
		// keys and must not block the ring forever (NU-6
		// M-3454/M-3478): the previous unconditional veto let
		// folded logs fill the ring until every append failed
		// with ErrRingFull.
		return now.Sub(mod) < Retention
	}
	if name == ".spill.log" {
		return now.Sub(mod) < Retention
	}
	if row != nil {
		return r.isPinnedRowLocked(row)
	}
	return r.isPinnedLocked(name)
}

// isPinnedRowLocked is the pin check over an already-parsed record
// row (see readRecordRowLocked).
func (r *Ring) isPinnedRowLocked(row *Row) bool {
	ts, err := time.Parse(time.RFC3339, row.WindowStartUTC)
	if err != nil {
		return false
	}
	for _, pin := range r.pinSpecs {
		if ts.Before(pin.start) || !ts.Before(pin.end) {
			continue
		}
		if len(pin.users) == 0 || pin.users[row.UserID] {
			return true
		}
	}
	return false
}

func (r *Ring) isPinnedLocked(name string) bool {
	ct, err := os.ReadFile(filepath.Join(r.dir, name))
	if err != nil {
		return r.isRecentlyModifiedLocked(name)
	}
	pt, err := Decrypt(r.key, ct)
	if err != nil {
		return r.isRecentlyModifiedLocked(name)
	}
	var row Row
	if json.Unmarshal(pt, &row) != nil {
		return r.isRecentlyModifiedLocked(name)
	}
	ts, err := time.Parse(time.RFC3339, row.WindowStartUTC)
	if err != nil {
		return false
	}
	for _, pin := range r.pinSpecs {
		if ts.Before(pin.start) || !ts.Before(pin.end) {
			continue
		}
		if len(pin.users) == 0 || pin.users[row.UserID] {
			return true
		}
	}
	return false
}

func (r *Ring) isRecentlyModifiedLocked(name string) bool {
	info, err := os.Stat(filepath.Join(r.dir, name))
	return err == nil && time.Since(info.ModTime()) < Retention+PinTTL
}

func (r *Ring) Evict(now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.evictLocked(now.UTC())
}

// validatePinArgs rejects pin requests the persisted state loader
// would refuse (NU-6 M-3481) and command ids that would corrupt the
// "|"-separated composite keys or the Unpin prefix match (NU-6
// M-3483): a pin created at runtime must never make the next
// startup fail or let one command unpin another's window.
func validatePinArgs(commandID string, start, end time.Time) error {
	if commandID == "" {
		return fmt.Errorf("ring log pin command id must not be empty")
	}
	if strings.Contains(commandID, "|") {
		return fmt.Errorf("ring log pin command id %q must not contain '|'", commandID)
	}
	if end.Before(start) {
		return fmt.Errorf("ring log pin window end %s is before start %s", end, start)
	}
	return nil
}

func (r *Ring) Pin(commandID, userSetKey string, start, end time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := validatePinArgs(commandID, start, end); err != nil {
		return err
	}
	if strings.Contains(userSetKey, "|") {
		return fmt.Errorf("ring log pin user set key %q must not contain '|'", userSetKey)
	}
	// Same retention coverage invariant as PinSlice (NU-6 M-3475):
	// a pin cannot promise data older than Retention.
	if start.Before(time.Now().UTC().Add(-Retention)) {
		return fmt.Errorf("pin window starts before ring retention coverage")
	}
	key := commandID + "|" + userSetKey
	oldUntil, hadPin := r.pins[key]
	oldSpec := r.pinSpecs[key]
	until := time.Now().UTC().Add(PinTTL)
	r.pins[key] = until
	r.pinSpecs[key] = &pinSpec{commandID: commandID, userSetKey: userSetKey, start: start, end: end, users: make(map[int]bool), until: until}
	if err := r.savePinsLocked(); err != nil {
		if hadPin {
			r.pins[key] = oldUntil
			r.pinSpecs[key] = oldSpec
		} else {
			delete(r.pins, key)
			delete(r.pinSpecs, key)
		}
		return err
	}
	return nil
}

// PinSlice pins the matching rows by command/user/window. Files carry no
// plaintext keys, so pinning protects matching encrypted records by time/user.
func (r *Ring) PinSlice(commandID string, userIDs []int, start, end time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := validatePinArgs(commandID, start, end); err != nil {
		return err
	}
	key := r.pinKey(commandID, start, end)
	if until, exists := r.pins[key]; exists && time.Now().UTC().Before(until) {
		// Idempotent re-pin — but only for the SAME user set
		// (NU-6 M-3477). The idempotency key is
		// command+window; a re-issue naming different users
		// used to succeed silently while the frozen slice
		// kept serving the first set's payload. Refuse loudly
		// so the panel hears about the mismatch instead.
		if existing := r.pinSpecs[key]; existing != nil {
			requested := make(map[int]bool, len(userIDs))
			for _, u := range userIDs {
				requested[u] = true
			}
			if len(requested) != len(existing.users) {
				return fmt.Errorf("pin for command %q already exists with a different user set", commandID)
			}
			for u := range requested {
				if !existing.users[u] {
					return fmt.Errorf("pin for command %q already exists with a different user set", commandID)
				}
			}
		}
		return nil
	}
	// Coverage invariant: a pin cannot promise data older than Retention; its
	// protection lasts at most PinTTL, while isPinnedLocked conservatively uses
	// Retention+PinTTL file mtime for records that cannot be decrypted.
	if start.Before(time.Now().UTC().Add(-Retention)) {
		return fmt.Errorf("slice window starts before ring retention coverage")
	}
	oldUntil, hadPin := r.pins[key]
	oldSpec := r.pinSpecs[key]
	until := time.Now().UTC().Add(PinTTL)
	r.pins[key] = until
	users := make(map[int]bool, len(userIDs))
	for _, u := range userIDs {
		users[u] = true
	}
	r.pinSpecs[key] = &pinSpec{commandID: commandID, start: start, end: end, users: users, until: until}
	if err := r.savePinsLocked(); err != nil {
		if hadPin {
			r.pins[key] = oldUntil
			r.pinSpecs[key] = oldSpec
		} else {
			delete(r.pins, key)
			delete(r.pinSpecs, key)
		}
		return err
	}
	return nil
}

func (r *Ring) Unpin(commandID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	removedPins := make(map[string]time.Time)
	removedSpecs := make(map[string]*pinSpec)
	for k := range r.pins {
		if k == commandID || strings.HasPrefix(k, commandID+"|") {
			removedPins[k] = r.pins[k]
			removedSpecs[k] = r.pinSpecs[k]
			delete(r.pins, k)
			delete(r.pinSpecs, k)
		}
	}
	if len(removedPins) == 0 {
		return nil
	}
	if err := r.savePinsLocked(); err != nil {
		for k, until := range removedPins {
			r.pins[k] = until
			r.pinSpecs[k] = removedSpecs[k]
		}
		return err
	}
	return nil
}

func (r *Ring) pinKey(commandID string, start, end time.Time) string {
	return fmt.Sprintf("%s|%d|%d", commandID, start.Unix(), end.Unix())
}

func (r *Ring) PinPayload(commandID string, start, end time.Time) ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	pin := r.pinSpecs[r.pinKey(commandID, start, end)]
	// An expired pin whose spec has not been reaped yet must not
	// serve its payload (NU-6 M-3488).
	if pin == nil || pin.payload == nil || !time.Now().UTC().Before(pin.until) {
		return nil, false
	}
	return append([]byte(nil), pin.payload...), true
}

func (r *Ring) StorePinPayload(commandID string, start, end time.Time, payload []byte) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	pinKey := r.pinKey(commandID, start, end)
	pin := r.pinSpecs[pinKey]
	if pin == nil {
		return nil, fmt.Errorf("ring log pin not found for command %q", commandID)
	}
	if !time.Now().UTC().Before(pin.until) {
		return nil, fmt.Errorf("ring log pin for command %q has expired", commandID)
	}
	if pin.payload != nil {
		return append([]byte(nil), pin.payload...), nil
	}
	pin.payload = append([]byte(nil), payload...)
	if err := r.savePinsLocked(); err != nil {
		pin.payload = nil
		return nil, err
	}
	return append([]byte(nil), pin.payload...), nil
}

// ReleaseExpiredLocked reaps expired pins and persists the state.
// The "Locked" suffix is the package convention (NU-6 M-3480): the
// caller MUST hold r.mu — use ReleaseExpired, which locks, unless
// the lock is already held.
func (r *Ring) ReleaseExpiredLocked(now time.Time) error {
	removedPins, removedSpecs := r.removeExpiredPinsLocked(now)
	if len(removedPins) == 0 {
		return nil
	}
	if err := r.savePinsLocked(); err != nil {
		for k, until := range removedPins {
			r.pins[k] = until
			r.pinSpecs[k] = removedSpecs[k]
		}
		return err
	}
	return nil
}

func (r *Ring) removeExpiredPinsLocked(now time.Time) (map[string]time.Time, map[string]*pinSpec) {
	removedPins := make(map[string]time.Time)
	removedSpecs := make(map[string]*pinSpec)
	for key, until := range r.pins {
		if !now.Before(until) {
			removedPins[key] = until
			removedSpecs[key] = r.pinSpecs[key]
			delete(r.pins, key)
			delete(r.pinSpecs, key)
		}
	}
	return removedPins, removedSpecs
}

func (r *Ring) ReleaseExpired(now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ReleaseExpiredLocked(now)
}

func (r *Ring) loadPinsLocked(now time.Time) error {
	path := filepath.Join(r.dir, pinStateFilename)
	ciphertext, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read persisted ring log pins: %w", err)
	}
	plaintext, err := Decrypt(r.key, ciphertext)
	if err != nil {
		// A pin state that cannot be decrypted (token rotation,
		// corruption) must not brick the whole ring (NU-6
		// M-3491/M-3458): pins are protective metadata the panel
		// can re-issue, while the records themselves are intact.
		// Quarantine the file for forensics and start with no
		// pins, loudly.
		r.quarantinePinStateLocked(path, "decrypt failed: "+err.Error())
		return nil
	}
	var persisted persistedPins
	if err := json.Unmarshal(plaintext, &persisted); err != nil {
		r.quarantinePinStateLocked(path, "parse failed: "+err.Error())
		return nil
	}
	expired := false
	skipped := false
	for _, entry := range persisted.Pins {
		if entry.Key == "" || entry.CommandID == "" || entry.End.Before(entry.Start) {
			// One invalid entry no longer aborts the whole
			// load (NU-6 M-3460): skip it, keep the valid
			// pins, and persist the cleaned state below.
			nlog.Core().Warn("skipping invalid persisted ring log pin",
				"key", entry.Key, "command_id", entry.CommandID)
			skipped = true
			continue
		}
		if !now.Before(entry.Until) {
			expired = true
			continue
		}
		users := make(map[int]bool, len(entry.UserIDs))
		for _, userID := range entry.UserIDs {
			users[userID] = true
		}
		r.pins[entry.Key] = entry.Until
		r.pinSpecs[entry.Key] = &pinSpec{
			commandID: entry.CommandID, userSetKey: entry.UserSetKey,
			start: entry.Start, end: entry.End, users: users, until: entry.Until,
			payload: append([]byte(nil), entry.Payload...),
		}
	}
	if expired || skipped {
		return r.savePinsLocked()
	}
	return nil
}

// quarantinePinStateLocked moves an unreadable pin state file aside
// and logs the loss. The ring starts with no pins; the file is kept
// under a .corrupt-<unixnano> name for forensics until retention
// eviction reaps it.
func (r *Ring) quarantinePinStateLocked(path, reason string) {
	aside := path + ".corrupt-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if err := os.Rename(path, aside); err != nil {
		nlog.Core().Warn("persisted ring log pins are unreadable and could not be quarantined; pin state ignored",
			"path", path, "reason", reason, "error", err.Error())
		return
	}
	nlog.Core().Warn("persisted ring log pins are unreadable; quarantined and starting with no pins",
		"path", path, "quarantined_to", aside, "reason", reason)
}

func (r *Ring) savePinsLocked() error {
	wasUpdating := r.pinStateUpdating
	r.pinStateUpdating = true
	defer func() { r.pinStateUpdating = wasUpdating }()

	persisted := persistedPins{Pins: make([]persistedPin, 0, len(r.pinSpecs))}
	keys := make([]string, 0, len(r.pinSpecs))
	for key := range r.pinSpecs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		pin := r.pinSpecs[key]
		users := make([]int, 0, len(pin.users))
		for userID := range pin.users {
			users = append(users, userID)
		}
		sort.Ints(users)
		persisted.Pins = append(persisted.Pins, persistedPin{
			Key: key, CommandID: pin.commandID, UserSetKey: pin.userSetKey, UserIDs: users,
			Start: pin.start, End: pin.end, Until: pin.until, Payload: append([]byte(nil), pin.payload...),
		})
	}
	plaintext, err := json.Marshal(persisted)
	if err != nil {
		return fmt.Errorf("marshal persisted ring log pins: %w", err)
	}
	ciphertext, err := Encrypt(r.key, plaintext)
	if err != nil {
		return fmt.Errorf("encrypt persisted ring log pins: %w", err)
	}
	if err := r.admitWriteLocked(int64(len(ciphertext))); err != nil {
		return fmt.Errorf("admit persisted ring log pin state: %w", err)
	}
	tmp, err := os.CreateTemp(r.dir, ".pins-*.tmp")
	if err != nil {
		return fmt.Errorf("create persisted ring log pin file: %w", err)
	}
	tmpName := tmp.Name()
	tempSize := int64(len(ciphertext))
	r.currentBytes += tempSize
	removeTemp := func() error {
		// The temp file removal is attempted even when Close
		// fails (NU-6 M-3495): the previous early return left
		// the temp file behind — charged, non-evictable while
		// updating, and never retried.
		var result error
		if tmp != nil {
			if err := tmp.Close(); err != nil {
				result = err
			}
			tmp = nil
		}
		if err := r.remove(tmpName); err != nil && !errors.Is(err, os.ErrNotExist) {
			if info, statErr := os.Stat(tmpName); statErr == nil && info.Mode().IsRegular() {
				r.currentBytes += info.Size() - tempSize
			} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
				return errors.Join(result, err, statErr)
			}
			return errors.Join(result, err)
		}
		r.currentBytes -= tempSize
		return result
	}
	fail := func(cause error) error {
		return errors.Join(cause, removeTemp())
	}
	if err := tmp.Chmod(0600); err != nil {
		return fmt.Errorf("set persisted ring log pin permissions: %w", fail(err))
	}
	n, err := tmp.Write(ciphertext)
	if err != nil {
		return fmt.Errorf("write persisted ring log pins: %w", fail(err))
	}
	if n != len(ciphertext) {
		return fmt.Errorf("write persisted ring log pins: %w", fail(io.ErrShortWrite))
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync persisted ring log pins: %w", fail(err))
	}
	if err := tmp.Close(); err != nil {
		tmp = nil
		return fmt.Errorf("close persisted ring log pins: %w", fail(err))
	}
	tmp = nil
	pinPath := filepath.Join(r.dir, pinStateFilename)
	oldSize := int64(0)
	if info, err := os.Stat(pinPath); err == nil && info.Mode().IsRegular() {
		oldSize = info.Size()
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat persisted ring log pins before replacement: %w", fail(err))
	}
	if err := r.rename(tmpName, pinPath); err != nil {
		return fmt.Errorf("replace persisted ring log pins: %w", fail(err))
	}
	r.currentBytes -= oldSize
	// Flush the directory entry for the replaced pin state
	// (NU-6 M-3484). Like Append, a sync failure is logged, not
	// returned: the new state is already in place, and reporting
	// failure would make callers roll back in-memory pins that
	// no longer match the file.
	if err := syncDirPath(r.dir); err != nil {
		nlog.Core().Warn("ring log directory sync after pin state save failed", "error", err.Error())
	}
	return nil
}

func (r *Ring) ReadSlice(userIDs []int, start, end time.Time) ([]Row, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return nil, err
	}
	userSet := make(map[int]bool)
	for _, u := range userIDs {
		userSet[u] = true
	}
	rows := make([]Row, 0)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		// Only regular files of plausible record size are loaded
		// (NU-6 M-3456): the previous shape ReadFile'd anything
		// in the directory, so a symlink or an oversized planted
		// file would be followed and loaded wholesale.
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if info.Size() > maxRecordFileSize {
			if isRecordName(e.Name()) && fileInWindow(e.Name(), start, end) {
				return nil, fmt.Errorf("ring record %q exceeds the maximum record size", e.Name())
			}
			continue
		}
		ct, err := os.ReadFile(filepath.Join(r.dir, e.Name()))
		if err != nil {
			if fileInWindow(e.Name(), start, end) {
				return nil, fmt.Errorf("read ring record %q: %w", e.Name(), err)
			}
			continue
		}
		pt, err := Decrypt(r.key, ct)
		if err != nil {
			if fileInWindow(e.Name(), start, end) {
				return nil, fmt.Errorf("decrypt ring record %q: %w", e.Name(), err)
			}
			continue
		}
		var row Row
		if err := json.Unmarshal(pt, &row); err != nil {
			if fileInWindow(e.Name(), start, end) {
				return nil, fmt.Errorf("parse ring record %q: %w", e.Name(), err)
			}
			continue
		}
		ts, err := time.Parse(time.RFC3339, row.WindowStartUTC)
		if err != nil {
			if fileInWindow(e.Name(), start, end) {
				return nil, fmt.Errorf("parse ring record window %q: %w", e.Name(), err)
			}
			continue
		}
		if !ts.Before(start) && ts.Before(end) {
			if len(userSet) == 0 || userSet[row.UserID] {
				rows = append(rows, row)
			}
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].WindowStartUTC != rows[j].WindowStartUTC {
			return rows[i].WindowStartUTC < rows[j].WindowStartUTC
		}
		if rows[i].UserID != rows[j].UserID {
			return rows[i].UserID < rows[j].UserID
		}
		if rows[i].DestDomain != rows[j].DestDomain {
			return rows[i].DestDomain < rows[j].DestDomain
		}
		if rows[i].DestIP != rows[j].DestIP {
			return rows[i].DestIP < rows[j].DestIP
		}
		if rows[i].DestPort != rows[j].DestPort {
			return rows[i].DestPort < rows[j].DestPort
		}
		return rows[i].FactSource < rows[j].FactSource
	})
	return rows, nil
}

func fileInWindow(name string, start, end time.Time) bool {
	part, _, ok := strings.Cut(name, "-")
	if !ok {
		return false
	}
	unix, err := strconv.ParseInt(part, 10, 64)
	if err != nil {
		return false
	}
	ts := time.Unix(unix, 0)
	return !ts.Before(start) && ts.Before(end)
}

// CoverageHours counts the distinct in-retention hours that hold
// at least one record. It returns an error alongside the count
// (NU-6 M-3448): the previous shape swallowed every failure, so a
// caller could not distinguish "the ring holds nothing" from "the
// ring could not be read" — and 0 was reported as fact either way.
func (r *Ring) CoverageHours(now time.Time) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	hours := make(map[int64]bool)
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return 0, err
	}
	var firstErr error
	noteErr := func(format string, args ...interface{}) {
		if firstErr == nil {
			firstErr = fmt.Errorf(format, args...)
		}
	}
	for _, e := range entries {
		if e.IsDir() || !isRecordName(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxRecordFileSize {
			continue
		}
		ct, err := os.ReadFile(filepath.Join(r.dir, e.Name()))
		if err != nil {
			noteErr("read ring record %q: %w", e.Name(), err)
			continue
		}
		pt, err := Decrypt(r.key, ct)
		if err != nil {
			noteErr("decrypt ring record %q: %w", e.Name(), err)
			continue
		}
		var row Row
		if err := json.Unmarshal(pt, &row); err != nil {
			noteErr("parse ring record %q: %w", e.Name(), err)
			continue
		}
		t, err := time.Parse(time.RFC3339, row.WindowStartUTC)
		if err != nil {
			noteErr("parse ring record window %q: %w", e.Name(), err)
			continue
		}
		if t.After(now.Add(-Retention)) && !t.After(now) {
			hours[t.Unix()/3600] = true
		}
	}
	return len(hours), firstErr
}

func (r *Ring) DiskBytes() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.currentBytes
}

func (r *Ring) Stats() RingStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return RingStats{Bytes: r.currentBytes, Dropped: r.dropped}
}

type key struct {
	Node            int
	User            int
	Hour            time.Time
	Domain          string
	IP              string
	Port            int
	Fact            string
	Entry           int
	EntryVer        int
	AgentGeneration int
}

type groupKey struct {
	Node            int
	User            int
	Hour            string
	EntryMappingID  int
	EntryMappingVer int
	AgentGeneration int
	spill           bool
}

var sharedSpillGroup = groupKey{
	Hour: "0001-01-01T00:00:00Z", EntryMappingID: -1, EntryMappingVer: -1, spill: true,
}

type TruncatedGroup struct {
	NodeID          int    `json:"node_id"`
	UserID          int    `json:"user_id"`
	WindowStartUTC  string `json:"window_start_utc"`
	EntryMappingID  int    `json:"entry_mapping_id,omitempty"`
	EntryMappingVer int    `json:"entry_mapping_version,omitempty"`
	AgentGeneration int    `json:"agent_generation"`
}

type AggregatorStats struct {
	TruncatedGroups            []TruncatedGroup `json:"truncated_groups"`
	SpillGroup                 TruncatedGroup   `json:"spill_group"`
	SpilledOmittedKeys         int64            `json:"spilled_omitted_keys"`
	LateSealedDropped          int64            `json:"late_sealed_dropped"`
	SuppressedRecordErrors     int64            `json:"suppressed_record_errors"`
	FoldedStatsDropped         int64            `json:"folded_stats_dropped"`
	MemoryBytes                int              `json:"memory_bytes"`
	MemoryBudgetBytes          int              `json:"memory_budget_bytes"`
	FlushWorkspaceReserveBytes int              `json:"flush_workspace_reserve_bytes"`
}

type Aggregator struct {
	mu              sync.Mutex
	flushMu         sync.Mutex
	ring            *Ring
	rows            map[key]*Row
	overflowRows    map[groupKey]*Row
	foldedKeys      map[groupKey]map[key]struct{}
	foldedLogGroups map[groupKey]bool
	// truncatedGroups maps a group to the flush epoch that marked
	// it (NU-6 M-3526): Flush only clears a marker whose epoch is
	// its own snapshot's, so a marker re-created by a concurrent
	// Record during the append phase is never deleted by the
	// in-flight flush.
	truncatedGroups map[groupKey]uint64
	truncatedEpoch  uint64
	// truncatedNotice remembers which groups already produced the
	// truncation warning, independently of whether the marker
	// itself could be charged (NU-6 M-3492).
	truncatedNotice map[groupKey]struct{}
	// pendingConsume records folded logs whose hashes were already
	// counted into an appended overflow row but whose consumption
	// failed (NU-6 M-3502): the next Flush consumes them without
	// counting them a second time.
	pendingConsume map[groupKey]int64
	recordErr      error
	// recordErrCount/suppressedErrs bound the retained recordErr
	// chain (NU-6 M-3516).
	recordErrCount int
	suppressedErrs int64
	// sealedThrough is published by Flush only after a swapped table
	// has been appended to the ring in full: every observation
	// timestamped before it is durable in the ring.
	sealedThrough time.Time
	// lateSealedDropped counts observations Record refused because
	// their hour was already sealed (see Record).
	lateSealedDropped int64
	// foldedStatsDropped counts observations whose counters could
	// not be retained anywhere (no overflow row could be charged)
	// and were reduced to their key hash alone (NU-6 M-3496).
	foldedStatsDropped int64
	// Rows, overflow accumulators, folded keys, and folded-log metadata are charged
	// from Record until their successful Append or final drop.
	memoryBytes        int
	spillGroup         groupKey
	spilledOmittedKeys int64
	nodeID             int
	agentGeneration    int
}

func NewAggregator(ring *Ring, nodeID, agentGeneration int) *Aggregator {
	a := &Aggregator{
		ring: ring, rows: make(map[key]*Row), overflowRows: make(map[groupKey]*Row),
		foldedKeys: make(map[groupKey]map[key]struct{}), foldedLogGroups: make(map[groupKey]bool),
		truncatedGroups: make(map[groupKey]uint64),
		truncatedNotice: make(map[groupKey]struct{}),
		pendingConsume:  make(map[groupKey]int64),
		spillGroup:      sharedSpillGroup,
		nodeID:          nodeID, agentGeneration: agentGeneration,
	}
	// Reserve the external-sort counting buffer inside MemoryBudget for the
	// aggregator's lifetime; the shared spill-log group is pre-charged as well.
	a.chargeLocked(FlushWorkspaceReserve)
	a.chargeLocked(rowMemoryCost)
	return a
}

func (a *Aggregator) Stats() AggregatorStats {
	if a == nil {
		return AggregatorStats{
			TruncatedGroups: []TruncatedGroup{}, MemoryBudgetBytes: MemoryBudget,
			SpillGroup:                 spillGroupStats(sharedSpillGroup),
			FlushWorkspaceReserveBytes: FlushWorkspaceReserve,
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	stats := AggregatorStats{
		TruncatedGroups:        make([]TruncatedGroup, 0, len(a.truncatedGroups)),
		SpillGroup:             spillGroupStats(a.spillGroup),
		SpilledOmittedKeys:     a.spilledOmittedKeys,
		LateSealedDropped:      a.lateSealedDropped,
		SuppressedRecordErrors: a.suppressedErrs,
		FoldedStatsDropped:     a.foldedStatsDropped,
		MemoryBytes:            a.memoryBytes, MemoryBudgetBytes: MemoryBudget,
		FlushWorkspaceReserveBytes: FlushWorkspaceReserve,
	}
	truncated := make(map[groupKey]struct{}, len(a.truncatedGroups))
	for g := range a.truncatedGroups {
		truncated[g] = struct{}{}
	}
	for g, isTruncated := range a.foldedLogGroups {
		if isTruncated {
			truncated[g] = struct{}{}
		}
	}
	for g := range truncated {
		stats.TruncatedGroups = append(stats.TruncatedGroups, TruncatedGroup{
			NodeID: g.Node, UserID: g.User, WindowStartUTC: g.Hour,
			EntryMappingID: g.EntryMappingID, EntryMappingVer: g.EntryMappingVer,
			AgentGeneration: g.AgentGeneration,
		})
	}
	sort.Slice(stats.TruncatedGroups, func(i, j int) bool {
		left, right := stats.TruncatedGroups[i], stats.TruncatedGroups[j]
		if left.NodeID != right.NodeID {
			return left.NodeID < right.NodeID
		}
		if left.UserID != right.UserID {
			return left.UserID < right.UserID
		}
		if left.WindowStartUTC != right.WindowStartUTC {
			return left.WindowStartUTC < right.WindowStartUTC
		}
		if left.EntryMappingID != right.EntryMappingID {
			return left.EntryMappingID < right.EntryMappingID
		}
		if left.EntryMappingVer != right.EntryMappingVer {
			return left.EntryMappingVer < right.EntryMappingVer
		}
		return left.AgentGeneration < right.AgentGeneration
	})
	return stats
}

func spillGroupStats(g groupKey) TruncatedGroup {
	return TruncatedGroup{
		NodeID: g.Node, UserID: g.User, WindowStartUTC: g.Hour,
		EntryMappingID: g.EntryMappingID, EntryMappingVer: g.EntryMappingVer,
		AgentGeneration: g.AgentGeneration,
	}
}

func (a *Aggregator) chargeLocked(cost int) bool {
	if cost < 0 || a.memoryBytes < 0 || a.memoryBytes > MemoryBudget || cost > MemoryBudget-a.memoryBytes {
		return false
	}
	a.memoryBytes += cost
	return true
}

func (a *Aggregator) Record(obs Observation) {
	if a == nil || a.ring == nil || a.ring.disabled {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	off := int(obs.Window.Sub(HourStart(obs.Window)).Seconds())
	obs.Window = HourStart(obs.Window)
	if !a.sealedThrough.IsZero() && !obs.Window.Add(time.Hour).After(a.sealedThrough) {
		// The observation's hour ended at or before the published
		// flush watermark: the hour is sealed and can no longer gain
		// rows or late folds (F-N-17-44). Refuse the observation
		// instead of silently reopening the sealed hour, and count
		// the drop so the loss stays visible via Stats.
		a.lateSealedDropped++
		return
	}
	if obs.NodeID == 0 {
		obs.NodeID = a.nodeID
	}
	if obs.AgentGeneration == 0 {
		obs.AgentGeneration = a.agentGeneration
	}
	a.recordLocked(obs, off)
	seenIPs := make(map[string]struct{}, len(obs.ResolvedIPs))
	for _, ip := range obs.ResolvedIPs {
		ip = strings.TrimSpace(ip)
		// Resolved IPs are validated and deduplicated (NU-6
		// M-3512): invalid strings used to become verbatim
		// resolved_ip rows and duplicates double-counted.
		if ip == "" || net.ParseIP(ip) == nil {
			continue
		}
		if _, dup := seenIPs[ip]; dup {
			continue
		}
		seenIPs[ip] = struct{}{}
		res := obs
		res.DestDomain = ""
		res.DestIP = ip
		res.FactSource = "resolved_ip"
		res.ResolvedIPs = nil
		a.recordLocked(res, off)
	}
}

// addSatInt64 adds with saturation at the int64 extremes (NU-6
// M-3514): evidence counters merged with plain += could wrap to
// negative values on overflow and corrupt every downstream sum.
func addSatInt64(a, b int64) int64 {
	if b > 0 && a > (1<<63-1)-b {
		return 1<<63 - 1
	}
	if b < 0 && a < (-1<<63)-b {
		return -1 << 63
	}
	return a + b
}

func (a *Aggregator) recordLocked(obs Observation, off int) {
	if !validFact(obs.FactSource) {
		return
	}
	// Observation validation (NU-6 M-3505/M-3510): domain-shaped
	// facts without a domain (only dns_query was checked before),
	// out-of-range ports and negative counters are corrupt input,
	// not evidence, and are refused here at the single entry point.
	switch obs.FactSource {
	case "requested_domain", "sni_observed", "dns_query":
		if obs.DestDomain == "" {
			return
		}
	}
	if obs.DestPort < 0 || obs.DestPort > 65535 {
		return
	}
	if obs.Sessions < 0 || obs.Established < 0 || obs.DialFail < 0 || obs.BytesUp < 0 || obs.BytesDown < 0 {
		return
	}
	k := key{Node: obs.NodeID, User: obs.UserID, Hour: obs.Window, Domain: obs.DestDomain, IP: obs.DestIP, Port: obs.DestPort, Fact: obs.FactSource, Entry: obs.EntryMappingID, EntryVer: obs.EntryMappingVer, AgentGeneration: obs.AgentGeneration}
	r := a.rows[k]
	if r == nil {
		if a.memoryBytes+rowMemoryCost > MemoryBudget-overflowReserve {
			g := groupKey{
				Node: obs.NodeID, User: obs.UserID, Hour: obs.Window.Format(time.RFC3339),
				EntryMappingID: obs.EntryMappingID, EntryMappingVer: obs.EntryMappingVer, AgentGeneration: obs.AgentGeneration,
			}
			a.foldLocked(g, k, obs, off)
			return
		}
		if !a.chargeLocked(rowMemoryCost) {
			g := groupKey{
				Node: obs.NodeID, User: obs.UserID, Hour: obs.Window.Format(time.RFC3339),
				EntryMappingID: obs.EntryMappingID, EntryMappingVer: obs.EntryMappingVer, AgentGeneration: obs.AgentGeneration,
			}
			a.foldLocked(g, k, obs, off)
			return
		}
		r = &Row{WindowStartUTC: obs.Window.Format(time.RFC3339), NodeID: obs.NodeID, UserID: obs.UserID, AgentGeneration: obs.AgentGeneration, EntryMappingID: obs.EntryMappingID, EntryMappingVer: obs.EntryMappingVer, DestDomain: obs.DestDomain, DestIP: obs.DestIP, DestPort: obs.DestPort, FactSource: obs.FactSource, EvidenceQuality: obs.EvidenceQuality, Category: "", FirstOff: off, LastOff: off}
		a.rows[k] = r
	} else if obs.EvidenceQuality < r.EvidenceQuality {
		r.EvidenceQuality = obs.EvidenceQuality
	}
	mergeRowOffsets(r, &Row{FirstOff: off, LastOff: off})
	r.Sessions = addSatInt64(r.Sessions, obs.Sessions)
	r.Established = addSatInt64(r.Established, obs.Established)
	r.DialFail = addSatInt64(r.DialFail, obs.DialFail)
	r.BytesUp = addSatInt64(r.BytesUp, obs.BytesUp)
	r.BytesDown = addSatInt64(r.BytesDown, obs.BytesDown)
}

func (a *Aggregator) foldedLogTargetLocked(g groupKey) (groupKey, bool) {
	if _, tracked := a.foldedLogGroups[g]; tracked {
		return g, false
	}
	if g.spill {
		a.foldedLogGroups[g] = false
		return g, true
	}
	if a.chargeLocked(rowMemoryCost) {
		a.foldedLogGroups[g] = false
		return g, true
	}
	_, tracked := a.foldedLogGroups[a.spillGroup]
	if !tracked {
		a.foldedLogGroups[a.spillGroup] = false
	}
	return a.spillGroup, !tracked
}

func (a *Aggregator) restoreFoldedLogGroupLocked(g groupKey, truncated bool) {
	a.foldedLogGroups[g] = a.foldedLogGroups[g] || truncated
}

// maxRetainedRecordErrs bounds the recordErr chain (NU-6 M-3516):
// during a sustained folded-log outage every failed append used to
// join another error, growing the retained chain (and the Flush
// error string) without bound. Further failures are counted in
// suppressedErrs instead.
const maxRetainedRecordErrs = 8

func (a *Aggregator) recordFoldedAppendLocked(g groupKey, err error, context string) {
	if errors.Is(err, ErrFoldedLogTruncated) {
		a.foldedLogGroups[g] = true
		if _, exists := a.truncatedGroups[g]; !exists {
			if a.chargeLocked(rowMemoryCost) {
				a.truncatedGroups[g] = a.truncatedEpoch
			} else {
				a.foldedLogGroups[a.spillGroup] = true
			}
		}
		// The warning fires once per group per flush cycle
		// (NU-6 M-3492): when the marker above could not be
		// charged, the group never entered truncatedGroups and
		// every later truncated append re-warned, flooding the
		// log. truncatedNotice remembers the warning without a
		// memory charge; Flush clears it with its snapshot.
		if _, warned := a.truncatedNotice[g]; !warned {
			a.truncatedNotice[g] = struct{}{}
			nlog.Core().Warn("ring log folded-key log truncated; omitted_count is a lower bound",
				"node_id", g.Node, "user_id", g.User, "window_start_utc", g.Hour,
				"entry_mapping_id", g.EntryMappingID, "entry_mapping_version", g.EntryMappingVer,
				"agent_generation", g.AgentGeneration)
		}
		return
	}
	if err != nil {
		if a.recordErrCount < maxRetainedRecordErrs {
			a.recordErr = errors.Join(a.recordErr, fmt.Errorf("%s: %w", context, err))
			a.recordErrCount++
		} else {
			a.suppressedErrs++
		}
		return
	}
}

func (a *Aggregator) appendFoldedHashLocked(g groupKey, hash [foldedHashSize]byte, context string) {
	target, created := a.foldedLogTargetLocked(g)
	_, err := a.ring.appendFoldedHash(target, hash)
	if err != nil && !errors.Is(err, ErrFoldedLogTruncated) && created {
		delete(a.foldedLogGroups, target)
		if !target.spill {
			a.memoryBytes -= rowMemoryCost
		}
	}
	a.recordFoldedAppendLocked(target, err, context)
}

func (a *Aggregator) groupKeyFromRow(row Row) groupKey {
	g := groupKey{
		Node: row.NodeID, User: row.UserID, Hour: row.WindowStartUTC,
		EntryMappingID: row.EntryMappingID, EntryMappingVer: row.EntryMappingVer,
		AgentGeneration: row.AgentGeneration,
	}
	if g.Node == a.spillGroup.Node && g.User == a.spillGroup.User && g.Hour == a.spillGroup.Hour &&
		g.EntryMappingID == a.spillGroup.EntryMappingID && g.EntryMappingVer == a.spillGroup.EntryMappingVer &&
		g.AgentGeneration == a.spillGroup.AgentGeneration {
		g.spill = true
	}
	return g
}

func (a *Aggregator) foldLocked(g groupKey, k key, obs Observation, off int) {
	o := a.overflowRows[g]
	folded := a.foldedKeys[g]
	_, seen := folded[k]
	if o == nil && a.chargeLocked(rowMemoryCost) {
		o = &Row{
			WindowStartUTC: g.Hour, NodeID: g.Node, UserID: g.User,
			AgentGeneration: g.AgentGeneration, EntryMappingID: g.EntryMappingID,
			EntryMappingVer: g.EntryMappingVer, EvidenceQuality: obs.EvidenceQuality, Overflow: true, FirstOff: off, LastOff: off,
		}
		a.overflowRows[g] = o
	}
	if !seen {
		if a.chargeLocked(rowMemoryCost) {
			if folded == nil {
				folded = make(map[key]struct{})
				a.foldedKeys[g] = folded
			}
			folded[k] = struct{}{}
		} else {
			a.appendFoldedHashLocked(g, canonicalHash16(k), "append folded-key hash")
		}
	}
	if o == nil {
		// No overflow row could be charged: the key hash is
		// kept (above) but the observation's counters have
		// nowhere to live. That loss used to be silent; count
		// it (NU-6 M-3496).
		a.foldedStatsDropped++
		return
	}
	o.OmittedCount = int64(len(folded))
	if obs.EvidenceQuality < o.EvidenceQuality {
		o.EvidenceQuality = obs.EvidenceQuality
	}
	mergeRowOffsets(o, &Row{FirstOff: off, LastOff: off})
	o.Sessions = addSatInt64(o.Sessions, obs.Sessions)
	o.Established = addSatInt64(o.Established, obs.Established)
	o.DialFail = addSatInt64(o.DialFail, obs.DialFail)
	o.BytesUp = addSatInt64(o.BytesUp, obs.BytesUp)
	o.BytesDown = addSatInt64(o.BytesDown, obs.BytesDown)
}

func (a *Aggregator) AddBytes(obs Observation, up, down int64) {
	obs.BytesUp = up
	obs.BytesDown = down
	a.Record(obs)
}

func (a *Aggregator) DialFailure(obs Observation) {
	obs.DialFail = 1
	a.Record(obs)
}

func (a *Aggregator) Established(obs Observation) {
	obs.Established = 1
	a.Record(obs)
}

func (a *Aggregator) Flush() error {
	a.flushMu.Lock()
	defer a.flushMu.Unlock()

	a.mu.Lock()
	groups := make(map[groupKey][]*Row)
	for _, row := range a.rows {
		g := groupKey{
			Node: row.NodeID, User: row.UserID, Hour: row.WindowStartUTC,
			EntryMappingID: row.EntryMappingID, EntryMappingVer: row.EntryMappingVer, AgentGeneration: row.AgentGeneration,
		}
		groups[g] = append(groups[g], row)
	}
	for g := range a.overflowRows {
		if _, ok := groups[g]; !ok {
			groups[g] = nil
		}
	}
	for g := range a.foldedKeys {
		if _, ok := groups[g]; !ok {
			groups[g] = nil
		}
	}
	for g := range a.foldedLogGroups {
		if _, ok := groups[g]; !ok {
			groups[g] = nil
		}
	}
	keptRows := make(map[groupKey][]*Row, len(groups))
	omittedRowsByGroup := make(map[groupKey][]*Row, len(groups))
	for g, rs := range groups {
		sort.Slice(rs, func(i, j int) bool { return rs[i].BytesUp+rs[i].BytesDown > rs[j].BytesUp+rs[j].BytesDown })
		keptRows[g] = rs
		if len(rs) > TopK {
			keptRows[g] = rs[:TopK]
			omittedRowsByGroup[g] = rs[TopK:]
		}
	}
	groupsWithLogs := make(map[groupKey]int64, len(a.foldedLogGroups))
	omittedCounts := make(map[groupKey]int64, len(groups))
	groupExtras := func(g groupKey) [][foldedHashSize]byte {
		extra := make([][foldedHashSize]byte, 0, len(a.foldedKeys[g])+len(omittedRowsByGroup[g]))
		for foldedKey := range a.foldedKeys[g] {
			extra = append(extra, canonicalHash16(foldedKey))
		}
		for _, row := range omittedRowsByGroup[g] {
			omittedKey := key{
				Node: row.NodeID, User: row.UserID, Hour: mustParseHour(row.WindowStartUTC),
				Domain: row.DestDomain, IP: row.DestIP, Port: row.DestPort, Fact: row.FactSource,
				Entry: row.EntryMappingID, EntryVer: row.EntryMappingVer, AgentGeneration: row.AgentGeneration,
			}
			extra = append(extra, canonicalHash16(omittedKey))
		}
		return extra
	}
	for g := range a.foldedLogGroups {
		size, err := a.ring.foldedLogSize(g)
		if err != nil {
			a.mu.Unlock()
			return fmt.Errorf("stat folded-key log: %w", err)
		}
		groupsWithLogs[g] = size
	}
	// Consume-only groups (NU-6 M-3502): a previous Flush appended
	// the overflow row for this log but failed to consume the log
	// itself. If the log is byte-identical and the group gained no
	// new in-memory activity, the next Flush must consume it
	// WITHOUT counting it again — recounting minted a second
	// overflow row for the same hashes. A size mismatch means the
	// log changed underneath the marker; drop the marker and fall
	// back to a full count.
	consumeOnly := make(map[groupKey]bool)
	for g, marked := range a.pendingConsume {
		if groupsWithLogs[g] != marked {
			delete(a.pendingConsume, g)
			continue
		}
		if a.overflowRows[g] == nil && len(a.foldedKeys[g]) == 0 && len(omittedRowsByGroup[g]) == 0 && len(keptRows[g]) == 0 {
			consumeOnly[g] = true
		} else {
			delete(a.pendingConsume, g)
		}
	}
	for g := range groups {
		if consumeOnly[g] {
			omittedCounts[g] = 0
			continue
		}
		extra := groupExtras(g)
		if groupsWithLogs[g] > 0 {
			count, err := a.ring.readFoldedHashes(g, groupsWithLogs[g], extra)
			if err != nil {
				a.mu.Unlock()
				return fmt.Errorf("count folded-key log: %w", err)
			}
			omittedCounts[g] = count
			continue
		}
		distinct := make(map[[foldedHashSize]byte]struct{}, len(extra))
		for _, hash := range extra {
			distinct[hash] = struct{}{}
		}
		omittedCounts[g] = int64(len(distinct))
	}
	// The spill count is accumulated only once the spill log has
	// actually been consumed (below, on the success path): the
	// previous shape overwrote the counter from a persistent log
	// that was never consumed, so the same keys were recounted on
	// every Flush and the log grew to its cap (NU-6 M-3520/M-3523).
	spillCounted := omittedCounts[a.spillGroup]
	hasSpilledKeys := spillCounted > 0
	overflowRows := a.overflowRows
	foldedKeys := a.foldedKeys
	foldedLogGroups := make(map[groupKey]bool, len(a.foldedLogGroups))
	for g, truncated := range a.foldedLogGroups {
		foldedLogGroups[g] = truncated
	}
	// Snapshot truncatedGroups while a.mu is still held: the appends
	// loop below runs unlocked, and reading the live map there raced
	// with concurrent Record writes (F-N-17-53). The snapshot stores
	// each marker's epoch and the epoch advances before the swap
	// (NU-6 M-3526): markers a concurrent Record creates during the
	// append phase carry the new epoch, so the appends loop can
	// tell them apart from the snapshot's markers and never clears
	// a marker it did not snapshot.
	a.truncatedEpoch++
	truncatedSnapshot := make(map[groupKey]uint64, len(a.truncatedGroups))
	for g, epoch := range a.truncatedGroups {
		truncatedSnapshot[g] = epoch
	}
	// Truncation notices snapshot-clear with the same generation
	// rule: notices for snapshotted groups are spent once this
	// Flush has dealt with them.
	for g := range truncatedSnapshot {
		delete(a.truncatedNotice, g)
	}
	recordErr := a.recordErr
	a.rows = make(map[key]*Row)
	a.overflowRows = make(map[groupKey]*Row)
	a.foldedKeys = make(map[groupKey]map[key]struct{})
	a.recordErr = nil
	a.recordErrCount = 0
	swapTime := time.Now()
	a.mu.Unlock()
	browseOff := make(map[int64]map[string][2]int)
	// mergeOffsets merges the collected offsets into the sidecar
	// files and reports the first failure (NU-6 M-3507): the
	// merge used to be warn-only from a defer, so a lost offsets
	// write was indistinguishable from success. Successfully
	// merged hours are drained; failed hours stay in the map so
	// the deferred call below retries them once at return.
	mergeOffsets := func() error {
		var firstErr error
		for hour, entries := range browseOff {
			if err := mergeBrowseOffsetsFile(a.ring.Dir(), hour, entries); err != nil {
				nlog.Core().Warn("browse offsets sidecar write failed", "error", err.Error())
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			delete(browseOff, hour)
		}
		return firstErr
	}
	defer func() { _ = mergeOffsets() }()
	if hasSpilledKeys {
		nlog.Core().Warn("ring log folded keys omitted from evidence rows due to spill group",
			"spilled_omitted_keys", spillCounted)
	}

	type appendItem struct {
		row             Row
		retryRows       []*Row
		retryOverflow   *Row
		retryFoldedKeys map[key]struct{}
		foldedLogBytes  int64
		foldedLogGroup  bool
		truncated       bool
		// consumeOnly items carry no row to append: their folded
		// log was already counted into an earlier overflow row
		// and only the consumption is retried (NU-6 M-3502).
		consumeOnly bool
	}
	var appends []appendItem
	for g := range groups {
		if g.spill {
			continue
		}
		_, wasTruncated := truncatedSnapshot[g]
		if consumeOnly[g] {
			appends = append(appends, appendItem{
				row: Row{WindowStartUTC: g.Hour, NodeID: g.Node, UserID: g.User,
					EntryMappingID: g.EntryMappingID, EntryMappingVer: g.EntryMappingVer,
					AgentGeneration: g.AgentGeneration, Overflow: true},
				foldedLogBytes: groupsWithLogs[g],
				foldedLogGroup: true,
				truncated:      wasTruncated || foldedLogGroups[g],
				consumeOnly:    true,
			})
			continue
		}
		kept := keptRows[g]
		omittedRows := omittedRowsByGroup[g]
		for _, r := range kept {
			appends = append(appends, appendItem{row: *r, retryRows: []*Row{r}})
		}
		budgetOverflow := overflowRows[g]
		truncated := wasTruncated || foldedLogGroups[g]
		if len(omittedRows) > 0 || budgetOverflow != nil || len(foldedKeys[g]) > 0 || groupsWithLogs[g] > 0 || foldedLogGroups[g] || truncated {
			base := (*Row)(nil)
			if len(kept) > 0 {
				base = kept[0]
			} else {
				base = budgetOverflow
			}
			o := Row{WindowStartUTC: g.Hour, NodeID: g.Node, UserID: g.User, EntryMappingID: g.EntryMappingID, EntryMappingVer: g.EntryMappingVer, AgentGeneration: g.AgentGeneration, Overflow: true}
			if base != nil {
				o = *base
			}
			o.EvidenceQuality = int(^uint(0) >> 1)
			o.DestDomain, o.DestIP, o.DestPort = "", "", 0
			o.FactSource = "requested_ip"
			o.Overflow = true
			o.OmittedCount = omittedCounts[g]
			o.Sessions, o.Established, o.DialFail, o.BytesUp, o.BytesDown = 0, 0, 0, 0, 0
			o.Category = ""
			o.FirstOff, o.LastOff = 0, 0
			offSeen := false
			mergeOff := func(r *Row) {
				if !offSeen {
					o.FirstOff, o.LastOff = r.FirstOff, r.LastOff
					offSeen = true
					return
				}
				if r.FirstOff < o.FirstOff {
					o.FirstOff = r.FirstOff
				}
				if r.LastOff > o.LastOff {
					o.LastOff = r.LastOff
				}
			}
			for _, r := range omittedRows {
				mergeOff(r)
				if r.EvidenceQuality < o.EvidenceQuality {
					o.EvidenceQuality = r.EvidenceQuality
				}
				o.Sessions = addSatInt64(o.Sessions, r.Sessions)
				o.Established = addSatInt64(o.Established, r.Established)
				o.DialFail = addSatInt64(o.DialFail, r.DialFail)
				o.BytesUp = addSatInt64(o.BytesUp, r.BytesUp)
				o.BytesDown = addSatInt64(o.BytesDown, r.BytesDown)
			}
			if budgetOverflow != nil {
				mergeOff(budgetOverflow)
				if budgetOverflow.EvidenceQuality < o.EvidenceQuality {
					o.EvidenceQuality = budgetOverflow.EvidenceQuality
				}
				o.Sessions = addSatInt64(o.Sessions, budgetOverflow.Sessions)
				o.Established = addSatInt64(o.Established, budgetOverflow.Established)
				o.DialFail = addSatInt64(o.DialFail, budgetOverflow.DialFail)
				o.BytesUp = addSatInt64(o.BytesUp, budgetOverflow.BytesUp)
				o.BytesDown = addSatInt64(o.BytesDown, budgetOverflow.BytesDown)
			}
			appends = append(appends, appendItem{
				row: o, retryRows: omittedRows, retryOverflow: budgetOverflow,
				retryFoldedKeys: foldedKeys[g], foldedLogBytes: groupsWithLogs[g],
				foldedLogGroup: foldedLogGroups[g] || groupsWithLogs[g] > 0,
				truncated:      truncated,
			})
		}
	}
	// requeuePending returns not-yet-appended items to the live
	// aggregator tables so a later Flush can retry them. The caller
	// must hold a.mu. Any failure partway through the append loop —
	// Append itself, folded-log consumption, or the remaining-size
	// check — must requeue every item it has not appended, otherwise
	// the swapped-out evidence rows are silently lost (F-N-17-2,
	// F-N-17-57).
	requeuePending := func(pending []appendItem) {
		for _, item := range pending {
			for _, row := range item.retryRows {
				a.mergeRowLocked(row)
			}
			g := a.groupKeyFromRow(item.row)
			if item.retryOverflow != nil {
				if existing := a.overflowRows[g]; existing != nil {
					addRowStats(existing, item.retryOverflow)
					a.memoryBytes -= rowMemoryCost
				} else {
					copy := *item.retryOverflow
					a.overflowRows[g] = &copy
				}
			}
			// Folded keys are restored whether or not the item
			// carried an overflow row (NU-6 M-3525): they used
			// to be restored only inside the retryOverflow
			// branch, so an item whose overflow row was nil
			// (its budget overflow could not be charged when
			// the snapshot was built) silently lost every
			// folded key it carried.
			if len(item.retryFoldedKeys) > 0 {
				if a.foldedKeys[g] == nil {
					a.foldedKeys[g] = make(map[key]struct{}, len(item.retryFoldedKeys))
				}
				for foldedKey := range item.retryFoldedKeys {
					if _, exists := a.foldedKeys[g][foldedKey]; exists {
						a.memoryBytes -= rowMemoryCost
					} else {
						a.foldedKeys[g][foldedKey] = struct{}{}
					}
				}
				if a.overflowRows[g] != nil {
					a.overflowRows[g].OmittedCount = int64(len(a.foldedKeys[g]))
				}
			}
			if item.foldedLogGroup {
				a.restoreFoldedLogGroupLocked(g, item.truncated)
			}
		}
	}
	for i, item := range appends {
		group := a.groupKeyFromRow(item.row)
		if item.consumeOnly {
			// No row to append and no charges to release: the
			// hashes were counted by an earlier Flush. Only
			// the consumption is retried (NU-6 M-3502).
			if err := a.ring.consumeFoldedLog(group, item.foldedLogBytes); err != nil {
				a.mu.Lock()
				requeuePending(appends[i+1:])
				a.mu.Unlock()
				return fmt.Errorf("consume flushed folded-key log: %w", err)
			}
			a.mu.Lock()
			delete(a.pendingConsume, group)
			if item.truncated {
				if epoch, exists := a.truncatedGroups[group]; exists && epoch == truncatedSnapshot[group] {
					delete(a.truncatedGroups, group)
					a.memoryBytes -= rowMemoryCost
				}
			}
			remaining, err := a.ring.foldedLogSize(group)
			if err != nil {
				a.restoreFoldedLogGroupLocked(group, item.truncated)
				requeuePending(appends[i+1:])
				a.mu.Unlock()
				return fmt.Errorf("stat remaining folded-key log: %w", err)
			}
			if remaining == 0 {
				if _, exists := a.foldedLogGroups[group]; exists {
					delete(a.foldedLogGroups, group)
					if !group.spill {
						a.memoryBytes -= rowMemoryCost
					}
				}
			} else {
				a.restoreFoldedLogGroupLocked(group, item.truncated)
			}
			a.mu.Unlock()
			continue
		}
		if err := a.ring.Append(item.row); err != nil {
			a.mu.Lock()
			a.recordErr = errors.Join(a.recordErr, recordErr)
			requeuePending(appends[i:])
			a.mu.Unlock()
			return err
		}
		if !item.row.Overflow {
			collectBrowseOffset(browseOff, item.row)
		}
		a.mu.Lock()
		charges := len(item.retryRows) + len(item.retryFoldedKeys)
		if item.retryOverflow != nil {
			charges++
		}
		a.memoryBytes -= charges * rowMemoryCost
		if item.truncated {
			// Clear the marker only if it is still the
			// snapshot's generation (NU-6 M-3526): a marker
			// re-created by a concurrent Record during the
			// append phase carries the new epoch and must
			// survive this Flush.
			if epoch, exists := a.truncatedGroups[group]; exists && epoch == truncatedSnapshot[group] {
				delete(a.truncatedGroups, group)
				a.memoryBytes -= rowMemoryCost
			}
		}
		a.mu.Unlock()
		if item.foldedLogBytes > 0 {
			if err := a.ring.consumeFoldedLog(group, item.foldedLogBytes); err != nil {
				// This item's row is already appended and its folded
				// log is still on disk, so only the folded-log group
				// is restored for it; every later item is still
				// unappended and must be requeued, not dropped.
				// The log is also marked pendingConsume so the
				// next Flush consumes it without recounting
				// (NU-6 M-3502).
				a.mu.Lock()
				a.pendingConsume[group] = item.foldedLogBytes
				a.restoreFoldedLogGroupLocked(group, item.truncated)
				requeuePending(appends[i+1:])
				a.mu.Unlock()
				return fmt.Errorf("consume flushed folded-key log: %w", err)
			}
		}
		if item.foldedLogGroup {
			a.mu.Lock()
			delete(a.pendingConsume, group)
			remaining, err := a.ring.foldedLogSize(group)
			if err != nil {
				a.restoreFoldedLogGroupLocked(group, item.truncated)
				requeuePending(appends[i+1:])
				a.mu.Unlock()
				return fmt.Errorf("stat remaining folded-key log: %w", err)
			}
			if remaining == 0 {
				if _, exists := a.foldedLogGroups[group]; exists {
					delete(a.foldedLogGroups, group)
					if !group.spill {
						a.memoryBytes -= rowMemoryCost
					}
				}
			} else {
				a.restoreFoldedLogGroupLocked(group, item.truncated)
			}
			a.mu.Unlock()
		}
	}
	// Consume the spill log now that its keys have been counted
	// into this Flush (NU-6 M-3520/M-3523): the spill group never
	// produces evidence rows, so nothing else ever consumed its
	// log — it grew to the folded-log cap, every later spill
	// truncated, and every Flush recounted the whole history. The
	// count is accumulated exactly once, here, on the success
	// path; a failed Flush leaves the log untouched and recounts
	// it (set-based, so still exact) next time.
	if groupsWithLogs[a.spillGroup] > 0 {
		if err := a.ring.consumeFoldedLog(a.spillGroup, groupsWithLogs[a.spillGroup]); err != nil {
			return fmt.Errorf("consume spilled folded-key log: %w", err)
		}
		a.mu.Lock()
		a.spilledOmittedKeys += spillCounted
		if remaining, err := a.ring.foldedLogSize(a.spillGroup); err == nil && remaining == 0 {
			delete(a.foldedLogGroups, a.spillGroup)
		}
		a.mu.Unlock()
	} else if spillCounted > 0 {
		a.mu.Lock()
		a.spilledOmittedKeys += spillCounted
		a.mu.Unlock()
	}
	// Merge the browse offsets sidecar BEFORE the watermark is
	// published below (NU-6 M-3531): the merge used to run only
	// from the deferred call, i.e. after sealedThrough was already
	// visible, so the exporter could read a sealed hour whose
	// offsets had not landed yet. A merge failure is a Flush
	// failure (NU-6 M-3507): the watermark is not published and
	// the caller sees the error instead of a silent offsets loss.
	// The deferred call stays as the failure-path fallback and
	// retries whatever this call could not merge.
	if err := mergeOffsets(); err != nil {
		return errors.Join(recordErr, fmt.Errorf("merge browse offsets sidecar: %w", err))
	}
	a.mu.Lock()
	// F-N-17-61: when recording folded hashes failed during this
	// window (recordErr), some keys were not persisted — advancing
	// sealedThrough would falsely certify the window as complete.
	if recordErr == nil && swapTime.After(a.sealedThrough) {
		a.sealedThrough = swapTime
	}
	a.mu.Unlock()
	return recordErr
}

// SealedThrough returns the flush watermark: observations
// timestamped before it are fully appended to the ring, so an hour
// ending at or before it can no longer gain late folds (design
// SS5.1; clock steps backwards are the accepted residual risk).
func (a *Aggregator) SealedThrough() time.Time {
	if a == nil {
		return time.Time{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sealedThrough
}

func (a *Aggregator) mergeRowLocked(row *Row) {
	k := key{Node: row.NodeID, User: row.UserID, Hour: mustParseHour(row.WindowStartUTC), Domain: row.DestDomain, IP: row.DestIP, Port: row.DestPort, Fact: row.FactSource, Entry: row.EntryMappingID, EntryVer: row.EntryMappingVer, AgentGeneration: row.AgentGeneration}
	if existing := a.rows[k]; existing != nil {
		addRowStats(existing, row)
		a.memoryBytes -= rowMemoryCost
		return
	}
	if a.memoryBytes+rowMemoryCost > MemoryBudget-overflowReserve {
		g := groupKey{
			Node: row.NodeID, User: row.UserID, Hour: row.WindowStartUTC,
			EntryMappingID: row.EntryMappingID, EntryMappingVer: row.EntryMappingVer, AgentGeneration: row.AgentGeneration,
		}
		a.mergeRetryRowIntoOverflowLocked(g, k, row)
		return
	}
	copy := *row
	a.rows[k] = &copy
}

func (a *Aggregator) mergeRetryRowIntoOverflowLocked(g groupKey, k key, row *Row) {
	o := a.overflowRows[g]
	folded := a.foldedKeys[g]
	if _, exists := folded[k]; exists {
		if o == nil {
			// The key is already folded, but its counters
			// still deserve an overflow row (NU-6 M-3498):
			// try to create one before giving up on the
			// stats. The key needs no second charge — it
			// is already counted in folded.
			if a.chargeLocked(rowMemoryCost) {
				o = &Row{
					WindowStartUTC: g.Hour, NodeID: g.Node, UserID: g.User,
					AgentGeneration: g.AgentGeneration, EntryMappingID: g.EntryMappingID,
					EntryMappingVer: g.EntryMappingVer, EvidenceQuality: row.EvidenceQuality, Overflow: true, FirstOff: row.FirstOff, LastOff: row.LastOff,
				}
				a.overflowRows[g] = o
			}
		}
		if o != nil {
			addRowStats(o, row)
			o.OmittedCount = int64(len(folded))
		} else {
			a.foldedStatsDropped++
		}
		a.memoryBytes -= rowMemoryCost
		return
	}
	if o == nil {
		if !a.chargeLocked(rowMemoryCost) {
			a.appendFoldedHashLocked(g, canonicalHash16(k), "append folded-key hash during retry")
			a.foldedStatsDropped++
			a.memoryBytes -= rowMemoryCost
			return
		}
		o = &Row{
			WindowStartUTC: g.Hour, NodeID: g.Node, UserID: g.User,
			AgentGeneration: g.AgentGeneration, EntryMappingID: g.EntryMappingID,
			EntryMappingVer: g.EntryMappingVer, EvidenceQuality: row.EvidenceQuality, Overflow: true, FirstOff: row.FirstOff, LastOff: row.LastOff,
		}
		a.overflowRows[g] = o
	}
	if folded == nil {
		folded = make(map[key]struct{})
		a.foldedKeys[g] = folded
	}
	folded[k] = struct{}{}
	addRowStats(o, row)
	o.OmittedCount = int64(len(folded))
}

func mustParseHour(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

// mergeRowOffsets folds src's first/last offsets into dst (min/max).
func mergeRowOffsets(dst, src *Row) {
	if src.FirstOff < dst.FirstOff {
		dst.FirstOff = src.FirstOff
	}
	if src.LastOff > dst.LastOff {
		dst.LastOff = src.LastOff
	}
}

func addRowStats(dst, src *Row) {
	mergeRowOffsets(dst, src)
	dst.Sessions = addSatInt64(dst.Sessions, src.Sessions)
	dst.Established = addSatInt64(dst.Established, src.Established)
	dst.DialFail = addSatInt64(dst.DialFail, src.DialFail)
	dst.BytesUp = addSatInt64(dst.BytesUp, src.BytesUp)
	dst.BytesDown = addSatInt64(dst.BytesDown, src.BytesDown)
	if src.EvidenceQuality < dst.EvidenceQuality {
		dst.EvidenceQuality = src.EvidenceQuality
	}
}

func CanonicalRows(rows []Row) ([]byte, error) {
	return json.Marshal(rows)
}

func CanonicalHash(rows []Row) string {
	b, _ := CanonicalRows(rows)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
