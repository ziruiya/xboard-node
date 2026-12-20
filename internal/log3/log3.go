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
		if info, err := entry.Info(); err == nil && info.Mode().IsRegular() {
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
	row.Category = ""
	b, err := json.Marshal(row)
	if err != nil {
		return err
	}
	ciphertext, err := Encrypt(r.key, b)
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%020d-%08d-%08d-%08d.bin", hourUnix(row.WindowStartUTC), row.NodeID, row.UserID, time.Now().UnixNano())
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
		return err
	}
	tmpName := tmp.Name()
	removeTemp := true
	fail := func(cause error) error {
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
	closeErr := f.Close()
	if writeErr != nil || n != len(hash) {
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
	if writeErr != nil || n != len(hash) || closeErr != nil {
		return false, errors.Join(writeErr, closeErr, func() error {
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
			_ = os.Remove(path)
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
	hashes [][foldedHashSize]byte
	offset int
}

func extraHashReader(hashes [][foldedHashSize]byte) io.Reader {
	return &foldedHashSliceReader{hashes: hashes}
}

func (r *foldedHashSliceReader) Read(p []byte) (int, error) {
	if r.offset >= len(r.hashes) {
		return 0, io.EOF
	}
	n := 0
	for r.offset < len(r.hashes) && len(p)-n >= foldedHashSize {
		copy(p[n:n+foldedHashSize], r.hashes[r.offset][:])
		n += foldedHashSize
		r.offset++
	}
	return n, nil
}

func (r *Ring) removeCountRunLocked(path string) error {
	delete(r.activeRunFiles, filepath.Base(path))
	info, statErr := os.Stat(path)
	if errors.Is(statErr, os.ErrNotExist) {
		return nil
	}
	if statErr != nil {
		return statErr
	}
	if err := r.remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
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
	oldSize := info.Size()
	if consumed >= oldSize {
		if err := r.remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		r.currentBytes -= oldSize
		return nil
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	buf := make([]byte, 32*1024)
	for readOffset, writeOffset := consumed, int64(0); readOffset < oldSize; {
		n, readErr := f.ReadAt(buf, readOffset)
		if n > 0 {
			if _, err := f.WriteAt(buf[:n], writeOffset); err != nil {
				_ = f.Close()
				return err
			}
			readOffset += int64(n)
			writeOffset += int64(n)
		}
		if readErr != nil {
			// A short final read reports io.EOF together with n > 0:
			// the tail has been moved, so fall through to Truncate
			// while the file is still open (F-N-17-20: truncating a
			// closed file made every partial consume fail).
			if !errors.Is(readErr, io.EOF) {
				_ = f.Close()
				return readErr
			}
			break
		}
	}
	if err := f.Truncate(oldSize - consumed); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if updated, err := os.Stat(path); err == nil && updated.Mode().IsRegular() {
		r.currentBytes += updated.Size() - oldSize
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
	sort.Slice(items, func(i, j int) bool { return items[i].mod.Before(items[j].mod) })
	for _, it := range items {
		remove := false
		if now.Sub(it.mod) >= Retention {
			remove = true
		}
		if ct, err := os.ReadFile(filepath.Join(r.dir, it.name)); err == nil {
			if pt, err := Decrypt(r.key, ct); err == nil {
				var row Row
				if json.Unmarshal(pt, &row) == nil {
					if t, err := time.Parse(time.RFC3339, row.WindowStartUTC); err == nil && now.Sub(t) >= Retention {
						remove = true
					}
				}
			}
		}
		if r.currentBytes+needed > Capacity {
			remove = true
		}
		if remove && r.nonEvictableLocked(it.name) {
			remove = false
		}
		if remove {
			if err := os.Remove(filepath.Join(r.dir, it.name)); err == nil {
				r.currentBytes -= it.size
			}
		}
	}
	if len(expiredPins) > 0 {
		if err := r.savePinsLocked(); err != nil {
			restoreExpired()
			return err
		}
	}
	return nil
}

func (r *Ring) nonEvictableLocked(name string) bool {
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
		return true
	}
	if name == ".spill.log" {
		return true
	}
	return r.isPinnedLocked(name)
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

func (r *Ring) Pin(commandID, userSetKey string, start, end time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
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
	key := r.pinKey(commandID, start, end)
	if until, exists := r.pins[key]; exists && time.Now().UTC().Before(until) {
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
	if pin == nil || pin.payload == nil {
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
		return fmt.Errorf("decrypt persisted ring log pins: %w", err)
	}
	var persisted persistedPins
	if err := json.Unmarshal(plaintext, &persisted); err != nil {
		return fmt.Errorf("parse persisted ring log pins: %w", err)
	}
	expired := false
	for _, entry := range persisted.Pins {
		if entry.Key == "" || entry.CommandID == "" || entry.End.Before(entry.Start) {
			return fmt.Errorf("invalid persisted ring log pin %q", entry.Key)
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
	if expired {
		return r.savePinsLocked()
	}
	return nil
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
		if tmp != nil {
			err := tmp.Close()
			tmp = nil
			if err != nil {
				return err
			}
		}
		if err := r.remove(tmpName); err != nil && !errors.Is(err, os.ErrNotExist) {
			if info, statErr := os.Stat(tmpName); statErr == nil && info.Mode().IsRegular() {
				r.currentBytes += info.Size() - tempSize
			} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
				return errors.Join(err, statErr)
			}
			return err
		}
		r.currentBytes -= tempSize
		return nil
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

func (r *Ring) CoverageHours(now time.Time) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	hours := make(map[int64]bool)
	entries, _ := os.ReadDir(r.dir)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ct, err := os.ReadFile(filepath.Join(r.dir, e.Name()))
		if err != nil {
			continue
		}
		pt, err := Decrypt(r.key, ct)
		if err != nil {
			continue
		}
		var row Row
		if json.Unmarshal(pt, &row) == nil {
			if t, err := time.Parse(time.RFC3339, row.WindowStartUTC); err == nil && t.After(now.Add(-Retention)) && !t.After(now) {
				hours[t.Unix()/3600] = true
			}
		}
	}
	return len(hours)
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
	truncatedGroups map[groupKey]struct{}
	recordErr       error
	// sealedThrough is published by Flush only after a swapped table
	// has been appended to the ring in full: every observation
	// timestamped before it is durable in the ring.
	sealedThrough time.Time
	// lateSealedDropped counts observations Record refused because
	// their hour was already sealed (see Record).
	lateSealedDropped int64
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
		truncatedGroups: make(map[groupKey]struct{}),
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
		TruncatedGroups:    make([]TruncatedGroup, 0, len(a.truncatedGroups)),
		SpillGroup:         spillGroupStats(a.spillGroup),
		SpilledOmittedKeys: a.spilledOmittedKeys,
		LateSealedDropped:  a.lateSealedDropped,
		MemoryBytes:        a.memoryBytes, MemoryBudgetBytes: MemoryBudget,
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
	for _, ip := range obs.ResolvedIPs {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		res := obs
		res.DestDomain = ""
		res.DestIP = ip
		res.FactSource = "resolved_ip"
		res.ResolvedIPs = nil
		a.recordLocked(res, off)
	}
}

func (a *Aggregator) recordLocked(obs Observation, off int) {
	if !validFact(obs.FactSource) {
		return
	}
	if obs.FactSource == "dns_query" && obs.DestDomain == "" {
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
	r.Sessions += obs.Sessions
	r.Established += obs.Established
	r.DialFail += obs.DialFail
	r.BytesUp += obs.BytesUp
	r.BytesDown += obs.BytesDown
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

func (a *Aggregator) recordFoldedAppendLocked(g groupKey, err error, context string) {
	if errors.Is(err, ErrFoldedLogTruncated) {
		a.foldedLogGroups[g] = true
		if _, exists := a.truncatedGroups[g]; !exists {
			if a.chargeLocked(rowMemoryCost) {
				a.truncatedGroups[g] = struct{}{}
			} else {
				a.foldedLogGroups[a.spillGroup] = true
			}
			nlog.Core().Warn("ring log folded-key log truncated; omitted_count is a lower bound",
				"node_id", g.Node, "user_id", g.User, "window_start_utc", g.Hour,
				"entry_mapping_id", g.EntryMappingID, "entry_mapping_version", g.EntryMappingVer,
				"agent_generation", g.AgentGeneration)
		}
		return
	}
	if err != nil {
		a.recordErr = errors.Join(a.recordErr, fmt.Errorf("%s: %w", context, err))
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
		return
	}
	o.OmittedCount = int64(len(folded))
	if obs.EvidenceQuality < o.EvidenceQuality {
		o.EvidenceQuality = obs.EvidenceQuality
	}
	mergeRowOffsets(o, &Row{FirstOff: off, LastOff: off})
	o.Sessions += obs.Sessions
	o.Established += obs.Established
	o.DialFail += obs.DialFail
	o.BytesUp += obs.BytesUp
	o.BytesDown += obs.BytesDown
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
	for g := range groups {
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
	a.spilledOmittedKeys = omittedCounts[a.spillGroup]
	hasSpilledKeys := a.spilledOmittedKeys > 0
	overflowRows := a.overflowRows
	foldedKeys := a.foldedKeys
	foldedLogGroups := make(map[groupKey]bool, len(a.foldedLogGroups))
	for g, truncated := range a.foldedLogGroups {
		foldedLogGroups[g] = truncated
	}
	// Snapshot truncatedGroups while a.mu is still held: the appends
	// loop below runs unlocked, and reading the live map there raced
	// with concurrent Record writes (F-N-17-53).
	truncatedSnapshot := make(map[groupKey]bool, len(a.truncatedGroups))
	for g := range a.truncatedGroups {
		truncatedSnapshot[g] = true
	}
	recordErr := a.recordErr
	a.rows = make(map[key]*Row)
	a.overflowRows = make(map[groupKey]*Row)
	a.foldedKeys = make(map[groupKey]map[key]struct{})
	a.recordErr = nil
	swapTime := time.Now()
	a.mu.Unlock()
	browseOff := make(map[int64]map[string][2]int)
	defer func() {
		for hour, entries := range browseOff {
			if err := mergeBrowseOffsetsFile(a.ring.Dir(), hour, entries); err != nil {
				nlog.Core().Warn("browse offsets sidecar write failed", "error", err.Error())
			}
		}
	}()
	if hasSpilledKeys {
		nlog.Core().Warn("ring log folded keys omitted from evidence rows due to spill group",
			"spilled_omitted_keys", omittedCounts[a.spillGroup])
	}

	type appendItem struct {
		row             Row
		retryRows       []*Row
		retryOverflow   *Row
		retryFoldedKeys map[key]struct{}
		foldedLogBytes  int64
		foldedLogGroup  bool
		truncated       bool
	}
	var appends []appendItem
	for g := range groups {
		if g.spill {
			continue
		}
		kept := keptRows[g]
		omittedRows := omittedRowsByGroup[g]
		for _, r := range kept {
			appends = append(appends, appendItem{row: *r, retryRows: []*Row{r}})
		}
		budgetOverflow := overflowRows[g]
		truncated := truncatedSnapshot[g] || foldedLogGroups[g]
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
				o.Sessions += r.Sessions
				o.Established += r.Established
				o.DialFail += r.DialFail
				o.BytesUp += r.BytesUp
				o.BytesDown += r.BytesDown
			}
			if budgetOverflow != nil {
				mergeOff(budgetOverflow)
				if budgetOverflow.EvidenceQuality < o.EvidenceQuality {
					o.EvidenceQuality = budgetOverflow.EvidenceQuality
				}
				o.Sessions += budgetOverflow.Sessions
				o.Established += budgetOverflow.Established
				o.DialFail += budgetOverflow.DialFail
				o.BytesUp += budgetOverflow.BytesUp
				o.BytesDown += budgetOverflow.BytesDown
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
			if item.retryOverflow != nil {
				g := a.groupKeyFromRow(*item.retryOverflow)
				if existing := a.overflowRows[g]; existing != nil {
					addRowStats(existing, item.retryOverflow)
					a.memoryBytes -= rowMemoryCost
				} else {
					copy := *item.retryOverflow
					a.overflowRows[g] = &copy
				}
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
				}
				a.overflowRows[g].OmittedCount = int64(len(a.foldedKeys[g]))
			}
			if item.foldedLogGroup {
				g := a.groupKeyFromRow(item.row)
				a.restoreFoldedLogGroupLocked(g, item.truncated)
			}
		}
	}
	for i, item := range appends {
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
		group := a.groupKeyFromRow(item.row)
		a.memoryBytes -= charges * rowMemoryCost
		if item.truncated {
			g := group
			if _, exists := a.truncatedGroups[g]; exists {
				delete(a.truncatedGroups, g)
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
				a.mu.Lock()
				a.restoreFoldedLogGroupLocked(group, item.truncated)
				requeuePending(appends[i+1:])
				a.mu.Unlock()
				return fmt.Errorf("consume flushed folded-key log: %w", err)
			}
		}
		if item.foldedLogGroup {
			a.mu.Lock()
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
		if o != nil {
			addRowStats(o, row)
			o.OmittedCount = int64(len(folded))
		}
		a.memoryBytes -= rowMemoryCost
		return
	}
	if o == nil {
		if !a.chargeLocked(rowMemoryCost) {
			a.appendFoldedHashLocked(g, canonicalHash16(k), "append folded-key hash during retry")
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
	dst.Sessions += src.Sessions
	dst.Established += src.Established
	dst.DialFail += src.DialFail
	dst.BytesUp += src.BytesUp
	dst.BytesDown += src.BytesDown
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
