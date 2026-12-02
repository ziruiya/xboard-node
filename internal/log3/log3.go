package log3

import (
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
)

const (
	Retention       = 72 * time.Hour
	Capacity        = 128 << 20
	TopK            = 512
	PinTTL          = 6 * time.Hour
	MemoryBudget    = 8 << 20
	overflowReserve = MemoryBudget / 4
	rowMemoryCost   = 512
	foldedHashSize  = 16
	foldedLogLimit  = 1_000_000
)

var ErrRingFull = errors.New("log3 ring is full")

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
	mu              sync.Mutex
	dir             string
	key             [32]byte
	pins            map[string]time.Time
	pinSpecs        map[string]*pinSpec
	disabled        bool
	appendCount     uint64
	currentBytes    int64
	dropped         uint64
	accountingReady bool
	removeFile      func(string) error
	renameFile      func(string, string) error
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
	r := &Ring{dir: dir, key: key, pins: make(map[string]time.Time), pinSpecs: make(map[string]*pinSpec)}
	if err := r.loadPinsLocked(time.Now().UTC()); err != nil {
		return nil, err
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
	if r.currentBytes+recordSize > Capacity {
		if err := r.evictForAppendLocked(time.Now().UTC(), recordSize); err != nil {
			return err
		}
		if r.currentBytes+recordSize > Capacity {
			r.dropped++
			return ErrRingFull
		}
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

func canonicalHash16(v interface{}) [foldedHashSize]byte {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	var out [foldedHashSize]byte
	copy(out[:], sum[:foldedHashSize])
	return out
}

func foldedLogName(g groupKey) string {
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
	if size/foldedHashSize >= foldedLogLimit {
		return false, nil
	}
	if r.currentBytes+foldedHashSize > Capacity {
		if err := r.evictForAppendLocked(time.Now().UTC(), foldedHashSize); err != nil {
			return false, err
		}
		if r.currentBytes+foldedHashSize > Capacity {
			return false, ErrRingFull
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return false, err
	}
	n, writeErr := f.Write(hash[:])
	closeErr := f.Close()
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

func (r *Ring) readFoldedHashes(g groupKey, size int64) (map[[foldedHashSize]byte]struct{}, error) {
	hashes := make(map[[foldedHashSize]byte]struct{})
	if size <= 0 {
		return hashes, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	f, err := os.Open(filepath.Join(r.dir, foldedLogName(g)))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries := size / foldedHashSize
	var hash [foldedHashSize]byte
	for i := int64(0); i < entries; i++ {
		if _, err := io.ReadFull(f, hash[:]); err != nil {
			return nil, err
		}
		hashes[hash] = struct{}{}
	}
	return hashes, nil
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
			_ = f.Close()
			if !errors.Is(readErr, io.EOF) {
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
	if err := r.ReleaseExpiredLocked(now); err != nil {
		return err
	}
	entries, err := os.ReadDir(r.dir)
	if err != nil {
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
	return nil
}

func (r *Ring) nonEvictableLocked(name string) bool {
	if name == pinStateFilename && len(r.pinSpecs) > 0 {
		return true
	}
	if strings.HasPrefix(name, ".folded-") && strings.HasSuffix(name, ".log") {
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
		return nil, fmt.Errorf("log3 pin not found for command %q", commandID)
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
	removedPins := make(map[string]time.Time)
	removedSpecs := make(map[string]*pinSpec)
	for k, until := range r.pins {
		if !now.Before(until) {
			removedPins[k] = until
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
		return fmt.Errorf("read persisted log3 pins: %w", err)
	}
	plaintext, err := Decrypt(r.key, ciphertext)
	if err != nil {
		return fmt.Errorf("decrypt persisted log3 pins: %w", err)
	}
	var persisted persistedPins
	if err := json.Unmarshal(plaintext, &persisted); err != nil {
		return fmt.Errorf("parse persisted log3 pins: %w", err)
	}
	expired := false
	for _, entry := range persisted.Pins {
		if entry.Key == "" || entry.CommandID == "" || entry.End.Before(entry.Start) {
			return fmt.Errorf("invalid persisted log3 pin %q", entry.Key)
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
		return fmt.Errorf("marshal persisted log3 pins: %w", err)
	}
	ciphertext, err := Encrypt(r.key, plaintext)
	if err != nil {
		return fmt.Errorf("encrypt persisted log3 pins: %w", err)
	}
	tmp, err := os.CreateTemp(r.dir, ".pins-*.tmp")
	if err != nil {
		return fmt.Errorf("create persisted log3 pin file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set persisted log3 pin permissions: %w", err)
	}
	if _, err := tmp.Write(ciphertext); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write persisted log3 pins: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync persisted log3 pins: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close persisted log3 pins: %w", err)
	}
	pinPath := filepath.Join(r.dir, pinStateFilename)
	oldSize := int64(0)
	if info, err := os.Stat(pinPath); err == nil && info.Mode().IsRegular() {
		oldSize = info.Size()
	}
	if err := r.rename(tmpName, pinPath); err != nil {
		return fmt.Errorf("replace persisted log3 pins: %w", err)
	}
	if r.accountingReady {
		if info, err := os.Stat(pinPath); err == nil && info.Mode().IsRegular() {
			r.currentBytes += info.Size() - oldSize
		}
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
}

type Aggregator struct {
	mu              sync.Mutex
	flushMu         sync.Mutex
	ring            *Ring
	rows            map[key]*Row
	overflowRows    map[groupKey]*Row
	foldedKeys      map[groupKey]map[key]struct{}
	foldedLogGroups map[groupKey]struct{}
	recordErr       error
	// Every stored row, overflow accumulator, and folded key is charged exactly once
	// from Record until its successful Append or final drop.
	memoryBytes     int
	nodeID          int
	agentGeneration int
}

func NewAggregator(ring *Ring, nodeID, agentGeneration int) *Aggregator {
	return &Aggregator{
		ring: ring, rows: make(map[key]*Row), overflowRows: make(map[groupKey]*Row),
		foldedKeys: make(map[groupKey]map[key]struct{}), foldedLogGroups: make(map[groupKey]struct{}),
		nodeID: nodeID, agentGeneration: agentGeneration,
	}
}

func (a *Aggregator) Record(obs Observation) {
	if a == nil || a.ring == nil || a.ring.disabled {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	obs.Window = HourStart(obs.Window)
	if obs.NodeID == 0 {
		obs.NodeID = a.nodeID
	}
	if obs.AgentGeneration == 0 {
		obs.AgentGeneration = a.agentGeneration
	}
	a.recordLocked(obs)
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
		a.recordLocked(res)
	}
}

func (a *Aggregator) recordLocked(obs Observation) {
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
			a.foldLocked(g, k, obs)
			return
		}
		r = &Row{WindowStartUTC: obs.Window.Format(time.RFC3339), NodeID: obs.NodeID, UserID: obs.UserID, AgentGeneration: obs.AgentGeneration, EntryMappingID: obs.EntryMappingID, EntryMappingVer: obs.EntryMappingVer, DestDomain: obs.DestDomain, DestIP: obs.DestIP, DestPort: obs.DestPort, FactSource: obs.FactSource, EvidenceQuality: obs.EvidenceQuality, Category: ""}
		a.rows[k] = r
		a.memoryBytes += rowMemoryCost
	} else if obs.EvidenceQuality < r.EvidenceQuality {
		r.EvidenceQuality = obs.EvidenceQuality
	}
	r.Sessions += obs.Sessions
	r.Established += obs.Established
	r.DialFail += obs.DialFail
	r.BytesUp += obs.BytesUp
	r.BytesDown += obs.BytesDown
}

func (a *Aggregator) foldLocked(g groupKey, k key, obs Observation) {
	o := a.overflowRows[g]
	folded := a.foldedKeys[g]
	_, seen := folded[k]
	if o == nil && a.memoryBytes+rowMemoryCost <= MemoryBudget {
		o = &Row{
			WindowStartUTC: g.Hour, NodeID: g.Node, UserID: g.User,
			AgentGeneration: g.AgentGeneration, EntryMappingID: g.EntryMappingID,
			EntryMappingVer: g.EntryMappingVer, EvidenceQuality: obs.EvidenceQuality, Overflow: true,
		}
		a.overflowRows[g] = o
		a.memoryBytes += rowMemoryCost
	}
	if !seen {
		if a.memoryBytes+rowMemoryCost <= MemoryBudget {
			if folded == nil {
				folded = make(map[key]struct{})
				a.foldedKeys[g] = folded
			}
			folded[k] = struct{}{}
			a.memoryBytes += rowMemoryCost
		} else {
			appended, err := a.ring.appendFoldedHash(g, canonicalHash16(k))
			if err != nil {
				a.recordErr = errors.Join(a.recordErr, fmt.Errorf("append folded-key hash: %w", err))
			} else if appended {
				a.foldedLogGroups[g] = struct{}{}
			}
		}
	}
	if o == nil {
		return
	}
	o.OmittedCount = int64(len(folded))
	if obs.EvidenceQuality < o.EvidenceQuality {
		o.EvidenceQuality = obs.EvidenceQuality
	}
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
	groupsWithLogs := make(map[groupKey]int64, len(a.foldedLogGroups))
	logHashes := make(map[groupKey]map[[foldedHashSize]byte]struct{}, len(a.foldedLogGroups))
	for g := range a.foldedLogGroups {
		size, err := a.ring.foldedLogSize(g)
		if err != nil {
			a.mu.Unlock()
			return fmt.Errorf("stat folded-key log: %w", err)
		}
		hashes, err := a.ring.readFoldedHashes(g, size)
		if err != nil {
			a.mu.Unlock()
			return fmt.Errorf("read folded-key log: %w", err)
		}
		groupsWithLogs[g] = size
		logHashes[g] = hashes
	}
	rows := a.rows
	overflowRows := a.overflowRows
	foldedKeys := a.foldedKeys
	foldedLogGroups := a.foldedLogGroups
	recordErr := a.recordErr
	a.rows = make(map[key]*Row)
	a.overflowRows = make(map[groupKey]*Row)
	a.foldedKeys = make(map[groupKey]map[key]struct{})
	a.foldedLogGroups = make(map[groupKey]struct{})
	a.recordErr = nil
	a.mu.Unlock()

	groups := make(map[groupKey][]*Row)
	for _, r := range rows {
		g := groupKey{
			Node: r.NodeID, User: r.UserID, Hour: r.WindowStartUTC,
			EntryMappingID: r.EntryMappingID, EntryMappingVer: r.EntryMappingVer, AgentGeneration: r.AgentGeneration,
		}
		groups[g] = append(groups[g], r)
	}
	for g := range overflowRows {
		if _, ok := groups[g]; !ok {
			groups[g] = nil
		}
	}
	for g := range foldedKeys {
		if _, ok := groups[g]; !ok {
			groups[g] = nil
		}
	}
	for g := range foldedLogGroups {
		if _, ok := groups[g]; !ok {
			groups[g] = nil
		}
	}
	type appendItem struct {
		row             Row
		retryRows       []*Row
		retryOverflow   *Row
		retryFoldedKeys map[key]struct{}
		foldedLogBytes  int64
	}
	var appends []appendItem
	for g, rs := range groups {
		sort.Slice(rs, func(i, j int) bool { return rs[i].BytesUp+rs[i].BytesDown > rs[j].BytesUp+rs[j].BytesDown })
		kept := rs
		omittedRows := []*Row(nil)
		if len(rs) > TopK {
			kept = rs[:TopK]
			omittedRows = rs[TopK:]
		}
		for _, r := range kept {
			appends = append(appends, appendItem{row: *r, retryRows: []*Row{r}})
		}
		budgetOverflow := overflowRows[g]
		if len(omittedRows) > 0 || budgetOverflow != nil || len(foldedKeys[g]) > 0 || groupsWithLogs[g] > 0 {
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
			o.OmittedCount = int64(len(omittedRows))
			o.Sessions, o.Established, o.DialFail, o.BytesUp, o.BytesDown = 0, 0, 0, 0, 0
			o.Category = ""
			for _, r := range omittedRows {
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
				if budgetOverflow.EvidenceQuality < o.EvidenceQuality {
					o.EvidenceQuality = budgetOverflow.EvidenceQuality
				}
				o.Sessions += budgetOverflow.Sessions
				o.Established += budgetOverflow.Established
				o.DialFail += budgetOverflow.DialFail
				o.BytesUp += budgetOverflow.BytesUp
				o.BytesDown += budgetOverflow.BytesDown
			}
			omittedHashes := make(map[[foldedHashSize]byte]struct{}, len(omittedRows)+len(foldedKeys[g]))
			for foldedKey := range foldedKeys[g] {
				omittedHashes[canonicalHash16(foldedKey)] = struct{}{}
			}
			for _, row := range omittedRows {
				omittedKey := key{
					Node: row.NodeID, User: row.UserID, Hour: mustParseHour(row.WindowStartUTC),
					Domain: row.DestDomain, IP: row.DestIP, Port: row.DestPort, Fact: row.FactSource,
					Entry: row.EntryMappingID, EntryVer: row.EntryMappingVer, AgentGeneration: row.AgentGeneration,
				}
				omittedHashes[canonicalHash16(omittedKey)] = struct{}{}
			}
			for hash := range logHashes[g] {
				omittedHashes[hash] = struct{}{}
			}
			o.OmittedCount = int64(len(omittedHashes))
			appends = append(appends, appendItem{
				row: o, retryRows: omittedRows, retryOverflow: budgetOverflow,
				retryFoldedKeys: foldedKeys[g], foldedLogBytes: groupsWithLogs[g],
			})
		}
	}
	for i, item := range appends {
		if err := a.ring.Append(item.row); err != nil {
			a.mu.Lock()
			a.recordErr = errors.Join(a.recordErr, recordErr)
			for _, pending := range appends[i:] {
				for _, row := range pending.retryRows {
					a.mergeRowLocked(row)
				}
				if pending.retryOverflow != nil {
					g := groupKey{
						Node: pending.retryOverflow.NodeID, User: pending.retryOverflow.UserID,
						Hour: pending.retryOverflow.WindowStartUTC, EntryMappingID: pending.retryOverflow.EntryMappingID,
						EntryMappingVer: pending.retryOverflow.EntryMappingVer, AgentGeneration: pending.retryOverflow.AgentGeneration,
					}
					if existing := a.overflowRows[g]; existing != nil {
						addRowStats(existing, pending.retryOverflow)
						a.memoryBytes -= rowMemoryCost
					} else {
						copy := *pending.retryOverflow
						a.overflowRows[g] = &copy
					}
					if len(pending.retryFoldedKeys) > 0 {
						if a.foldedKeys[g] == nil {
							a.foldedKeys[g] = make(map[key]struct{}, len(pending.retryFoldedKeys))
						}
						for foldedKey := range pending.retryFoldedKeys {
							if _, exists := a.foldedKeys[g][foldedKey]; exists {
								a.memoryBytes -= rowMemoryCost
							} else {
								a.foldedKeys[g][foldedKey] = struct{}{}
							}
						}
					}
					a.overflowRows[g].OmittedCount = int64(len(a.foldedKeys[g]))
				}
				if pending.foldedLogBytes > 0 {
					g := groupKey{
						Node: pending.row.NodeID, User: pending.row.UserID, Hour: pending.row.WindowStartUTC,
						EntryMappingID: pending.row.EntryMappingID, EntryMappingVer: pending.row.EntryMappingVer,
						AgentGeneration: pending.row.AgentGeneration,
					}
					a.foldedLogGroups[g] = struct{}{}
				}
			}
			a.mu.Unlock()
			return err
		}
		a.mu.Lock()
		charges := len(item.retryRows) + len(item.retryFoldedKeys)
		if item.retryOverflow != nil {
			charges++
		}
		a.memoryBytes -= charges * rowMemoryCost
		a.mu.Unlock()
		if item.foldedLogBytes > 0 {
			g := groupKey{
				Node: item.row.NodeID, User: item.row.UserID, Hour: item.row.WindowStartUTC,
				EntryMappingID: item.row.EntryMappingID, EntryMappingVer: item.row.EntryMappingVer,
				AgentGeneration: item.row.AgentGeneration,
			}
			if err := a.ring.consumeFoldedLog(g, item.foldedLogBytes); err != nil {
				return fmt.Errorf("consume flushed folded-key log: %w", err)
			}
		}
	}
	return recordErr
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
		if a.memoryBytes+rowMemoryCost > MemoryBudget {
			appended, err := a.ring.appendFoldedHash(g, canonicalHash16(k))
			if err != nil {
				a.recordErr = errors.Join(a.recordErr, fmt.Errorf("append folded-key hash during retry: %w", err))
			} else if appended {
				a.foldedLogGroups[g] = struct{}{}
			}
			a.memoryBytes -= rowMemoryCost
			return
		}
		o = &Row{
			WindowStartUTC: g.Hour, NodeID: g.Node, UserID: g.User,
			AgentGeneration: g.AgentGeneration, EntryMappingID: g.EntryMappingID,
			EntryMappingVer: g.EntryMappingVer, EvidenceQuality: row.EvidenceQuality, Overflow: true,
		}
		a.overflowRows[g] = o
		a.memoryBytes += rowMemoryCost
	}
	if a.memoryBytes+rowMemoryCost <= MemoryBudget {
		if folded == nil {
			folded = make(map[key]struct{})
			a.foldedKeys[g] = folded
		}
		folded[k] = struct{}{}
	} else {
		appended, err := a.ring.appendFoldedHash(g, canonicalHash16(k))
		if err != nil {
			a.recordErr = errors.Join(a.recordErr, fmt.Errorf("append folded-key hash during retry: %w", err))
		} else if appended {
			a.foldedLogGroups[g] = struct{}{}
		}
		a.memoryBytes -= rowMemoryCost
	}
	addRowStats(o, row)
	o.OmittedCount = int64(len(folded))
}

func mustParseHour(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

func addRowStats(dst, src *Row) {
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
