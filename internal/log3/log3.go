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
	Retention    = 72 * time.Hour
	Capacity     = 128 << 20
	TopK         = 512
	PinTTL       = 6 * time.Hour
	MemoryBudget = 8 << 20
)

var ErrRingFull = errors.New("log3 ring is full")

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
	mu           sync.Mutex
	dir          string
	key          [32]byte
	pins         map[string]time.Time
	pinSpecs     map[string]*pinSpec
	disabled     bool
	appendCount  uint64
	currentBytes int64
	dropped      uint64
}

type pinSpec struct {
	start time.Time
	end   time.Time
	users map[int]bool
	until time.Time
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
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if info, err := entry.Info(); err == nil {
			r.currentBytes += info.Size()
		}
	}
	return r, nil
}

func DisabledRing() *Ring {
	return &Ring{disabled: true, pins: make(map[string]time.Time), pinSpecs: make(map[string]*pinSpec)}
}

func (r *Ring) Dir() string { return r.dir }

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
	path := filepath.Join(r.dir, name)
	if err := os.WriteFile(path, ciphertext, 0600); err != nil {
		if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return errors.Join(err, removeErr)
		}
		return err
	}
	r.currentBytes += recordSize
	r.appendCount++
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
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		st, err := e.Info()
		if err != nil {
			continue
		}
		items = append(items, item{name: e.Name(), mod: st.ModTime(), size: st.Size()})
	}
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
		if remove && r.isPinnedLocked(it.name) {
			remove = false
		}
		if remove {
			if err := os.Remove(filepath.Join(r.dir, it.name)); err == nil {
				r.currentBytes -= it.size
			}
		}
	}
	r.ReleaseExpiredLocked(now)
	return nil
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
	r.pins[commandID+"|"+userSetKey] = time.Now().UTC().Add(PinTTL)
	r.pinSpecs[commandID+"|"+userSetKey] = &pinSpec{start: start, end: end, users: make(map[int]bool), until: time.Now().UTC().Add(PinTTL)}
	return nil
}

// PinSlice pins the matching rows by command/user/window. Files carry no
// plaintext keys, so pinning protects matching encrypted records by time/user.
func (r *Ring) PinSlice(commandID string, userIDs []int, start, end time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := fmt.Sprintf("%s|%d|%d", commandID, start.Unix(), end.Unix())
	until := time.Now().UTC().Add(PinTTL)
	r.pins[key] = until
	users := make(map[int]bool, len(userIDs))
	for _, u := range userIDs {
		users[u] = true
	}
	r.pinSpecs[key] = &pinSpec{start: start, end: end, users: users, until: until}
	return nil
}

func (r *Ring) Unpin(commandID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.pins {
		if k == commandID || strings.HasPrefix(k, commandID+"|") {
			delete(r.pins, k)
		}
	}
	for k := range r.pinSpecs {
		if k == commandID || strings.HasPrefix(k, commandID+"|") {
			delete(r.pinSpecs, k)
		}
	}
}

func (r *Ring) ReleaseExpiredLocked(now time.Time) {
	for k, until := range r.pins {
		if !now.Before(until) {
			delete(r.pins, k)
		}
	}
	for k, pin := range r.pinSpecs {
		if !now.Before(pin.until) {
			delete(r.pinSpecs, k)
		}
	}
}

func (r *Ring) ReleaseExpired(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ReleaseExpiredLocked(now)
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
	Node int
	User int
	Hour string
}

type Aggregator struct {
	mu              sync.Mutex
	ring            *Ring
	rows            map[key]*Row
	overflowRows    map[groupKey]*Row
	nodeID          int
	agentGeneration int
}

func NewAggregator(ring *Ring, nodeID, agentGeneration int) *Aggregator {
	return &Aggregator{ring: ring, rows: make(map[key]*Row), overflowRows: make(map[groupKey]*Row), nodeID: nodeID, agentGeneration: agentGeneration}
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
		if len(a.rows) >= MemoryBudget/512 {
			g := groupKey{Node: obs.NodeID, User: obs.UserID, Hour: obs.Window.Format(time.RFC3339)}
			o := a.overflowRows[g]
			if o == nil {
				o = &Row{WindowStartUTC: g.Hour, NodeID: g.Node, UserID: g.User, AgentGeneration: obs.AgentGeneration, EntryMappingID: obs.EntryMappingID, EntryMappingVer: obs.EntryMappingVer, Overflow: true}
				a.overflowRows[g] = o
			}
			o.OmittedCount++
			o.Sessions += obs.Sessions
			o.Established += obs.Established
			o.DialFail += obs.DialFail
			o.BytesUp += obs.BytesUp
			o.BytesDown += obs.BytesDown
			return
		}
		r = &Row{WindowStartUTC: obs.Window.Format(time.RFC3339), NodeID: obs.NodeID, UserID: obs.UserID, AgentGeneration: obs.AgentGeneration, EntryMappingID: obs.EntryMappingID, EntryMappingVer: obs.EntryMappingVer, DestDomain: obs.DestDomain, DestIP: obs.DestIP, DestPort: obs.DestPort, FactSource: obs.FactSource, EvidenceQuality: obs.EvidenceQuality, Category: ""}
		a.rows[k] = r
	} else if obs.EvidenceQuality < r.EvidenceQuality {
		r.EvidenceQuality = obs.EvidenceQuality
	}
	r.Sessions += obs.Sessions
	r.Established += obs.Established
	r.DialFail += obs.DialFail
	r.BytesUp += obs.BytesUp
	r.BytesDown += obs.BytesDown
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
	a.mu.Lock()
	rows := a.rows
	overflowRows := a.overflowRows
	a.rows = make(map[key]*Row)
	a.overflowRows = make(map[groupKey]*Row)
	a.mu.Unlock()

	groups := make(map[groupKey][]*Row)
	for _, r := range rows {
		g := groupKey{Node: r.NodeID, User: r.UserID, Hour: r.WindowStartUTC}
		groups[g] = append(groups[g], r)
	}
	for g := range overflowRows {
		if _, ok := groups[g]; !ok {
			groups[g] = nil
		}
	}
	type appendItem struct {
		row           Row
		retryRows     []*Row
		retryOverflow *Row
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
		if len(omittedRows) > 0 || budgetOverflow != nil {
			base := (*Row)(nil)
			if len(kept) > 0 {
				base = kept[0]
			} else {
				base = budgetOverflow
			}
			o := *base
			o.DestDomain, o.DestIP, o.DestPort = "", "", 0
			o.FactSource = "requested_ip"
			o.Overflow = true
			o.OmittedCount = int64(len(omittedRows))
			o.Sessions, o.Established, o.DialFail, o.BytesUp, o.BytesDown = 0, 0, 0, 0, 0
			o.Category = ""
			for _, r := range omittedRows {
				o.Sessions += r.Sessions
				o.Established += r.Established
				o.DialFail += r.DialFail
				o.BytesUp += r.BytesUp
				o.BytesDown += r.BytesDown
			}
			if budgetOverflow != nil {
				o.OmittedCount += budgetOverflow.OmittedCount
				o.Sessions += budgetOverflow.Sessions
				o.Established += budgetOverflow.Established
				o.DialFail += budgetOverflow.DialFail
				o.BytesUp += budgetOverflow.BytesUp
				o.BytesDown += budgetOverflow.BytesDown
			}
			appends = append(appends, appendItem{row: o, retryRows: omittedRows, retryOverflow: budgetOverflow})
		}
	}
	for i, item := range appends {
		if err := a.ring.Append(item.row); err != nil {
			a.mu.Lock()
			for _, pending := range appends[i:] {
				for _, row := range pending.retryRows {
					a.mergeRowLocked(row)
				}
				if pending.retryOverflow != nil {
					g := groupKey{Node: pending.retryOverflow.NodeID, User: pending.retryOverflow.UserID, Hour: pending.retryOverflow.WindowStartUTC}
					if existing := a.overflowRows[g]; existing != nil {
						addRowStats(existing, pending.retryOverflow)
					} else {
						copy := *pending.retryOverflow
						a.overflowRows[g] = &copy
					}
				}
			}
			a.mu.Unlock()
			return err
		}
	}
	return nil
}

func (a *Aggregator) mergeRowLocked(row *Row) {
	k := key{Node: row.NodeID, User: row.UserID, Hour: mustParseHour(row.WindowStartUTC), Domain: row.DestDomain, IP: row.DestIP, Port: row.DestPort, Fact: row.FactSource, Entry: row.EntryMappingID, EntryVer: row.EntryMappingVer, AgentGeneration: row.AgentGeneration}
	if existing := a.rows[k]; existing != nil {
		addRowStats(existing, row)
		if row.EvidenceQuality < existing.EvidenceQuality {
			existing.EvidenceQuality = row.EvidenceQuality
		}
		return
	}
	if len(a.rows) >= MemoryBudget/512 {
		g := groupKey{Node: row.NodeID, User: row.UserID, Hour: row.WindowStartUTC}
		o := a.overflowRows[g]
		if o == nil {
			o = &Row{WindowStartUTC: row.WindowStartUTC, NodeID: row.NodeID, UserID: row.UserID, AgentGeneration: row.AgentGeneration, EntryMappingID: row.EntryMappingID, EntryMappingVer: row.EntryMappingVer, Overflow: true}
			a.overflowRows[g] = o
		}
		o.OmittedCount++
		addRowStats(o, row)
		return
	}
	copy := *row
	a.rows[k] = &copy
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
	dst.OmittedCount += src.OmittedCount
}

func CanonicalRows(rows []Row) ([]byte, error) {
	return json.Marshal(rows)
}

func CanonicalHash(rows []Row) string {
	b, _ := CanonicalRows(rows)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
