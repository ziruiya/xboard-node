package log3

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	mu          sync.Mutex
	dir         string
	key         [32]byte
	pins        map[string]time.Time
	pinSpecs    map[string]*pinSpec
	disabled    bool
	appendCount uint64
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
	return &Ring{dir: dir, key: key, pins: make(map[string]time.Time), pinSpecs: make(map[string]*pinSpec)}, nil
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
	if err := os.WriteFile(filepath.Join(r.dir, name), ciphertext, 0600); err != nil {
		return err
	}
	r.appendCount++
	if r.appendCount%4096 == 0 {
		return r.evictLocked(time.Now().UTC())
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
	var total int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		st, err := e.Info()
		if err != nil {
			continue
		}
		items = append(items, item{name: e.Name(), mod: st.ModTime(), size: st.Size()})
		total += st.Size()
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
		if total >= Capacity && !r.isPinnedLocked(it.name) {
			remove = true
		}
		if remove {
			if err := os.Remove(filepath.Join(r.dir, it.name)); err == nil {
				total -= it.size
			}
		}
	}
	r.ReleaseExpiredLocked(now)
	return nil
}

func (r *Ring) isPinnedLocked(name string) bool {
	ct, err := os.ReadFile(filepath.Join(r.dir, name))
	if err != nil {
		return false
	}
	pt, err := Decrypt(r.key, ct)
	if err != nil {
		return false
	}
	var row Row
	if json.Unmarshal(pt, &row) != nil {
		return false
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
	var rows []Row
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
		if err := json.Unmarshal(pt, &row); err != nil {
			continue
		}
		ts, err := time.Parse(time.RFC3339, row.WindowStartUTC)
		if err != nil {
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
	var n int64
	entries, _ := os.ReadDir(r.dir)
	for _, e := range entries {
		if st, err := e.Info(); err == nil {
			n += st.Size()
		}
	}
	return n
}

type key struct {
	Node     int
	User     int
	Hour     time.Time
	Domain   string
	IP       string
	Port     int
	Fact     string
	Entry    int
	EntryVer int
}

type Aggregator struct {
	mu              sync.Mutex
	ring            *Ring
	rows            map[key]*Row
	memoryBytes     int
	overflowMode    bool
	nodeID          int
	agentGeneration int
}

func NewAggregator(ring *Ring, nodeID, agentGeneration int) *Aggregator {
	return &Aggregator{ring: ring, rows: make(map[key]*Row), nodeID: nodeID, agentGeneration: agentGeneration}
}

func (a *Aggregator) Record(obs Observation) {
	if a == nil || a.ring == nil || a.ring.disabled {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.memoryBytes >= MemoryBudget {
		a.overflowMode = true
	}
	if a.overflowMode && len(a.rows) >= TopK*64 {
		return
	}
	obs.Window = HourStart(obs.Window)
	if obs.EvidenceQuality == 0 {
		obs.EvidenceQuality = 1
	}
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
	if obs.FactSource == "dns_query" {
		for k, r := range a.rows {
			if k.Hour.Equal(obs.Window) && k.User == obs.UserID && k.Domain == obs.DestDomain && r.FactSource == "requested_domain" {
				return
			}
		}
	}
	if obs.FactSource == "requested_domain" {
		for k, r := range a.rows {
			if k.Hour.Equal(obs.Window) && k.User == obs.UserID && k.Domain == obs.DestDomain && r.FactSource == "dns_query" {
				delete(a.rows, k)
				a.memoryBytes -= 512
			}
		}
	}
	k := key{Node: obs.NodeID, User: obs.UserID, Hour: obs.Window, Domain: obs.DestDomain, IP: obs.DestIP, Port: obs.DestPort, Fact: obs.FactSource, Entry: obs.EntryMappingID, EntryVer: obs.EntryMappingVer}
	r := a.rows[k]
	if r == nil {
		r = &Row{WindowStartUTC: obs.Window.Format(time.RFC3339), NodeID: obs.NodeID, UserID: obs.UserID, AgentGeneration: obs.AgentGeneration, EntryMappingID: obs.EntryMappingID, EntryMappingVer: obs.EntryMappingVer, DestDomain: obs.DestDomain, DestIP: obs.DestIP, DestPort: obs.DestPort, FactSource: obs.FactSource, EvidenceQuality: obs.EvidenceQuality, Category: ""}
		a.rows[k] = r
		a.memoryBytes += 512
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
	defer a.mu.Unlock()
	groups := make(map[string][]*Row)
	for _, r := range a.rows {
		g := fmt.Sprintf("%d|%d|%s", r.NodeID, r.UserID, r.WindowStartUTC)
		groups[g] = append(groups[g], r)
	}
	for _, rs := range groups {
		sort.Slice(rs, func(i, j int) bool { return rs[i].BytesUp+rs[i].BytesDown > rs[j].BytesUp+rs[j].BytesDown })
		kept := rs
		omitted := 0
		if len(rs) > TopK {
			kept = rs[:TopK]
			omitted = len(rs) - TopK
		}
		for _, r := range kept {
			if err := a.ring.Append(*r); err != nil {
				return err
			}
		}
		if omitted > 0 {
			totalBytes := int64(0)
			overflow := kept
			if len(rs) > TopK {
				overflow = rs[TopK:]
			}
			for _, r := range overflow {
				totalBytes += r.BytesUp + r.BytesDown
			}
			o := *kept[0]
			o.DestDomain = ""
			o.DestIP = ""
			o.DestPort = 0
			o.FactSource = "requested_ip"
			o.Overflow = true
			o.OmittedCount = int64(omitted)
			o.Sessions = 0
			o.Established = 0
			o.DialFail = 0
			o.BytesUp = 0
			o.BytesDown = 0
			o.Category = ""
			if err := a.ring.Append(o); err != nil {
				return err
			}
		}
	}
	a.rows = make(map[key]*Row)
	a.memoryBytes = 0
	return nil
}

func CanonicalRows(rows []Row) ([]byte, error) {
	return json.Marshal(rows)
}

func CanonicalHash(rows []Row) string {
	b, _ := CanonicalRows(rows)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func ParseDestination(meta interface{}) (domain, ip string, port int) {
	v := fmt.Sprintf("%v", meta)
	_ = v
	return "", "", 0
}
