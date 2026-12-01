package diagnostics

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math"
	"math/bits"
	"net/netip"
	"sort"
	"time"
)

const (
	HLLPrecision        = 9
	HLLRegisters        = 1 << HLLPrecision
	SpaceSavingCapacity = 64
	MaxForensicUsers    = 1024
	// ForensicShardMaxBytes is a fixed in-process shard ceiling (roughly
	// 256 KiB). It is the queue's and shard's single forensic row budget.
	ForensicShardMaxBytes = 256 << 10
)

type HyperLogLog struct {
	reg [HLLRegisters]uint8
}

func (h *HyperLogLog) Add(key []byte) {
	sum := sha256.Sum256(key)
	x := binary.LittleEndian.Uint64(sum[:8])
	idx := x >> (64 - HLLPrecision)
	w := x & ((uint64(1) << (64 - HLLPrecision)) - 1)
	rank := uint8(64 - HLLPrecision + 1)
	if w != 0 {
		rank = uint8(64 - HLLPrecision - bits.Len64(w) + 1)
	}
	if rank > h.reg[idx] {
		h.reg[idx] = rank
	}
}

func bitsLeadingZero64(v uint64) int {
	n := 0
	if v == 0 {
		return 64
	}
	for v&(uint64(1)<<63) == 0 {
		n++
		v <<= 1
	}
	return n
}

// Estimate applies sparse Linear Counting below a 20% register
// occupancy threshold, and the standard HLL correction above it.
func (h *HyperLogLog) Estimate() uint64 {
	zero := 0
	sum := 0.0
	for _, r := range h.reg {
		if r == 0 {
			zero++
		}
		sum += math.Pow(2, -float64(r))
	}
	alpha := 0.7213 / (1 + 1.079/float64(HLLRegisters))
	var estimate float64
	if float64(zero)/float64(HLLRegisters) >= 0.20 {
		estimate = float64(HLLRegisters) * math.Log(float64(HLLRegisters)/float64(zero))
	} else {
		estimate = alpha * float64(HLLRegisters) * float64(HLLRegisters) / sum
	}
	if estimate < 0 {
		estimate = 0
	}
	return uint64(math.Round(estimate))
}

type ssCounter struct {
	key      uint64
	count    uint64
	estimate uint64
}

type SpaceSaving struct {
	counters []ssCounter
}

func NewSpaceSaving() *SpaceSaving {
	return &SpaceSaving{counters: make([]ssCounter, 0, SpaceSavingCapacity)}
}

func (s *SpaceSaving) Add(key uint64) {
	for i := range s.counters {
		if s.counters[i].key == key {
			s.counters[i].count++
			return
		}
	}
	if len(s.counters) < SpaceSavingCapacity {
		s.counters = append(s.counters, ssCounter{key: key, count: 1})
		return
	}
	sort.Slice(s.counters, func(i, j int) bool {
		return s.counters[i].count+s.counters[i].estimate < s.counters[j].count+s.counters[j].estimate
	})
	victim := &s.counters[0]
	victim.key = key
	victim.estimate = victim.count + victim.estimate
	victim.count = 1
}

type ssSort struct{ key, count, estimate uint64 }

func (s *SpaceSaving) Top(n int) []ssSort {
	values := make([]ssSort, len(s.counters))
	for i, c := range s.counters {
		values[i] = ssSort{key: c.key, count: c.count, estimate: c.estimate}
	}
	sort.Slice(values, func(i, j int) bool {
		return values[i].count+values[i].estimate > values[j].count+values[j].estimate
	})
	if n > len(values) {
		n = len(values)
	}
	return values[:n]
}

type forensicUserWindow struct {
	ip4, ip6, prefix4, prefix6, ports       HyperLogLog
	top                                     *SpaceSaving
	histogram                               PortCategoryCounts
	dialFail, policyClose, establishedClose uint64
	observed, initial                       uint64
	countsOnly                              bool
}

func newForensicUserWindow() *forensicUserWindow {
	return &forensicUserWindow{top: NewSpaceSaving()}
}

type CloseReason uint8

const (
	ReasonEstablished CloseReason = iota
	ReasonDialFail
	ReasonPolicy
)

func randomSalt() [16]byte {
	var salt [16]byte
	_, _ = rand.Read(salt[:])
	return salt
}

type clockSample struct {
	offset int64
	at     time.Time
}

// sampleClock is called by Channel after each successful HTTP response.
// offset = Date + RTT/2 - local receive time.
func (c *Channel) sampleClock(date time.Time, rtt time.Duration, received time.Time) {
	offset := date.Add(rtt / 2).Sub(received).Milliseconds()
	c.clockMu.Lock()
	defer c.clockMu.Unlock()
	c.clockSamples = append(c.clockSamples, clockSample{offset: offset, at: received})
	if len(c.clockSamples) > 8 {
		copy(c.clockSamples, c.clockSamples[len(c.clockSamples)-8:])
		c.clockSamples = c.clockSamples[:8]
	}
}

func (c *Channel) clockState(windowStart time.Time) (int64, string, bool) {
	c.clockMu.Lock()
	defer c.clockMu.Unlock()
	values := make([]int64, 0, len(c.clockSamples))
	for _, sample := range c.clockSamples {
		if !sample.at.Before(windowStart) {
			values = append(values, sample.offset)
		}
	}
	n := len(values)
	if n == 0 {
		return 0, "", false
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	offset := values[n/2]
	abs := offset
	if abs < 0 {
		abs = -abs
	}
	state := "synced"
	if n < 3 {
		state = "uncertain"
	} else if abs > 5000 {
		state = "degraded"
	} else if abs > 2000 {
		state = "uncertain"
	}
	return offset, state, true
}

func (c *Collector) saltKey(parts ...[]byte) uint64 {
	h := sha256.New()
	h.Write(c.forensicSalt[:])
	for _, p := range parts {
		h.Write(p)
	}
	sum := h.Sum(nil)
	return binary.LittleEndian.Uint64(sum[:8])
}

// DestKey returns the 64-bit salted target identity for an IP address.
// The full address is never retained or emitted.
func (c *Collector) DestKey(addr netip.Addr) uint64 {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return 0
	}
	b := addr.As16()
	return c.saltKey(b[:])
}

// DomainKey returns the 64-bit salted target identity for a domain name.
// The plaintext domain is intentionally used only at this call boundary.
func (c *Collector) DomainKey(fqdn string) uint64 {
	return c.saltKey([]byte(fqdn))
}

func ClassifyPortCategory(port uint16, udp bool) string {
	switch port {
	case 80, 443:
		return "web"
	case 53:
		return "dns"
	case 25, 465, 587, 993, 995:
		return "mail"
	}
	if udp {
		return "udp_other"
	}
	if port < 1024 {
		return "other_low"
	}
	return "high"
}

func (h *PortCategoryCounts) Add(port uint16, udp bool) {
	switch ClassifyPortCategory(port, udp) {
	case "web":
		h.Web++
	case "dns":
		h.DNS++
	case "mail":
		h.Mail++
	case "other_low":
		h.OtherLow++
	case "high":
		h.High++
	case "udp_other":
		h.UDPOther++
	}
}

func (c *Collector) ensureForensicUser(id int) *forensicUserWindow {
	if c.forensicUsers == nil {
		c.forensicUsers = make(map[int]*forensicUserWindow)
	}
	u := c.forensicUsers[id]
	if u != nil {
		return u
	}
	if len(c.forensicUsers) >= MaxForensicUsers {
		if c.forensicOverflowUsers == nil {
			c.forensicOverflowUsers = make(map[int]struct{})
		}
		if _, exists := c.forensicOverflowUsers[id]; !exists {
			c.forensicOverflowUsers[id] = struct{}{}
			c.sketchOverflowUsers++
		}
		u = &forensicUserWindow{countsOnly: true}
		c.forensicUsers[id] = u
		return u
	}
	u = newForensicUserWindow()
	c.forensicUsers[id] = u
	return u
}

func (c *Collector) addSaltedSketchKey(h *HyperLogLog, raw []byte) {
	var key [8]byte
	binary.LittleEndian.PutUint64(key[:], c.saltKey(raw))
	h.Add(key[:])
}

func (c *Collector) observeForensic(s *Session) {
	u := c.ensureForensicUser(s.user)
	u.observed++
	u.histogram.Add(s.port, s.shape.udp)
	if u.countsOnly {
		return
	}
	if s.targetValid {
		addr := s.target.Unmap()
		if addr.Is4() {
			a := addr.As4()
			c.addSaltedSketchKey(&u.ip4, a[:])
			// /24 prefix
			a24 := netip.PrefixFrom(addr, 24).Masked().Addr().As4()
			c.addSaltedSketchKey(&u.prefix4, a24[:])
		} else if addr.Is6() {
			a := addr.As16()
			c.addSaltedSketchKey(&u.ip6, a[:])
			a64 := netip.PrefixFrom(addr, 64).Masked().Addr().As16()
			c.addSaltedSketchKey(&u.prefix6, a64[:])
		}
		u.top.Add(s.targetKey)
	}
	var portKey [8]byte
	binary.LittleEndian.PutUint64(portKey[:], s.portSeed)
	u.ports.Add(portKey[:])
}

func (c *Collector) observeDomainForensic(s *Session) {
	u := c.ensureForensicUser(s.user)
	u.observed++
	u.histogram.Add(s.port, s.shape.udp)
	if u.countsOnly {
		return
	}
	var portKey [8]byte
	binary.LittleEndian.PutUint64(portKey[:], s.portSeed)
	u.ports.Add(portKey[:])
	if s.domainFamily == 4 {
		u.ip4.Add(s.domainIdentity)
	} else if s.domainFamily == 6 {
		u.ip6.Add(s.domainIdentity)
	}
	u.top.Add(s.targetKey)
}

func estimatedShares(u *forensicUserWindow) (float64, float64) {
	if u.observed == 0 {
		return 0, 0
	}
	top := u.top.Top(5)
	var top1, top5 uint64
	for i, v := range top {
		count := v.count + v.estimate
		if i == 0 {
			top1 = count
		}
		top5 += count
	}
	if len(top) > 0 && top1 > u.observed {
		top1 = u.observed
	}
	if top5 > u.observed {
		top5 = u.observed
	}
	return float64(top1) / float64(u.observed), float64(top5) / float64(u.observed)
}

func forensicRow(user int, u *forensicUserWindow) ForensicRow {
	row := ForensicRow{UserID: user,
		PortCategoryHistogram: u.histogram,
		TaxonomyDialFail:      u.dialFail, TaxonomyPolicyClose: u.policyClose,
		TaxonomyEstablishedClose: u.establishedClose}
	if u.countsOnly {
		return row
	}
	top1, top5 := estimatedShares(u)
	ip4, ip6, p4, p6, ports := u.ip4.Estimate(), u.ip6.Estimate(), u.prefix4.Estimate(), u.prefix6.Estimate(), u.ports.Estimate()
	row.DestTop1Share, row.DestTop5Share = &top1, &top5
	row.DestIPEstV4, row.DestIPEstV6, row.DestPrefixEstV4, row.DestPrefixEstV6, row.DestPortEst =
		&ip4, &ip6, &p4, &p6, &ports
	return row
}

func shardForensicRows(rows []ForensicRow) [][]ForensicRow {
	if len(rows) == 0 {
		return nil
	}
	const envelopeReserve = 1024
	maxRowsBytes := ForensicShardMaxBytes - envelopeReserve
	chunks := make([][]ForensicRow, 0)
	current := make([]ForensicRow, 0, 512)
	for _, row := range rows {
		candidate := append(current, row)
		body, _ := json.Marshal(candidate)
		if len(current) > 0 && (len(candidate) > 512 || len(body) > maxRowsBytes) {
			chunks = append(chunks, current)
			current = append(make([]ForensicRow, 0, 512), row)
			continue
		}
		current = candidate
	}
	if len(current) != 0 {
		chunks = append(chunks, current)
	}
	return chunks
}
