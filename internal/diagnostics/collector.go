package diagnostics

import (
	"context"
	"encoding/binary"
	"hash/maphash"
	"math"
	"math/bits"
	"net/netip"
	"sort"
	"sync"
	"time"
	"unsafe"
)

type counters struct {
	Opened, Closed, Up, Down, Short, Errors uint64
}

type userWindow struct {
	minutes                  [5]counters
	active, peak, sourcePeak int
	last                     time.Time
	area                     time.Duration
	sources                  map[uint64]int
	seen                     map[uint64]struct{}
}

func (u *userWindow) account(now time.Time) {
	u.area += time.Duration(u.active) * now.Sub(u.last)
	u.last = now
}

type authKey struct{ protocol, result string }

type categoryWindow struct {
	row   CategoryRow
	users [64]uint64
}

type WindowState string

const (
	WindowOpen             WindowState = "OPEN"
	WindowSealed           WindowState = "SEALED"
	WindowDelivering       WindowState = "DELIVERING"
	WindowDelivered        WindowState = "DELIVERED"
	WindowPartiallyDropped WindowState = "PARTIALLY_DROPPED"
	WindowDropped          WindowState = "DROPPED"
	WindowAbandoned        WindowState = "ABANDONED"
)

type Collector struct {
	afterWindowSeal                   func() // optional test observer, called under mu
	mu                                sync.Mutex
	table                             *ASNTable
	channel                           *Channel
	node                              int
	seed                              maphash.Seed
	generation                        uint64
	enabled                           bool
	forensicEnabled                   bool
	start, since, last                time.Time
	users                             map[int]*userWindow
	previous                          map[int]map[uint64]struct{}
	auth                              map[authKey]AuthRow
	active                            map[*Session]struct{}
	categories                        [categoryCount]categoryWindow
	segments                          [4]uint64
	udp, routed                       int
	observed                          uint64
	// forensicObserved counts only sessions opened in this window. The
	// forensic report denominator is opened-plus-carried by contract;
	// unauthenticated attempts inflate c.observed (the M1 denominator)
	// but must not dilute forensic concentration shares.
	forensicObserved                  uint64
	forensicSalt                      [16]byte
	forensicUsers                     *intOpenTable[*forensicUserWindow]
	forensicCounts                    *intOpenTable[*forensicCountsOnlyUser]
	sketchOverflowUsers               uint64
	forensicOverflowUsers             *intOpenTable[struct{}]
	forensicOverflowSaturated         bool
	forensicUntrackedDegraded         bool
	forensicMapBaseCharge             int
	forensicMapBaseHandle             uint64
	forensicCountsMapBaseCharge       int
	forensicCountsMapBaseHandle       uint64
	forensicOverflowMapBaseCharge     int
	forensicOverflowMapBaseHandle     uint64
	forensicUserMapBaseCharge         int
	forensicUserMapBaseHandle         uint64
	forensicSessions                  *sessionOpenTable[*forensicSessionState]
	forensicSessionMapCharge          int
	forensicSessionMapHandle          uint64
	forensicSessionEntryCharge        int
	forensicRetiredSessions           *forensicSessionState
	forensicSessionCapacity           int
	carriedDomainUnattributedSessions uint64
	domainTargetSessions              uint64
	windowState                       WindowState
}

type Session struct {
	collector    *Collector
	user         int
	source       uint64
	sourceKnown  bool
	target       netip.Addr
	segment      uint64
	hasSegment   bool
	open         time.Time
	shape        shape
	contribution CategoryRow
	targetValid  bool
}

func NewCollector(channel *Channel, table *ASNTable, node int) *Collector {
	return &Collector{channel: channel, table: table, node: node, seed: maphash.MakeSeed(),
		active: make(map[*Session]struct{}), forensicEnabled: true, windowState: WindowOpen}
}

// SetForensicEnabled toggles forensic collection without changing M1 collection.
// Disabling releases the current forensic window; enabling starts collecting
// subsequent activity through the Collector's existing generation lifecycle.
// forensicCollecting is the unified admission gate for every forensic
// allocation/collection path: the window must be locally enabled AND the
// channel subsystem must be ACTIVE (dirty mark durable). INIT,
// DEGRADED_DISABLED, DRAINING and STOPPED all refuse new forensic work.
func (c *Collector) forensicCollecting() bool {
	if c == nil || !c.forensicEnabled {
		return false
	}
	if c.windowState == WindowAbandoned {
		return false
	}
	if c.channel == nil {
		return true
	}
	return c.channel.admitsForensic()
}

func (c *Collector) SetForensicEnabled(enabled bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.forensicEnabled == enabled {
		return
	}
	c.forensicEnabled = enabled
	if !enabled {
		c.windowState = WindowAbandoned
		c.releaseForensicUsers()
		c.releaseForensicSessions()
		return
	}
}

func (c *Collector) SetGeneration(revision *uint64) {
	var generation uint64
	if revision != nil {
		generation = *revision
	}
	now := time.Now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()
	if generation > math.MaxInt32 {
		// Generation space exhausted: disable with the same full
		// cleanup Run performs on exit, so no half-live window state
		// (active sessions, per-user windows, auth rows) survives
		// alongside enabled=false.
		c.enabled = false
		c.windowState = WindowAbandoned
		c.releaseForensicUsers()
		c.releaseForensicSessions()
		clear(c.active)
		c.users, c.previous, c.auth = nil, nil, nil
		if c.channel != nil {
			c.channel.drop()
		}
		return
	}
	if c.enabled {
		c.advance(now)
		now = c.last
		if generation == c.generation {
			return
		}
		if now.After(c.since) {
			c.seal(now)
		}
	}
	c.enabled = true
	c.generation = generation
	c.previous = nil
	c.reset(now.Truncate(windowSize), now)
}

func (c *Collector) Run(ctx context.Context) {
	timer := time.NewTicker(time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			c.mu.Lock()
			if c.enabled {
				c.advance(time.Now().UTC())
				if c.channel != nil && (c.observed != 0 || len(c.users) != 0 || len(c.auth) != 0) {
					c.channel.drop()
				}
			}
			c.enabled = false
			c.windowState = WindowAbandoned
			c.releaseForensicUsers()
			c.releaseForensicSessions()
			clear(c.active)
			c.users, c.previous, c.auth = nil, nil, nil
			c.mu.Unlock()
			return
		case now := <-timer.C:
			c.mu.Lock()
			if c.enabled {
				c.advance(now.UTC())
			}
			c.mu.Unlock()
		}
	}
}

func (c *Collector) advance(now time.Time) {
	sealed := 0
	for !now.Before(c.start.Add(windowSize)) {
		end := c.start.Add(windowSize)
		c.seal(end)
		if c.afterWindowSeal != nil {
			c.afterWindowSeal()
		}
		c.reset(end, end)
		sealed++
		if sealed >= 8 && now.After(c.start.Add(windowSize)) {
			// The process was suspended or the wall clock jumped
			// forward (advance uses wall-clock window boundaries).
			// The remaining whole windows contain no observations
			// this process made, so fast-forward to the current
			// window instead of sealing an unbounded run of empty
			// windows while holding mu.
			start := now.Truncate(windowSize)
			c.reset(start, start)
			break
		}
	}
	if now.After(c.last) {
		c.last = now
	}
}

func (c *Collector) reset(start, since time.Time) {
	c.releaseForensicUsers()
	// Rollover ownership (RD-05): live session coverage is never released
	// here. compactForensicSessions reserves the new capacity, migrates,
	// and only then releases the old capacity charge.
	c.compactForensicSessions()
	c.start, c.since, c.last = start, since, since
	c.windowState = WindowOpen
	c.users = make(map[int]*userWindow)
	c.auth = make(map[authKey]AuthRow)
	c.forensicSalt = randomSalt()
	if c.forensicEnabled {
		c.forensicUsers = nil
		c.forensicCounts = nil
		c.forensicOverflowUsers = nil
		c.sketchOverflowUsers = 0
		c.forensicOverflowSaturated = false
		c.forensicUntrackedDegraded = false
	}
	c.carriedDomainUnattributedSessions = 0
	c.domainTargetSessions = 0
	c.categories = [categoryCount]categoryWindow{}
	c.segments = [4]uint64{}
	c.udp, c.routed, c.observed = 0, 0, 0
	c.forensicObserved = 0
	for s := range c.active {
		s.contribution = CategoryRow{}
		c.addActive(s)
		c.observeShape(s)
		forensic, _ := c.forensicSessions.Get(s)
		if forensic == nil && c.forensicCollecting() {
			forensic = c.addForensicSession(s)
		}
		if forensic == nil {
			if c.forensicCollecting() {
				c.recordForensicOverflow(s.user)
			}
			continue
		}
		if forensic.domainSession {
			if c.forensicCollecting() {
				c.carriedDomainUnattributedSessions++
			}
			forensic.domainIdentity = [8]byte{}
			forensic.targetKey = 0
			forensic.targetKeyValid = false
		} else if s.targetValid {
			forensic.targetKey = c.DestKey(s.target)
			forensic.targetKeyValid = true
		}
		if forensic.hasPort {
			forensic.portSeed = c.saltKey(binary.LittleEndian.AppendUint16(nil, forensic.port))
		}
		if c.forensicCollecting() {
			if forensic.domainSession {
				c.observeDomainForensic(s)
			} else {
				c.observeForensic(s)
			}
			u, counts := c.ensureForensicUser(s.user)
			if u != nil {
				u.initial++
			} else if counts != nil {
				counts.initial++
			}
		}
		// A carried session contributes activity, but only its start
		// contributes to observed_connections.
	}
}

func (c *Collector) user(id int) *userWindow {
	u := c.users[id]
	if u == nil {
		u = &userWindow{last: c.last, sources: make(map[uint64]int), seen: make(map[uint64]struct{})}
		c.users[id] = u
	}
	return u
}

func (c *Collector) addActive(s *Session) {
	u := c.user(s.user)
	u.account(c.last)
	u.active++
	u.peak = max(u.peak, u.active)
	if s.sourceKnown {
		u.sources[s.source]++
		u.seen[s.source] = struct{}{}
		u.sourcePeak = max(u.sourcePeak, len(u.sources))
	}
}

func (c *Collector) observeShape(s *Session) {
	c.routed++
	if s.shape.udp {
		c.udp++
		if s.hasSegment {
			i := s.segment % 256
			c.segments[i/64] |= uint64(1) << (i % 64)
		}
	}
}

func (c *Collector) Open(user int, source, target netip.Addr, udp bool, ports ...uint16) *Session {
	var port uint16
	if len(ports) != 0 {
		port = ports[0]
	}
	return c.openSession(time.Now().UTC(), user, source, target, udp, port, len(ports) != 0, "", false)
}

// OpenDomain records a domain-identity session without retaining its plaintext name.
func (c *Collector) OpenDomain(user int, source, target netip.Addr, udp bool, port uint16, fqdn string) *Session {
	return c.openDomain(time.Now().UTC(), user, source, target, udp, port, fqdn)
}

func (c *Collector) open(now time.Time, user int, source, target netip.Addr, udp bool, ports ...uint16) *Session {
	var port uint16
	if len(ports) != 0 {
		port = ports[0]
	}
	return c.openSession(now, user, source, target, udp, port, len(ports) != 0, "", false)
}

func (c *Collector) openDomain(now time.Time, user int, source, target netip.Addr, udp bool, port uint16, fqdn string) *Session {
	if c == nil || user <= 0 || uint64(user) > (1<<53)-1 {
		return nil
	}
	return c.openSession(now, user, source, target, udp, port, true, fqdn, true)
}

func (c *Collector) openSession(now time.Time, user int, source, target netip.Addr, udp bool, port uint16, hasPort bool, fqdn string, domainSession bool) *Session {
	if c == nil || user <= 0 || uint64(user) > (1<<53)-1 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.enabled {
		return nil
	}
	c.advance(now)
	s := &Session{collector: c, user: user, target: target, open: c.last, shape: shape{udp: udp}}
	var forensic *forensicSessionState
	if c.forensicCollecting() {
		forensic = c.addForensicSession(s)
	}
	if forensic != nil {
		forensic.domainSession = domainSession
		if domainSession {
			binary.LittleEndian.PutUint64(forensic.domainIdentity[:], c.DomainKey(fqdn))
			forensic.targetKey = binary.LittleEndian.Uint64(forensic.domainIdentity[:])
			forensic.targetKeyValid = true
		}
		if hasPort {
			forensic.port = port
			forensic.portSeed = c.saltKey(binary.LittleEndian.AppendUint16(nil, port))
			forensic.hasPort = true
		}
	}
	if target.IsValid() {
		s.targetValid = true
		if forensic != nil && !domainSession {
			forensic.targetKey = c.DestKey(target)
			forensic.targetKeyValid = true
		}
	}
	if source.IsValid() {
		addr := source.Unmap().As16()
		s.source, s.sourceKnown = maphash.Bytes(c.seed, addr[:]), true
	}
	if addr := target.Unmap(); addr.IsValid() {
		length := 48
		if addr.Is4() {
			length = 24
		}
		segment := netip.PrefixFrom(addr, length).Masked().Addr().As16()
		s.segment, s.hasSegment = maphash.Bytes(c.seed, segment[:]), true
	}
	c.active[s] = struct{}{}
	c.addActive(s)
	c.observeShape(s)
	c.observed++
	c.forensicObserved++
	c.bucket(c.users[user]).Opened++
	s.contribution.Connections++
	if c.forensicCollecting() && forensic != nil {
		if forensic.domainSession && !target.IsValid() {
			fu, counts := c.ensureForensicUser(user)
			if fu != nil {
				fu.domainTargetSessions++
				c.domainTargetSessions++
			} else if counts != nil {
				counts.domainTargetSessions++
				c.domainTargetSessions++
			}
		}
		if forensic.domainSession {
			c.observeDomainForensic(s)
		} else {
			c.observeForensic(s)
		}
	} else if c.forensicCollecting() {
		c.recordForensicOverflow(s.user)
	}
	return s
}

// minuteIndex maps a timestamp to its per-minute bucket inside the
// current window. The minutes array is sized by the window length, so
// the index is clamped: a rewound clock or a session opened in an
// earlier window must never index out of range.
func minuteIndex(start, t time.Time, buckets int) int {
	idx := int(t.Sub(start) / time.Minute)
	if idx < 0 {
		return 0
	}
	if idx >= buckets {
		return buckets - 1
	}
	return idx
}

func (c *Collector) bucket(u *userWindow) *counters {
	return &u.minutes[minuteIndex(c.start, c.last, len(u.minutes))]
}

func (s *Session) Bytes(n int64, upload bool) {
	if s != nil && n > 0 {
		s.recordBytes(time.Now().UTC(), uint64(n), upload)
	}
}

func (s *Session) recordBytes(now time.Time, n uint64, upload bool) {
	c := s.collector
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.active[s]; !ok || !c.enabled {
		return
	}
	c.advance(now)
	bucket := c.bucket(c.users[s.user])
	if upload {
		bucket.Up += n
		s.contribution.Up += n
	} else {
		bucket.Down += n
		s.contribution.Down += n
	}
	s.shape.observe(c.last, n, upload)
}

func (s *Session) Close(setupFailed bool) {
	if s != nil {
		reason := ReasonEstablished
		if setupFailed {
			reason = ReasonDialFail
		}
		s.closeWithFacts(time.Now().UTC(), setupFailed, reason)
	}
}

// CloseWithReason is the forensic close API. setupFailed compatibility
// is handled as DialFail; all other internal closes default Established.
func (s *Session) CloseWithReason(reason CloseReason) {
	if s == nil {
		return
	}
	s.closeWithFacts(time.Now().UTC(), reason == ReasonDialFail, reason)
}

// CloseWithReasonAndSetupFailed keeps the M1 setup failure fact independent
// from LOG-2's mutually exclusive close-reason taxonomy.
func (s *Session) CloseWithReasonAndSetupFailed(setupFailed bool, reason CloseReason) {
	if s != nil {
		s.closeWithFacts(time.Now().UTC(), setupFailed, reason)
	}
}

func (s *Session) close(now time.Time, setupFailed bool) {
	reason := ReasonEstablished
	if setupFailed {
		reason = ReasonDialFail
	}
	s.closeWithFacts(now, setupFailed, reason)
}

func (s *Session) closeReason(now time.Time, reason CloseReason) {
	s.closeWithFacts(now, reason == ReasonDialFail, reason)
}

func (s *Session) closeWithFacts(now time.Time, setupFailed bool, reason CloseReason) {
	c := s.collector
	c.mu.Lock()
	defer c.mu.Unlock()
	defer func() {
		s.target = netip.Addr{}
		s.targetValid = false
		c.releaseForensicSession(s)
	}()
	if _, ok := c.active[s]; !ok {
		return
	}
	delete(c.active, s)
	if !c.enabled {
		return
	}
	// Include this session in any windows that ended before its close.
	c.active[s] = struct{}{}
	c.advance(now)
	delete(c.active, s)
	u := c.users[s.user]
	u.account(c.last)
	u.active--
	if s.sourceKnown {
		u.sources[s.source]--
		if u.sources[s.source] == 0 {
			delete(u.sources, s.source)
		}
	}
	bucket := c.bucket(u)
	bucket.Closed++
	if c.forensicCollecting() {
		if _, ok := c.forensicSessions.Get(s); !ok {
			c.markForensicDegraded(s.user)
		}
		fu, counts := c.ensureForensicUser(s.user)
		if fu != nil {
			incrementTaxonomy(&fu.dialFail, &fu.policyClose, &fu.establishedClose, reason)
		} else if counts != nil {
			incrementTaxonomy(&counts.dialFail, &counts.policyClose, &counts.establishedClose, reason)
		}
	}
	duration := c.last.Sub(s.open)
	if duration < 3*time.Second {
		bucket.Short++
	}
	if setupFailed && s.contribution.Connections != 0 {
		u.minutes[minuteIndex(c.start, s.open, len(u.minutes))].Errors++
	}
	segments := 0
	for _, word := range c.segments {
		segments += bits.OnesCount64(word)
	}
	label := classify(c.table.lookup(s.target), s.shape, duration, segments, c.udp, c.routed)
	c.addCategory(label, s)
}

func (c *Collector) addCategory(label category, s *Session) {
	if s.contribution.Connections == 0 && s.contribution.Up == 0 && s.contribution.Down == 0 {
		// Nothing accrued in this window (e.g. a carried session closing
		// after its contribution was already sealed into an earlier
		// window's unclassified row): emitting a row would double-report
		// the user estimate with zero connections.
		return
	}
	cat := &c.categories[label]
	cat.row.Connections += s.contribution.Connections
	cat.row.Up += s.contribution.Up
	cat.row.Down += s.contribution.Down
	var id [8]byte
	binary.LittleEndian.PutUint64(id[:], uint64(s.user))
	bit := maphash.Bytes(c.seed, id[:]) % uint64(len(cat.users)*64)
	cat.users[bit/64] |= uint64(1) << (bit % 64)
}

func (c *Collector) seal(until time.Time) {
	// An abandoned window stays abandoned: overwriting it with
	// WindowSealed here would defeat the WindowAbandoned guard in
	// sealForensic and let a window that was disabled mid-flight
	// (disable->enable in the same window) emit a forensic report
	// that pretends to be a complete observation (F-N-06-23).
	if c.windowState != WindowAbandoned {
		c.windowState = WindowSealed
	}
	r := Report{Type: "diag.m1.v1", NodeID: c.node, Generation: c.generation,
		Start: c.start, End: c.start.Add(windowSize), ObservedConnections: c.observed,
		Users: []UserRow{}, Auth: []AuthRow{}, Categories: []CategoryRow{}}
	observed := until.Sub(c.since)
	quality := "degraded"
	if observed == windowSize {
		quality = "full"
	}
	previous := make(map[int]map[uint64]struct{}, len(c.users))
	for id, u := range c.users {
		u.account(until)
		avg := 0.0
		if observed > 0 {
			avg = math.Round(float64(u.area)/float64(observed)*100) / 100
		}
		row := UserRow{UserID: id, Peak: u.peak, Average: min(avg, 999999.99),
			Seconds: max(1, int(observed/time.Second)), Quality: quality,
			ConcurrentSources: u.sourcePeak, DistinctSources: len(u.seen)}
		for _, minute := range u.minutes {
			row.Opened += minute.Opened
			row.Closed += minute.Closed
			row.Up += minute.Up
			row.Down += minute.Down
			row.Short += minute.Short
			row.Errors += minute.Errors
		}
		for source := range u.seen {
			if _, ok := c.previous[id][source]; !ok {
				row.Churn++
			}
		}
		previous[id] = u.seen
		r.Users = append(r.Users, row)
	}
	c.previous = previous
	for _, row := range c.auth {
		r.Auth = append(r.Auth, row)
	}
	for s := range c.active {
		// A receipt is immutable after sealing. Until the close is observed,
		// the current contribution belongs to the unresolved bucket.
		c.addCategory(unclassified, s)
	}
	for label, cat := range c.categories {
		occupied := 0
		for _, word := range cat.users {
			occupied += bits.OnesCount64(word)
		}
		if occupied == 0 {
			continue
		}
		size := float64(len(cat.users) * 64)
		cat.row.Users = min(len(c.users), int(math.Round(-size*math.Log1p(-float64(min(occupied, int(size)-1))/size))))
		cat.row.Category = categoryNames[label]
		if c.table != nil {
			cat.row.ASNVersion = c.table.version
		}
		r.Categories = append(r.Categories, cat.row)
	}
	if c.channel != nil {
		c.channel.enqueue(r)
	}
	c.sealForensic()
}

// sealForensic emits a window receipt even when the window has no user rows.
// Concentration uses exact opened plus carried-session observations as the denominator.
func (c *Collector) sealForensic() {
	if !c.forensicEnabled || c.windowState == WindowAbandoned {
		// A window disabled mid-flight (including disable->enable in the
		// same window) is ABANDONED: it must never emit a report that
		// pretends to be a complete observation (M-D08).
		c.windowState = WindowAbandoned
		return
	}
	if c.channel == nil {
		// A channel-less collector is a supported configuration
		// (forensicCollecting admits it); the window simply has
		// nowhere to deliver.
		c.windowState = WindowSealed
		return
	}
	if !c.channel.admitsForensic() {
		return
	}
	c.channel.observeForensicWindow(c.start, c.node)
	rowCount := c.forensicUsers.Len() + c.forensicCounts.Len()
	bufferCharge := rowCount*(2*int(unsafe.Sizeof(ForensicRow{}))+64) + 512
	bufferHandle, ok := agentForensicBudget.reserveHandle(forensicBufferClass, bufferCharge)
	if !ok {
		c.channel.dropForensic()
		return
	}
	c.windowState = WindowDelivering
	defer agentForensicBudget.releaseHandle(bufferHandle)
	rows := make([]ForensicRow, 0, rowCount)
	agentForensicBudget.commitHandle(bufferHandle)
	c.forensicUsers.Range(func(id int, u *forensicUserWindow) bool {
		row := forensicRow(id, u)
		degraded := false
		if c.forensicOverflowUsers != nil {
			_, degraded = c.forensicOverflowUsers.Get(id)
		}
		if degraded {
			// RD-03 unified seal row source: when a counts-only
			// replacement row exists, the counts loop below emits it
			// and this sketch row must not duplicate it. When no
			// replacement exists, the old object's already-recorded
			// historical counts remain legally emittable: keep the
			// row, suppress only the estimate fields.
			if _, hasCounts := c.forensicCounts.Get(id); hasCounts {
				return true
			}
			suppressForensicSketchFields(&row)
		}
		if c.forensicUntrackedDegraded {
			suppressForensicSketchFields(&row)
		}
		rows = append(rows, row)
		return true
	})
	c.forensicCounts.Range(func(id int, u *forensicCountsOnlyUser) bool {
		row := forensicCountsRow(id, u)
		if c.forensicUntrackedDegraded {
			suppressForensicSketchFields(&row)
		}
		rows = append(rows, row)
		return true
	})
	sort.Slice(rows, func(i, j int) bool { return rows[i].UserID < rows[j].UserID })
	chunks := shardForensicRows(rows)
	droppedTotal, counterUnverified := c.channel.forensicWatermarkSnapshot()
	var counterUnverifiedPtr *bool
	subsystemState := c.channel.currentSubsystemState()
	if subsystemState == SubsystemActive ||
		subsystemState == SubsystemDraining ||
		subsystemState == SubsystemPersisting {
		value := counterUnverified
		counterUnverifiedPtr = &value
	}
	offset, state, hasClock := c.channel.clockState(c.start, c.start.Add(windowSize))
	for i, chunk := range chunks {
		fr := ForensicReport{Type: "diag.forensic.v1", NodeID: c.node,
			Generation: c.generation, Start: c.start, End: c.start.Add(windowSize),
			ShardIndex: i + 1, ShardTotal: len(chunks),
			Dropped: droppedTotal, ObservedConnections: c.forensicObserved,
			DroppedCounterBaseUnverified:      counterUnverifiedPtr,
			SketchOverflowUsers:               c.sketchOverflowUsers,
			SketchOverflowSaturated:           c.forensicUntrackedDegraded || c.forensicOverflowSaturated,
			CarriedDomainUnattributedSessions: c.carriedDomainUnattributedSessions,
			Rows:                              chunk}
		if hasClock {
			fr.ClockOffsetMS = &offset
			fr.ClockSyncState = &state
		}
		c.channel.enqueueForensic(fr)
	}
}

func (c *Collector) Unauthenticated(protocol, result string, rejected bool) {
	c.unauthenticated(time.Now().UTC(), protocol, result, rejected)
}

func (c *Collector) unauthenticated(now time.Time, protocol, result string, rejected bool) {
	if c == nil {
		return
	}
	switch protocol {
	case "hysteria", "vless", "trojan", "vmess", "tuic", "shadowsocks", "anytls", "socks", "naive", "http", "mieru", "v2ray", "hysteria2":
	default:
		return
	}
	switch result {
	case "normal_close", "client_abort", "idle_timeout", "upstream_reset", "dial_fail", "policy_close":
	default:
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.enabled {
		return
	}
	c.advance(now)
	key := authKey{protocol, result}
	row := c.auth[key]
	row.Protocol, row.Result = protocol, result
	row.Total++
	if rejected {
		row.Rejected++
	}
	c.auth[key] = row
	c.observed++
}
