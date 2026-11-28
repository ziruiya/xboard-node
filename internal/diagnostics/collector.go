package diagnostics

import (
	"context"
	"encoding/binary"
	"hash/maphash"
	"math"
	"math/bits"
	"net/netip"
	"sync"
	"time"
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

type Collector struct {
	mu                 sync.Mutex
	table              *ASNTable
	channel            *Channel
	node               int
	seed               maphash.Seed
	generation         uint64
	enabled            bool
	start, since, last time.Time
	users              map[int]*userWindow
	previous           map[int]map[uint64]struct{}
	auth               map[authKey]AuthRow
	active             map[*Session]struct{}
	categories         [categoryCount]categoryWindow
	segments           [4]uint64
	udp, routed        int
	observed           uint64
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
}

func NewCollector(channel *Channel, table *ASNTable, node int) *Collector {
	return &Collector{channel: channel, table: table, node: node, seed: maphash.MakeSeed(),
		active: make(map[*Session]struct{})}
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
		c.enabled = false
		c.channel.drop()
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
				if c.observed != 0 || len(c.users) != 0 || len(c.auth) != 0 {
					c.channel.drop()
				}
			}
			c.enabled = false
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
	for !now.Before(c.start.Add(windowSize)) {
		end := c.start.Add(windowSize)
		c.seal(end)
		c.reset(end, end)
	}
	if now.After(c.last) {
		c.last = now
	}
}

func (c *Collector) reset(start, since time.Time) {
	c.start, c.since, c.last = start, since, since
	c.users = make(map[int]*userWindow)
	c.auth = make(map[authKey]AuthRow)
	c.categories = [categoryCount]categoryWindow{}
	c.segments = [4]uint64{}
	c.udp, c.routed, c.observed = 0, 0, 0
	for s := range c.active {
		s.contribution = CategoryRow{}
		c.addActive(s)
		c.observeShape(s)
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

func (c *Collector) Open(user int, source, target netip.Addr, udp bool) *Session {
	return c.open(time.Now().UTC(), user, source, target, udp)
}

func (c *Collector) open(now time.Time, user int, source, target netip.Addr, udp bool) *Session {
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
	c.bucket(c.users[user]).Opened++
	s.contribution.Connections++
	return s
}

func (c *Collector) bucket(u *userWindow) *counters {
	return &u.minutes[int(c.last.Sub(c.start)/time.Minute)]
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
		s.close(time.Now().UTC(), setupFailed)
	}
}

func (s *Session) close(now time.Time, setupFailed bool) {
	c := s.collector
	c.mu.Lock()
	defer c.mu.Unlock()
	defer func() { s.target = netip.Addr{} }()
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
	duration := c.last.Sub(s.open)
	if duration < 3*time.Second {
		bucket.Short++
	}
	if setupFailed && s.contribution.Connections != 0 {
		u.minutes[int(s.open.Sub(c.start)/time.Minute)].Errors++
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
		avg := math.Round(float64(u.area)/float64(observed)*100) / 100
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
		cat.row.ASNVersion = c.table.version
		r.Categories = append(r.Categories, cat.row)
	}
	c.channel.enqueue(r)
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
