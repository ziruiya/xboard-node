package diagnostics

import (
	"encoding/binary"
	"encoding/json"
	"math/rand"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestHLLKnownCardinality(t *testing.T) {
	for _, n := range []int{10, 100, 1000, 10000} {
		hits := 0
		for seed := 0; seed < 20; seed++ {
			h := &HyperLogLog{}
			r := rand.New(rand.NewSource(int64(seed)))
			for i := 0; i < n; i++ {
				var key [8]byte
				r.Read(key[:])
				h.Add(key[:])
			}
			got := h.Estimate()
			if n <= 50 {
				if diff := int(got) - n; diff < -2 || diff > 2 {
					t.Fatalf("n=%d seed=%d estimate=%d (LC domain)", n, seed, got)
				}
			} else if n >= 200 {
				err := float64(absInt(int(got)-n)) / float64(n)
				if err <= 0.12 {
					hits++
				}
			}
		}
		if n >= 200 && hits < 18 {
			t.Fatalf("n=%d: only %d/20 trials within 12%%", n, hits)
		}
	}
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func TestSpaceSavingTopK(t *testing.T) {
	s := NewSpaceSaving()
	for i := 0; i < 1000; i++ {
		key := uint64(1)
		if i%10 == 0 {
			key = 2
		}
		s.Add(key)
	}
	top := s.Top(5)
	if len(top) == 0 || top[0].key != 1 && top[0].key != 2 {
		t.Fatalf("unexpected top: %+v", top)
	}
	found1, found2 := false, false
	for _, v := range top {
		found1 = found1 || v.key == 1
		found2 = found2 || v.key == 2
	}
	if !found1 || !found2 {
		t.Fatalf("expected known keys 1 and 2 in top-5: %+v", top)
	}
}

func TestPortCategoryBoundaries(t *testing.T) {
	tests := []struct {
		port uint16
		udp  bool
		want string
	}{
		{53, false, "dns"}, {80, false, "web"}, {443, true, "web"},
		{25, false, "mail"}, {1023, false, "other_low"},
		{1024, false, "high"}, {9999, true, "udp_other"},
	}
	for _, tt := range tests {
		if got := ClassifyPortCategory(tt.port, tt.udp); got != tt.want {
			t.Fatalf("port=%d udp=%v got=%s want=%s", tt.port, tt.udp, got, tt.want)
		}
	}
}

func TestForensicTaxonomyAndSaltRotation(t *testing.T) {
	c, ch := testCollector(t)
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.MustParseAddr("198.51.100.9")
	firstSalt := c.forensicSalt
	s1 := c.open(testBase.Add(10*time.Second), 1001, src, dst, false, 80)
	s1.closeReason(testBase.Add(11*time.Second), ReasonDialFail)
	s2 := c.open(testBase.Add(12*time.Second), 1001, src, dst, false, 443)
	s2.closeReason(testBase.Add(13*time.Second), ReasonPolicy)
	s3 := c.open(testBase.Add(14*time.Second), 1001, src, dst, false, 53)
	s3.closeReason(testBase.Add(15*time.Second), ReasonEstablished)
	c.advance(testBase.Add(windowSize))
	if got := c.forensicSalt; got == firstSalt {
		t.Fatal("window salt was not rotated")
	}
	fr, ok := ch.forensicQueue.popForensic()
	if !ok {
		t.Fatal("no forensic report")
	}
	if fr.Type != "diag.forensic.v1" || len(fr.Rows) != 1 {
		t.Fatalf("forensic envelope=%+v", fr)
	}
	row := fr.Rows[0]
	if row.TaxonomyDialFail != 1 || row.TaxonomyPolicyClose != 1 || row.TaxonomyEstablishedClose != 1 {
		t.Fatalf("taxonomy mismatch: %+v", row)
	}
	if row.PortCategoryHistogram.Web != 2 || row.PortCategoryHistogram.DNS != 1 {
		t.Fatalf("category histogram mismatch: %+v", row.PortCategoryHistogram)
	}
}

func TestForensicHLLInputsAreSaltedAndStable(t *testing.T) {
	c, _ := testCollector(t)
	src := netip.MustParseAddr("192.0.2.1")
	dst4 := netip.MustParseAddr("198.51.100.9")
	dst6 := netip.MustParseAddr("2001:db8:1::1234")
	sessions := []*Session{
		c.open(testBase.Add(time.Second), 1001, src, dst4, false, 443),
		c.open(testBase.Add(2*time.Second), 1001, src, dst4, false, 443),
		c.open(testBase.Add(3*time.Second), 1001, src, dst6, false, 443),
	}
	for _, session := range sessions {
		if session == nil {
			t.Fatal("sessions not opened")
		}
	}
	window := c.forensicUsers[1001]
	wantSketch := func(raw []byte) HyperLogLog {
		var salted [8]byte
		binary.LittleEndian.PutUint64(salted[:], c.saltKey(raw))
		var want HyperLogLog
		want.Add(salted[:])
		return want
	}
	a4 := dst4.As4()
	p4 := netip.PrefixFrom(dst4, 24).Masked().Addr().As4()
	a6 := dst6.As16()
	p6 := netip.PrefixFrom(dst6, 64).Masked().Addr().As16()
	for _, check := range []struct {
		name string
		got  HyperLogLog
		want HyperLogLog
	}{
		{name: "IPv4", got: window.ip4, want: wantSketch(a4[:])},
		{name: "IPv4 prefix", got: window.prefix4, want: wantSketch(p4[:])},
		{name: "IPv6", got: window.ip6, want: wantSketch(a6[:])},
		{name: "IPv6 prefix", got: window.prefix6, want: wantSketch(p6[:])},
	} {
		if check.got != check.want {
			t.Errorf("%s HLL did not receive the deterministic salted key", check.name)
		}
	}
	if got := window.ip4.Estimate(); got != 1 {
		t.Fatalf("repeated IPv4 target estimate=%d, want 1", got)
	}
}

func TestOpenDomainForensicIdentity(t *testing.T) {
	c, ch := testCollector(t)
	now := time.Now().UTC().Truncate(windowSize)
	c.mu.Lock()
	c.start, c.since, c.last = now, now, now
	c.mu.Unlock()
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.MustParseAddr("198.51.100.9")
	session := c.OpenDomain(1001, src, dst, false, 443, "example.test")
	if session == nil {
		t.Fatal("domain session not opened")
	}
	if got, want := session.targetKey, c.DomainKey("example.test"); got != want {
		t.Fatalf("domain target key=%d, want %d", got, want)
	}
	if len(session.domainIdentity) != 8 || session.domainFamily != 4 {
		t.Fatalf("domain identity/family=%x/%d, want eight bytes/family 4", session.domainIdentity, session.domainFamily)
	}
	session.CloseWithReason(ReasonPolicy)
	if session.target.IsValid() || session.targetValid || session.targetKey != 0 ||
		session.domainIdentity != [8]byte{} || session.domainFamily != 0 || session.port != 0 || session.portSeed != 0 {
		t.Fatalf("sensitive session fields survived Close: %+v", session)
	}
	c.sealForensic()
	fr, ok := ch.forensicQueue.popForensic()
	if !ok || len(fr.Rows) != 1 {
		t.Fatalf("domain forensic report missing or malformed: %+v", fr)
	}
	row := fr.Rows[0]
	if row.DestIPEstV4 == nil || *row.DestIPEstV4 != 1 || row.DestIPEstV6 == nil || *row.DestIPEstV6 != 0 {
		t.Fatalf("domain identity estimates mismatch: v4=%v v6=%v", row.DestIPEstV4, row.DestIPEstV6)
	}
	if row.DestPrefixEstV4 == nil || *row.DestPrefixEstV4 != 0 {
		t.Fatalf("domain session must not enter prefix sketches: %+v", row)
	}
	if row.DestPortEst == nil || *row.DestPortEst != 1 || row.PortCategoryHistogram.Web != 1 ||
		row.TaxonomyPolicyClose != 1 {
		t.Fatalf("domain session port/taxonomy mismatch: %+v", row)
	}
}

func TestForensicEvictionPriority(t *testing.T) {
	ch := &Channel{queue: newReportQueue(), forensicQueue: newReportQueue()}
	ch.queue.maxReports = 1
	ch.enqueueForensic(ForensicReport{NodeID: 1, Rows: []ForensicRow{{UserID: 1}}})
	ch.enqueue(Report{NodeID: 1})
	if got := ch.forensicDrops.Load(); got != 1 {
		t.Fatalf("forensic drops=%d want=1", got)
	}
	if got := ch.drops.Load(); got != 0 {
		t.Fatalf("M1 drops=%d want=0", got)
	}
	if _, ok := ch.forensicQueue.popForensic(); ok {
		t.Fatal("forensic report should be evicted first")
	}
	if _, ok := ch.queue.pop(); !ok {
		t.Fatal("M1 report must survive forensic-first eviction")
	}
}

func TestClockStateThresholdsAndAbsent(t *testing.T) {
	ch := &Channel{}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, _, ok := ch.clockState(now); ok {
		t.Fatal("empty clock samples must be absent")
	}
	ch.sampleClock(now.Add(1500*time.Millisecond), 0, now)
	ch.sampleClock(now.Add(1500*time.Millisecond), 0, now)
	if _, state, ok := ch.clockState(now); !ok || state != "uncertain" {
		t.Fatalf("2 samples state=%q ok=%v want uncertain", state, ok)
	}
	for i := 0; i < 3; i++ {
		ch.sampleClock(now.Add(2500*time.Millisecond), 0, now)
	}
	if _, state, ok := ch.clockState(now); !ok || state != "uncertain" {
		t.Fatalf("threshold state=%q ok=%v want uncertain", state, ok)
	}
	for i := 0; i < 5; i++ {
		ch.sampleClock(now.Add(-6000*time.Millisecond), 0, now)
	}
	if _, state, ok := ch.clockState(now); !ok || state != "degraded" {
		t.Fatalf("degraded state=%q ok=%v", state, ok)
	}
}

func TestForensicClockSamplesAreWindowFresh(t *testing.T) {
	type sample struct {
		offset   int64
		previous bool
	}
	tests := []struct {
		name       string
		samples    []sample
		wantOffset *int64
		wantState  *string
	}{
		{name: "previous window only", samples: []sample{{offset: 9000, previous: true}}},
		{name: "one current sample", samples: []sample{{offset: 100}},
			wantOffset: int64Ptr(100), wantState: stringPtr("uncertain")},
		{name: "current median excludes previous", samples: []sample{
			{offset: -10000, previous: true}, {offset: 100}, {offset: 200}, {offset: 300},
		},
			wantOffset: int64Ptr(200), wantState: stringPtr("synced")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, ch := testCollector(t)
			for _, sample := range tt.samples {
				at := testBase.Add(time.Second)
				if sample.previous {
					at = testBase.Add(-time.Second)
				}
				ch.sampleClock(at.Add(time.Duration(sample.offset)*time.Millisecond), 0, at)
			}
			c.ensureForensicUser(1001)
			c.sealForensic()
			fr, ok := ch.forensicQueue.popForensic()
			if !ok {
				t.Fatal("forensic report missing")
			}
			if tt.wantOffset == nil {
				if fr.ClockOffsetMS != nil || fr.ClockSyncState != nil {
					t.Fatalf("stale clock fields present: offset=%v state=%v", fr.ClockOffsetMS, fr.ClockSyncState)
				}
				return
			}
			if fr.ClockOffsetMS == nil || *fr.ClockOffsetMS != *tt.wantOffset ||
				fr.ClockSyncState == nil || *fr.ClockSyncState != *tt.wantState {
				var gotOffset int64
				var gotState string
				if fr.ClockOffsetMS != nil {
					gotOffset = *fr.ClockOffsetMS
				}
				if fr.ClockSyncState != nil {
					gotState = *fr.ClockSyncState
				}
				t.Fatalf("clock fields=%d/%s, want %d/%s", gotOffset, gotState, *tt.wantOffset, *tt.wantState)
			}
		})
	}
}

func int64Ptr(v int64) *int64 { return &v }

func stringPtr(v string) *string { return &v }

func TestSketchOverflowLimit(t *testing.T) {
	c, ch := testCollector(t)
	dst := netip.MustParseAddr("203.0.113.9")
	src := netip.MustParseAddr("192.0.2.1")
	for user := 1; user <= 1025; user++ {
		s := c.open(testBase.Add(time.Duration(user)*time.Millisecond), user, src, dst, false, 80)
		if s == nil {
			t.Fatalf("session %d not opened", user)
		}
		s.closeReason(testBase.Add(time.Duration(user+1)*time.Millisecond), ReasonEstablished)
	}
	c.advance(testBase.Add(windowSize))
	rows := 0
	overflow := uint64(0)
	var overflowRow *ForensicRow
	for {
		fr, ok := ch.forensicQueue.popForensic()
		if !ok {
			break
		}
		rows += len(fr.Rows)
		overflow = fr.SketchOverflowUsers
		for i := range fr.Rows {
			if fr.Rows[i].UserID == 1025 {
				row := fr.Rows[i]
				overflowRow = &row
			}
		}
	}
	if overflow != 1 {
		t.Fatalf("sketch overflow=%d want=1", overflow)
	}
	if rows != 1025 {
		t.Fatalf("forensic rows=%d want=1025", rows)
	}
	if overflowRow == nil {
		t.Fatal("overflow user row missing")
	}
	if overflowRow.TaxonomyEstablishedClose != 1 || overflowRow.PortCategoryHistogram.Web != 1 {
		t.Fatalf("counts-only user lost exact counters: %+v", *overflowRow)
	}
	if overflowRow.DestIPEstV4 != nil || overflowRow.DestIPEstV6 != nil ||
		overflowRow.DestPrefixEstV4 != nil || overflowRow.DestPrefixEstV6 != nil ||
		overflowRow.DestPortEst != nil || overflowRow.DestTop1Share != nil || overflowRow.DestTop5Share != nil {
		t.Fatalf("counts-only user has sketch output: %+v", *overflowRow)
	}
}

func TestForensicShardJSONSizeBound(t *testing.T) {
	max := ^uint64(0)
	share := 1.0
	rows := make([]ForensicRow, 1100)
	for i := range rows {
		rows[i] = ForensicRow{UserID: i + 1,
			DestIPEstV4: &max, DestIPEstV6: &max, DestPrefixEstV4: &max,
			DestPrefixEstV6: &max, DestPortEst: &max, DestTop1Share: &share,
			DestTop5Share: &share, PortCategoryHistogram: PortCategoryCounts{
				Web: max, DNS: max, Mail: max, OtherLow: max, High: max, UDPOther: max,
			}, TaxonomyDialFail: max, TaxonomyPolicyClose: max,
			TaxonomyEstablishedClose: max}
	}
	for _, chunk := range shardForensicRows(rows) {
		body, err := json.Marshal(ForensicReport{Type: "diag.forensic.v1", NodeID: 1,
			MachineID: int(^uint(0) >> 1), Token: strings.Repeat("x", 255),
			Generation: ^uint64(0), Start: testBase, End: testBase.Add(windowSize),
			Dropped: max, ObservedConnections: max, SketchOverflowUsers: max, Rows: chunk})
		if err != nil {
			t.Fatal(err)
		}
		if len(body) > ForensicShardMaxBytes {
			t.Fatalf("forensic shard JSON size=%d exceeds limit %d", len(body), ForensicShardMaxBytes)
		}
	}
}
