package diagnostics

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// NU-4 regression tests: one or more per production fix in the NU-4
// batch (asn.go, bounded_containers.go, collector.go, forensic.go,
// forensic_budget.go, channel.go). Each test names the audit cluster
// it pins.

func writeASNFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "asn.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNU4ASNLoadRejections(t *testing.T) {
	cases := map[string]string{
		// M-2381: unknown group name must not be silently ignored.
		"unknown group": `{"Version":1,"Groups":{"metaa":[1]},"Ranges":{"1":["10.0.0.0/8"]}}`,
		// M-2376: one ASN in two groups is a conflict, not a coin flip.
		"conflicting groups": `{"Version":1,"Groups":{"meta":[1],"streaming":[1]},"Ranges":{"1":["10.0.0.0/8"]}}`,
		// M-2383: a table with no ranges is not a table.
		"empty ranges": `{"Version":1,"Groups":{"meta":[1]},"Ranges":{}}`,
		// M-2385: a /0 prefix would classify the whole internet.
		"zero prefix v4": `{"Version":1,"Groups":{},"Ranges":{"1":["0.0.0.0/0"]}}`,
		"zero prefix v6": `{"Version":1,"Groups":{},"Ranges":{"1":["::/0"]}}`,
		// M-2375: duplicate JSON keys must not shadow each other.
		"duplicate key": `{"Version":1,"Version":2,"Groups":{},"Ranges":{"1":["10.0.0.0/8"]}}`,
		// Strict decode: trailing data after the document.
		"trailing data": `{"Version":1,"Groups":{},"Ranges":{"1":["10.0.0.0/8"]}} {}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadASNTable(writeASNFile(t, content)); err == nil {
				t.Fatalf("LoadASNTable accepted %s", name)
			}
		})
	}
}

func TestNU4ASNReadErrorWrapsCause(t *testing.T) {
	// M-2373: the wrapped error must keep the OS cause reachable.
	_, err := LoadASNTable(filepath.Join(t.TempDir(), "absent.json"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("error=%v does not wrap ErrNotExist", err)
	}
}

func TestNU4ASNSizeLimit(t *testing.T) {
	// M-2374: an oversized external table is rejected, not loaded.
	path := filepath.Join(t.TempDir(), "big.json")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxASNTableBytes + 1); err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
	if _, err := LoadASNTable(path); err == nil {
		t.Fatal("oversized ASN table accepted")
	}
}

func TestNU4ASNNilTableLookup(t *testing.T) {
	// M-2380: lookup on a nil table is unclassified, not a panic.
	var table *ASNTable
	if got := table.lookup(netip.MustParseAddr("10.0.0.1")); got != unclassified {
		t.Fatalf("nil table lookup=%v, want unclassified", got)
	}
}

func TestNU4ShapeNegativeGapIgnored(t *testing.T) {
	// M-2389: a rewound clock sample is not a gap and must not move
	// the reference point backwards.
	s := shape{udp: true}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.observe(base, 100, true)
	s.observe(base.Add(-time.Second), 100, true)
	if s.gaps != 0 {
		t.Fatalf("gaps=%d, want 0 after rewound sample", s.gaps)
	}
	if !s.previous.Equal(base) {
		t.Fatalf("previous=%v, want %v (not rewound)", s.previous, base)
	}
}

func TestNU4ClassifyImplausibleCounts(t *testing.T) {
	// M-2391: impossible count invariants must not feed the shape
	// heuristics (here: more UDP segments than total connections).
	s := shape{udp: true, in: 10, out: 10, small: 100, packets: 100}
	if got := classify(unclassified, s, time.Minute, 20, 30, 20); got == p2pShape {
		t.Fatal("implausible counts (udp>total) produced p2p_shape")
	}
	if got := classify(unclassified, s, time.Minute, -1, 0, 0); got == p2pShape || got == gaming {
		t.Fatalf("negative segments produced %v", got)
	}
}

func TestNU4ZeroValueTables(t *testing.T) {
	// M-2386/M-2404/M-2405: zero-value tables must not divide by zero.
	it := &intOpenTable[int]{}
	if _, ok := it.Get(1); ok {
		t.Fatal("zero table Get found a key")
	}
	if it.Set(1, 1) {
		t.Fatal("zero table Set succeeded")
	}
	if it.Delete(1) {
		t.Fatal("zero table Delete succeeded")
	}
	st := &sessionOpenTable[int]{}
	s := &Session{}
	if _, ok := st.Get(s); ok {
		t.Fatal("zero session table Get found a key")
	}
	if st.Set(s, 1) {
		t.Fatal("zero session table Set succeeded")
	}
	if st.Delete(s) {
		t.Fatal("zero session table Delete succeeded")
	}
}

func TestNU4RepackNeverLosesEntries(t *testing.T) {
	// M-2394/M-2407: Repack to a smaller capacity keeps every entry.
	it := newIntOpenTable[int](16)
	for i := 0; i < 10; i++ {
		it.Set(i, i*2)
	}
	smaller := it.Repack(4)
	if smaller.Len() != 10 {
		t.Fatalf("int Repack Len=%d, want 10", smaller.Len())
	}
	for i := 0; i < 10; i++ {
		if v, ok := smaller.Get(i); !ok || v != i*2 {
			t.Fatalf("int Repack lost key %d", i)
		}
	}
	st := newSessionOpenTable[int](16)
	sessions := make([]*Session, 10)
	for i := range sessions {
		sessions[i] = &Session{}
		st.Set(sessions[i], i)
	}
	smallerS := st.Repack(4)
	if smallerS.Len() != 10 {
		t.Fatalf("session Repack Len=%d, want 10", smallerS.Len())
	}
	for i, sess := range sessions {
		if v, ok := smallerS.Get(sess); !ok || v != i {
			t.Fatalf("session Repack lost session %d", i)
		}
	}
}

func TestNU4PointerHashAndCostBounds(t *testing.T) {
	// M-2398: non-positive capacities are safe.
	if pointerHash(&Session{}, 0) != 0 || pointerHash(&Session{}, -3) != 0 || pointerHash(nil, 8) != 0 {
		t.Fatal("pointerHash must return 0 for nil key or non-positive capacity")
	}
	// M-2397/M-2400: cost helpers saturate instead of overflowing.
	if got := intOpenTableCost[int](int(^uint(0)>>2)); got < 0 {
		t.Fatalf("intOpenTableCost overflowed: %d", got)
	}
	if got := sessionOpenTableCost[int](int(^uint(0)>>2)); got < 0 {
		t.Fatalf("sessionOpenTableCost overflowed: %d", got)
	}
}

func TestNU4SpaceSavingTopNegative(t *testing.T) {
	// M-2628: Top with a negative count is empty, not a panic.
	s := NewSpaceSaving()
	s.Add(7)
	if got := s.Top(-1); len(got) != 0 {
		t.Fatalf("Top(-1) returned %d entries", len(got))
	}
}

func TestNU4ClockMedianEvenCount(t *testing.T) {
	// M-2614: the even-count median averages the two middle samples.
	ch := &Channel{}
	now := testBase
	end := now.Add(windowSize)
	for _, ms := range []int64{1000, 2000, 3000, 4000} {
		ch.sampleClock(now.Add(time.Duration(ms)*time.Millisecond), 0, now)
	}
	offset, _, ok := ch.clockState(now, end)
	if !ok || offset != 2500 {
		t.Fatalf("offset=%d ok=%v, want averaged median 2500", offset, ok)
	}
}

func TestNU4DomainKeyNormalization(t *testing.T) {
	// M-2615/M-2642: case and trailing dot do not change identity.
	c := &Collector{}
	if c.DomainKey("Example.COM") != c.DomainKey("example.com.") {
		t.Fatal("DomainKey does not normalize case/trailing dot")
	}
	if c.DomainKey("example.com") == c.DomainKey("example.org") {
		t.Fatal("DomainKey collides distinct names")
	}
}

func TestNU4PortlessSessionSkipsHistogram(t *testing.T) {
	// M-2640: a session without a known port must not be counted as
	// port 0 in the category histogram.
	c, _ := testCollector(t)
	s := c.open(testBase, 1001, netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1"), false)
	if s == nil {
		t.Fatal("open returned nil")
	}
	u, _ := c.forensicUsers.Get(1001)
	if u == nil {
		t.Fatal("forensic user window missing")
	}
	h := u.histogram
	if h.Web+h.DNS+h.Mail+h.OtherLow+h.High+h.UDPOther != 0 {
		t.Fatalf("port-less session entered histogram: %+v", h)
	}
}

func TestNU4ForensicObservedExcludesUnauthenticated(t *testing.T) {
	// M-2572: unauthenticated attempts count toward the M1 observed
	// total but not the forensic denominator.
	c, ch := testCollector(t)
	c.unauthenticated(testBase, "vless", "dial_fail", true)
	s := c.open(testBase, 1001, netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1"), false, 443)
	if s == nil {
		t.Fatal("open returned nil")
	}
	c.sealForensic()
	fr, ok := ch.forensicQueue.popForensic()
	if !ok {
		t.Fatal("no forensic report sealed")
	}
	if fr.ObservedConnections != 1 {
		t.Fatalf("forensic ObservedConnections=%d, want 1 (opened only)", fr.ObservedConnections)
	}
	if c.observed != 2 {
		t.Fatalf("M1 observed=%d, want 2 (opened + unauthenticated)", c.observed)
	}
}

func TestNU4NilChannelCollectorSeals(t *testing.T) {
	// M-2546/M-2565: a channel-less, table-less collector seals
	// without panicking.
	c := NewCollector(nil, nil, 42)
	generation := uint64(3)
	c.SetGeneration(&generation)
	s := c.open(testBase, 1001, netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1"), false, 443)
	if s == nil {
		t.Fatal("open returned nil")
	}
	c.seal(testBase.Add(windowSize))
}

func TestNU4GenerationOverflowCleansUp(t *testing.T) {
	// M-2544: the generation-overflow branch performs the full
	// lifecycle cleanup, not just enabled=false.
	c, _ := testCollector(t)
	s := c.open(testBase, 1001, netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1"), false, 443)
	if s == nil {
		t.Fatal("open returned nil")
	}
	over := uint64(1) << 40
	c.SetGeneration(&over)
	if c.enabled {
		t.Fatal("collector still enabled after generation overflow")
	}
	if c.windowState != WindowAbandoned {
		t.Fatalf("windowState=%s, want ABANDONED", c.windowState)
	}
	if c.users != nil || c.auth != nil || len(c.active) != 0 {
		t.Fatal("window state survived generation overflow")
	}
}

func TestNU4AdvanceFastForwardsAcrossJump(t *testing.T) {
	// M-2548/M-2567: a multi-day wall-clock jump seals a bounded
	// number of windows and lands in the current window.
	c, _ := testCollector(t)
	jump := testBase.Add(72 * time.Hour)
	c.advance(jump)
	wantStart := jump.Truncate(windowSize)
	if !c.start.Equal(wantStart) {
		t.Fatalf("start=%v, want current window %v after jump", c.start, wantStart)
	}
}

func TestNU4ParseStateRejectsSeqOverflow(t *testing.T) {
	// M-2471: a state file whose Seq leaves no increment headroom is
	// corruption, not a lineage.
	raw := []byte(`{"value":1,"seq":18446744073709551615,"clean_shutdown":true,"counter_base_unverified":false}`)
	if _, ok := parseForensicStateFile(raw); ok {
		t.Fatal("state with max uint64 Seq accepted")
	}
}

func TestNU4DecodeIngestAckStrict(t *testing.T) {
	// M-2507: trailing data after the ACK object rejects it.
	if _, ok := decodeIngestAck(strings.NewReader(`{"Ack":true,"Code":"QUEUED"} {}`)); ok {
		t.Fatal("ACK with trailing object accepted")
	}
	ack, ok := decodeIngestAck(strings.NewReader("{\"Ack\":true,\"Code\":\"QUEUED\"}\n"))
	if !ok || !ack.Ack || ack.Code != "QUEUED" {
		t.Fatalf("clean ACK rejected: %+v ok=%v", ack, ok)
	}
}

func TestNU4EnqueueForensicRowBound(t *testing.T) {
	// M-2434: a report with more rows than the window tables can
	// hold is rejected before any marshal work.
	q := newReportQueue()
	defer q.drain()
	r := ForensicReport{NodeID: 1, Rows: make([]ForensicRow, MaxForensicUsers+MaxForensicCountsOnlyUsers+1)}
	dropped := false
	if q.enqueueForensic(r, time.Now(), func() { dropped = true }) {
		t.Fatal("oversized-row report admitted")
	}
	if !dropped {
		t.Fatal("rejection was not counted via onDrop")
	}
}

func TestNU4ForensicLockIsExclusive(t *testing.T) {
	// M-2474: the OS flock refuses a second holder (in-process
	// registry alone cannot see another process).
	if runtime.GOOS == "windows" {
		t.Skip("flock sibling is a no-op on Windows")
	}
	path := filepath.Join(t.TempDir(), "diag-forensic-dropped-1")
	first, err := lockForensicStateFile(path)
	if err != nil {
		t.Fatalf("first lock: %v", err)
	}
	defer first.Close()
	if _, err := lockForensicStateFile(path); err == nil {
		t.Fatal("second lock on the same state file succeeded")
	}
}

func TestNU4CompactionKeepsHeadroom(t *testing.T) {
	// M-2611: after compaction the table must not land exactly full.
	c, _ := testCollector(t)
	if !c.installForensicSessionTable(64) {
		t.Fatal("session table install failed")
	}
	sessions := make([]*Session, 8)
	for i := range sessions {
		sessions[i] = &Session{}
		if c.addForensicSession(sessions[i]) == nil {
			t.Fatalf("session %d not registered", i)
		}
	}
	if !c.compactForensicSessions() {
		t.Fatal("compaction failed")
	}
	if c.forensicSessionCapacity <= c.forensicSessions.Len() {
		t.Fatalf("capacity=%d live=%d: table left instantly full",
			c.forensicSessionCapacity, c.forensicSessions.Len())
	}
}
