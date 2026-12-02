package diagnostics

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testBase = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func testTable(t *testing.T) *ASNTable {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "asn.json")
	content := `{"version":3,"groups":{"meta":[64500],"streaming":[64501]},"ranges":{"64500":["203.0.113.0/24"],"64501":["198.51.100.0/24"]}}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	table, err := LoadASNTable(path)
	if err != nil {
		t.Fatal(err)
	}
	if table.version != 3 {
		t.Fatalf("table version = %d, want 3", table.version)
	}
	return table
}

func testCollector(t *testing.T) (*Collector, *Channel) {
	t.Helper()
	channel := &Channel{queue: newReportQueue(), forensicQueue: newReportQueue()}
	c := NewCollector(channel, testTable(t), 42)
	generation := uint64(7)
	c.SetGeneration(&generation)
	if !c.enabled {
		t.Fatal("collector not enabled")
	}
	// Pin the window to a fixed clock so seals are deterministic.
	c.mu.Lock()
	c.start, c.since, c.last = testBase, testBase, testBase
	c.mu.Unlock()
	t.Cleanup(func() {
		c.mu.Lock()
		c.releaseForensicUsers()
		c.releaseForensicSessions()
		clear(c.active)
		c.mu.Unlock()
		channel.queue.drain()
		channel.forensicQueue.drain()
	})
	return c, channel
}

func drainReport(t *testing.T, channel *Channel) Report {
	t.Helper()
	r, ok := channel.queue.pop()
	if !ok {
		t.Fatal("no report was enqueued at seal")
	}
	return r
}

func TestAggregationFixture(t *testing.T) {
	c, channel := testCollector(t)
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("192.0.2.200") // not in the ASN table

	s1 := c.open(testBase.Add(10*time.Second), 1001, src, dst, false)
	if s1 == nil {
		t.Fatal("session 1 not opened")
	}
	s1.recordBytes(testBase.Add(20*time.Second), 1000, true)
	s1.recordBytes(testBase.Add(21*time.Second), 4000, false)
	s2 := c.open(testBase.Add(30*time.Second), 1001, src, dst, false)
	s2.close(testBase.Add(32*time.Second), false) // short connection (<3s)
	s1.close(testBase.Add(70*time.Second), false)

	c.advance(testBase.Add(windowSize))
	r := drainReport(t, channel)

	if r.Type != "diag.m1.v1" || r.NodeID != 42 || r.Generation != 7 {
		t.Fatalf("envelope mismatch: %+v", r)
	}
	if !r.Start.Equal(testBase) || !r.End.Equal(testBase.Add(windowSize)) {
		t.Fatalf("window mismatch: %v..%v", r.Start, r.End)
	}
	if r.ObservedConnections != 2 {
		t.Fatalf("observed_connections = %d, want 2", r.ObservedConnections)
	}
	if len(r.Users) != 1 {
		t.Fatalf("user rows = %d, want 1", len(r.Users))
	}
	row := r.Users[0]
	if row.UserID != 1001 || row.Opened != 2 || row.Closed != 2 {
		t.Fatalf("open/close mismatch: %+v", row)
	}
	if row.Up != 1000 || row.Down != 4000 {
		t.Fatalf("bytes mismatch: up=%d down=%d", row.Up, row.Down)
	}
	if row.Short != 1 {
		t.Fatalf("short_connection_count = %d, want 1", row.Short)
	}
	if row.Peak != 2 {
		t.Fatalf("active_peak = %d, want 2 (sessions overlapped)", row.Peak)
	}
	if row.Average <= 0 || row.Average > 2 {
		t.Fatalf("active_average out of range: %v", row.Average)
	}
	if row.Seconds != 300 || row.Quality != "full" {
		t.Fatalf("observed_seconds/quality = %d/%q, want 300/full", row.Seconds, row.Quality)
	}
	if row.DistinctSources != 1 || row.ConcurrentSources != 1 || row.Churn != 1 {
		t.Fatalf("source counts = distinct %d concurrent %d churn %d, want 1/1/1",
			row.DistinctSources, row.ConcurrentSources, row.Churn)
	}
}

func TestConnectErrorCountAndFailRatio(t *testing.T) {
	c, channel := testCollector(t)
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("192.0.2.200")

	// Four authenticated starts for the user: three fail connection
	// setup (the conntracker closes them with setupFailed=true after a
	// kernel handshake-failure signal), one establishes and later
	// closes normally.
	for i := 0; i < 3; i++ {
		s := c.open(testBase.Add(time.Duration(10+i)*time.Second), 1001, src, dst, false)
		if s == nil {
			t.Fatalf("failed session %d not opened", i)
		}
		s.close(testBase.Add(time.Duration(11+i)*time.Second), true)
	}
	ok := c.open(testBase.Add(20*time.Second), 1001, src, dst, false)
	ok.close(testBase.Add(30*time.Second), false)

	c.advance(testBase.Add(windowSize))
	r := drainReport(t, channel)
	if len(r.Users) != 1 {
		t.Fatalf("user rows = %d, want 1", len(r.Users))
	}
	row := r.Users[0]
	if row.Opened != 4 || row.Closed != 4 {
		t.Fatalf("opened/closed = %d/%d, want 4/4", row.Opened, row.Closed)
	}
	if row.Errors != 3 {
		t.Fatalf("connect_error_count = %d, want 3", row.Errors)
	}
	// The panel derives fail_ratio = connect_error_count /
	// connections_opened; it must be computable and non-zero here.
	failRatio := float64(row.Errors) / float64(row.Opened)
	if failRatio != 0.75 {
		t.Fatalf("fail_ratio = %v, want 0.75", failRatio)
	}
}

func TestConnectErrorCountStaysZeroOnNormalCloses(t *testing.T) {
	c, channel := testCollector(t)
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("192.0.2.200")

	// Normal closes and user disconnects never count as connect errors.
	for i := 0; i < 3; i++ {
		s := c.open(testBase.Add(time.Duration(10+i)*time.Second), 1001, src, dst, false)
		s.close(testBase.Add(time.Duration(20+i)*time.Second), false)
	}
	c.advance(testBase.Add(windowSize))
	r := drainReport(t, channel)
	if len(r.Users) != 1 {
		t.Fatalf("user rows = %d, want 1", len(r.Users))
	}
	if row := r.Users[0]; row.Errors != 0 {
		t.Fatalf("connect_error_count = %d, want 0 for normal closes", row.Errors)
	}
}

func TestUnauthenticatedSeparation(t *testing.T) {
	c, channel := testCollector(t)
	c.unauthenticated(testBase.Add(5*time.Second), "vless", "policy_close", true)
	c.unauthenticated(testBase.Add(6*time.Second), "vless", "policy_close", false)
	c.unauthenticated(testBase.Add(7*time.Second), "bogus", "policy_close", true) // dropped: protocol
	c.unauthenticated(testBase.Add(8*time.Second), "vless", "not_a_class", true)  // dropped: class
	c.advance(testBase.Add(windowSize))
	r := drainReport(t, channel)
	if len(r.Users) != 0 {
		t.Fatalf("unauthenticated traffic leaked into user rows: %+v", r.Users)
	}
	if len(r.Auth) != 1 {
		t.Fatalf("auth rows = %d, want 1", len(r.Auth))
	}
	row := r.Auth[0]
	if row.Protocol != "vless" || row.Result != "policy_close" || row.Total != 2 || row.Rejected != 1 {
		t.Fatalf("auth row mismatch: %+v", row)
	}
}

func TestClassifyFixtures(t *testing.T) {
	table := testTable(t)
	if got := table.lookup(netip.MustParseAddr("203.0.113.9")); got != meta {
		t.Fatalf("meta ASN lookup = %v", got)
	}
	if got := table.lookup(netip.MustParseAddr("198.51.100.9")); got != streaming {
		t.Fatalf("streaming ASN lookup = %v", got)
	}
	if got := table.lookup(netip.MustParseAddr("192.0.2.9")); got != unclassified {
		t.Fatalf("unknown ASN lookup = %v", got)
	}
	// Meta wins on ASN alone.
	if got := classify(meta, shape{}, time.Second, 0, 0, 0); got != meta {
		t.Fatalf("classify meta = %v", got)
	}
	// Streaming needs the ASN plus a down-heavy long shape.
	long := shape{up: 100, down: 10000}
	if got := classify(streaming, long, 60*time.Second, 0, 0, 0); got != streaming {
		t.Fatalf("classify streaming = %v", got)
	}
	if got := classify(streaming, long, 5*time.Second, 0, 0, 0); got != other {
		t.Fatalf("short streaming-ASN session = %v, want other", got)
	}
	// P2P shape: UDP, wide destination fan-out, bidirectional small packets.
	p2p := shape{udp: true, in: 5, out: 5, packets: 10, small: 9}
	if got := classify(unclassified, p2p, 10*time.Second, 20, 8, 10); got != p2pShape {
		t.Fatalf("classify p2p_shape = %v", got)
	}
	// Gaming shape: long, tiny, regular-interval UDP.
	game := shape{udp: true, up: 1000, down: 1000, regular: 3, gaps: 4}
	if got := classify(unclassified, game, 60*time.Second, 0, 1, 1); got != gaming {
		t.Fatalf("classify gaming = %v", got)
	}
	// Plain unknown TCP stays unclassified, never force-classified.
	if got := classify(unclassified, shape{}, 10*time.Second, 0, 0, 1); got != unclassified {
		t.Fatalf("classify unknown = %v", got)
	}
}

func TestCategoryRowAtCloseAndNoDoubleCount(t *testing.T) {
	c, channel := testCollector(t)
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("203.0.113.9") // meta range in the test table

	s := c.open(testBase.Add(10*time.Second), 1001, src, dst, false)
	s.recordBytes(testBase.Add(20*time.Second), 500, true)
	// Seal window 1 while the session is still open: its contribution so
	// far is reported as unclassified, exactly once.
	c.advance(testBase.Add(windowSize))
	r1 := drainReport(t, channel)
	var unclass *CategoryRow
	for i := range r1.Categories {
		if r1.Categories[i].Category == "unclassified" {
			unclass = &r1.Categories[i]
		}
	}
	if unclass == nil || unclass.Connections != 1 || unclass.Up != 500 {
		t.Fatalf("window 1 unclassified row = %+v", unclass)
	}
	// Close in window 2 with no further bytes: no new category row may be
	// emitted for the carried session.
	s.close(testBase.Add(windowSize+30*time.Second), false)
	c.advance(testBase.Add(2 * windowSize))
	r2 := drainReport(t, channel)
	if len(r2.Categories) != 0 {
		t.Fatalf("window 2 categories = %+v, want none (no double count)", r2.Categories)
	}
	// A session fully inside window 3 classifies by ASN at close.
	s3 := c.open(testBase.Add(2*windowSize+10*time.Second), 1001, src, dst, false)
	s3.recordBytes(testBase.Add(2*windowSize+20*time.Second), 700, false)
	s3.close(testBase.Add(2*windowSize+40*time.Second), false)
	c.advance(testBase.Add(3 * windowSize))
	r3 := drainReport(t, channel)
	if len(r3.Categories) != 1 || r3.Categories[0].Category != "meta" ||
		r3.Categories[0].Connections != 1 || r3.Categories[0].Down != 700 ||
		r3.Categories[0].ASNVersion != 3 {
		t.Fatalf("window 3 categories = %+v", r3.Categories)
	}
}

func TestNoDestinationValuesInPayload(t *testing.T) {
	c, channel := testCollector(t)
	src := netip.MustParseAddr("192.0.2.77")
	dst := netip.MustParseAddr("203.0.113.99")
	s := c.open(testBase.Add(10*time.Second), 1001, src, dst, false)
	s.recordBytes(testBase.Add(20*time.Second), 100, true)
	s.close(testBase.Add(30*time.Second), false)
	c.advance(testBase.Add(windowSize))
	r := drainReport(t, channel)
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"192.0.2.77", "203.0.113.99"} {
		if strings.Contains(string(raw), leaked) {
			t.Fatalf("payload leaks address value %s: %s", leaked, raw)
		}
	}
}

func TestDroppedCounterPersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	first, err := NewChannel("https://panel.example.invalid", "token", dir, 9)
	if err != nil {
		t.Fatal(err)
	}
	defer first.queue.drain()
	defer first.forensicQueue.drain()
	first.drop()
	first.drop()
	first.drop()
	if err := first.persist(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "diag-m1-dropped-9"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "3" {
		t.Fatalf("state file = %q, want \"3\"", raw)
	}
	second, err := NewChannel("https://panel.example.invalid", "token", dir, 9)
	if err != nil {
		t.Fatal(err)
	}
	defer second.queue.drain()
	defer second.forensicQueue.drain()
	if got := second.drops.Load(); got != 3 {
		t.Fatalf("drops after restart = %d, want 3 (monotonic)", got)
	}
	second.drop()
	if got := second.drops.Load(); got != 4 {
		t.Fatalf("drops after one more drop = %d, want 4", got)
	}
}

func TestQueueFullCountsDrop(t *testing.T) {
	channel := &Channel{queue: newReportQueue()}
	defer channel.queue.drain()
	channel.queue.maxReports = 1
	channel.enqueue(Report{NodeID: 1})
	channel.enqueue(Report{NodeID: 2}) // over capacity -> oldest evicted + counted
	if got := channel.drops.Load(); got != 1 {
		t.Fatalf("drops = %d, want 1", got)
	}
	head, ok := channel.queue.pop()
	// LOG1-M-06-R2-R1: with identity-rotation priority, node 1 holds
	// the higher retention priority in the initial window, so the
	// incoming node 2 report is the one sacrificed.
	if !ok || head.NodeID != 1 {
		t.Fatalf("survivor node = %d (ok=%v), want 1 (rotation priority)", head.NodeID, ok)
	}
}

func TestChannelIsolationUnreachablePanel(t *testing.T) {
	dir := t.TempDir()
	channel, err := NewChannel("https://127.0.0.1:1", "token", dir, 9)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		channel.Run(ctx)
	}()
	// Enqueue must never block the producer even with the panel down.
	channel.enqueue(Report{End: time.Now()})
	time.Sleep(1500 * time.Millisecond) // let a send attempt fail
	cancel()
	<-done
	// The undeliverable report is accounted as dropped on shutdown, and
	// the counter is persisted for the next process lifetime.
	if got := channel.drops.Load(); got != 1 {
		t.Fatalf("drops = %d, want 1 (undeliverable report accounted)", got)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "diag-m1-dropped-9"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "1" {
		t.Fatalf("persisted drops = %q, want \"1\"", raw)
	}
}

func TestCorruptForensicDropStateDegradesWithoutBlockingM1(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "diag-m1-dropped-9"), []byte("3"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "diag-forensic-dropped-9"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	ch, err := NewChannel("https://panel.example.invalid", "token", dir, 9)
	if err != nil {
		t.Fatalf("corrupt forensic state prevented channel creation: %v", err)
	}
	defer ch.queue.drain()
	defer ch.forensicQueue.drain()
	if got := ch.forensicDrops.Load(); got != 0 {
		t.Fatalf("corrupt forensic state loaded as %d, want 0", got)
	}
	if !ch.forensicPersistenceDegraded.Load() {
		t.Fatal("corrupt forensic state did not mark persistence degraded")
	}
	ch.enqueue(Report{NodeID: 1, Start: testBase, End: testBase.Add(windowSize)})
	if _, ok := ch.queue.pop(); !ok {
		t.Fatal("M1 send path could not queue after corrupt forensic state")
	}

	if err := os.WriteFile(filepath.Join(dir, "diag-m1-dropped-9"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewChannel("https://panel.example.invalid", "token", dir, 9); err == nil {
		t.Fatal("corrupt M1 state unexpectedly allowed channel creation")
	}
}

func TestForensicNodeFairEviction(t *testing.T) {
	q := newReportQueue()
	defer q.drain()
	q.maxReports = 3
	start := testBase
	for round := 0; round < 30; round++ {
		node := round%3 + 1
		q.enqueueForensic(ForensicReport{NodeID: node, Start: start.Add(time.Duration(round) * windowSize), Rows: []ForensicRow{{UserID: node}}},
			time.Now(), func() {})
	}
	minBacklog, maxBacklog := 100, 0
	for node := 1; node <= 3; node++ {
		n, _ := q.forensicNodeCounts.Get(node)
		if n < minBacklog {
			minBacklog = n
		}
		if n > maxBacklog {
			maxBacklog = n
		}
	}
	if maxBacklog-minBacklog > 1 {
		t.Fatalf("queued forensic backlogs are not node-fair: %v", q.forensicNodeCounts)
	}
}

func TestR3ForensicFairEvictionMoreNodesThanCapacity(t *testing.T) {
	q := newReportQueue()
	defer q.drain()
	q.maxReports = 3
	base := testBase
	dropped := make(map[int]int)
	for window := 0; window < 30; window++ {
		start := base.Add(time.Duration(window) * windowSize)
		for node := 1; node <= 10; node++ {
			q.enqueueForensic(ForensicReport{
				NodeID: node,
				Start:  start,
				Rows:   []ForensicRow{{UserID: node}},
			}, time.Now(), func() {
				dropped[node]++
			})
		}
	}
	sacrificed := 0
	for node := 1; node <= 10; node++ {
		if dropped[node] > 0 {
			sacrificed++
		}
	}
	if sacrificed == 0 {
		t.Fatal("no forensic reports were sacrificed under overload")
	}
	if sacrificed < 2 {
		t.Fatalf("eviction starvation: only node(s) %v were sacrificed", dropped)
	}
}

func TestEmbeddedASNTableLoads(t *testing.T) {
	table, err := LoadASNTable("")
	if err != nil {
		t.Fatal(err)
	}
	if table.version < 1 {
		t.Fatalf("embedded table version = %d", table.version)
	}
	// AS32934 (Meta) ranges are part of the shipped table.
	if got := table.lookup(netip.MustParseAddr("31.13.24.1")); got != meta {
		t.Fatalf("embedded Meta lookup = %v", got)
	}
}
