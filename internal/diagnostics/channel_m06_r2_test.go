package diagnostics

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
	"unsafe"
)

// GPT M-06-R2 scenario A: multi-window production against a panel
// that stays down, with a queue cap that forces real eviction.
// dropped must be > 0, the queue must stay bounded, accounting must
// be exact, and after recovery every node must land at least one
// window — no fixed starvation — verified per node.
func TestM06R2SustainedOverloadEvictionFairness(t *testing.T) {
	ingest := &fakeIngest{fail503: true}
	srv := httptest.NewTLSServer(http.HandlerFunc(ingest.handler))
	defer srv.Close()
	ch := newTestChannel(t, srv)
	ch.queue.maxReports = 40
	runChannel(t, ch)
	base := time.Now().Add(-8 * windowSize).Truncate(windowSize)
	const nodes = 17
	const windows = 8
	produced := 0
	for w := 0; w < windows; w++ {
		start := base.Add(time.Duration(w) * windowSize)
		for n := 1; n <= nodes; n++ {
			ch.enqueue(windowReport(n, start))
			produced++
		}
		if got := ch.queue.len(); got > 40 {
			t.Fatalf("queued = %d, want <= 40 (bounded)", got)
		}
	}
	// Hold the outage until the sender has genuinely failed, and
	// confirm eviction actually happened (this is the condition the
	// first review round found missing).
	time.Sleep(1500 * time.Millisecond)
	if got := ingest.attemptCount(); got == 0 {
		t.Fatal("sender never attempted delivery during the outage")
	}
	if got := ch.drops.Load(); got == 0 {
		t.Fatal("drops = 0: eviction never triggered, overload not exercised")
	}
	ingest.setFail(false)
	waitFor(t, "overload backlog drain", 180*time.Second, func() bool {
		return ch.queue.len() == 0 && ingest.landedTotal() > 0
	})
	landed := ingest.landedTotal()
	dropped := int(ch.drops.Load())
	if landed+dropped != produced {
		t.Fatalf("landed %d + dropped %d = %d, want %d (full accounting)", landed, dropped, landed+dropped, produced)
	}
	for n := 1; n <= nodes; n++ {
		seen := 0
		for w := 0; w < windows; w++ {
			seen += ingest.landedFor(n, base.Add(time.Duration(w)*windowSize))
		}
		if seen == 0 {
			t.Fatalf("node %d landed nothing across the overload (starved)", n)
		}
	}
}

// GPT M-06-R2 scenario B: active node count (17) exceeds the
// retainable single-report capacity (10). Eviction must not
// permanently concentrate on a fixed node set: the per-window
// survivor sets must rotate and their union must cover every node.
func TestM06R2CapacityBelowNodeCountRotation(t *testing.T) {
	ch := &Channel{queue: newReportQueue()}
	defer ch.queue.drain()
	ch.queue.maxReports = 10
	base := time.Now().Add(-10 * windowSize).Truncate(windowSize)
	const nodes = 17
	// Step-1 rotation sweeps the retained set by one node per
	// window; covering 17 nodes at capacity 10 needs 8 windows.
	const windows = 10
	snapshots := make([]map[int]bool, 0, windows)
	for w := 0; w < windows; w++ {
		start := base.Add(time.Duration(w) * windowSize)
		for n := 1; n <= nodes; n++ {
			ch.enqueue(windowReport(n, start))
		}
		set := make(map[int]bool)
		ch.queue.mu.Lock()
		for _, item := range ch.queue.items {
			set[item.report.NodeID] = true
		}
		ch.queue.mu.Unlock()
		if len(set) > 10 {
			t.Fatalf("window %d survivors = %d, want <= 10 (bounded)", w, len(set))
		}
		snapshots = append(snapshots, set)
	}
	if got := ch.drops.Load(); got == 0 {
		t.Fatal("drops = 0: eviction never triggered")
	}
	union := make(map[int]bool)
	for _, set := range snapshots {
		for n := range set {
			union[n] = true
		}
	}
	if len(union) != nodes {
		missing := []int{}
		for n := 1; n <= nodes; n++ {
			if !union[n] {
				missing = append(missing, n)
			}
		}
		t.Fatalf("survivor union covers %d/%d nodes; permanently starved: %v", len(union), nodes, missing)
	}
	distinct := make(map[string]bool)
	for _, set := range snapshots {
		key := fmt.Sprint(set)
		distinct[key] = true
	}
	if len(distinct) < 2 {
		t.Fatal("survivor set identical every window: eviction pinned to a fixed node set")
	}
}

// GPT M-06-R3: the node-statistics map is hard-bounded and stale
// entries are actually pruned.
func TestM06R3NodeMapBoundedAndPruned(t *testing.T) {
	q := newReportQueue()
	defer q.drain()
	now := time.Now()
	drops := 0
	onDrop := func() { drops++ }
	// 10000 distinct node IDs inside the staleness window: the map
	// must stop at the hard cap, keeping the most recently seen.
	for n := 1; n <= 10000; n++ {
		q.push(Report{NodeID: n}, now, onDrop)
	}
	q.mu.Lock()
	size := q.nodes.Len()
	_, recentKept := q.nodes.Get(10000)
	q.mu.Unlock()
	if size > maxTrackedNodes {
		t.Fatalf("node map size = %d, want <= %d", size, maxTrackedNodes)
	}
	if !recentKept {
		t.Fatal("most recent node was pruned by the cap")
	}
	// After the staleness horizon, one fresh push prunes the rest.
	q.push(Report{NodeID: 999999}, now.Add(nodeStaleIn+time.Minute), onDrop)
	q.mu.Lock()
	size = q.nodes.Len()
	_, freshKept := q.nodes.Get(999999)
	var remaining []int
	q.nodes.Range(func(id int, _ time.Time) bool {
		remaining = append(remaining, id)
		return true
	})
	q.mu.Unlock()
	if !freshKept || size != 1 {
		t.Fatalf("after stale prune: map size = %d, fresh kept = %v, remaining=%v; want 1/true", size, freshKept, remaining)
	}
	if got := q.softLimit(); got != minQueueReports {
		t.Fatalf("softLimit after prune = %d, want floor %d", got, minQueueReports)
	}
}

// GPT M-06-R3: the byte estimate that bounds the queue must cover
// the actual in-memory footprint of a maximal report, so the 32MiB
// cap is a real memory bound.
func TestM06R3EstimateCoversInMemoryFootprint(t *testing.T) {
	r := Report{
		NodeID: 1,
		Users:  make([]UserRow, 5000),
		Auth:   make([]AuthRow, 8),
		Categories: []CategoryRow{
			{Category: "streaming", ASNVersion: 3},
		},
	}
	for i := range r.Users {
		r.Users[i].Quality = "complete"
	}
	for i := range r.Auth {
		r.Auth[i].Protocol = "vless"
		r.Auth[i].Result = "policy_close"
	}
	footprint := int(unsafe.Sizeof(r))
	footprint += len(r.Users) * int(unsafe.Sizeof(UserRow{}))
	for _, u := range r.Users {
		footprint += len(u.Quality)
	}
	footprint += len(r.Auth) * int(unsafe.Sizeof(AuthRow{}))
	for _, a := range r.Auth {
		footprint += len(a.Protocol) + len(a.Result)
	}
	footprint += len(r.Categories) * int(unsafe.Sizeof(CategoryRow{}))
	for _, c := range r.Categories {
		footprint += len(c.Category)
	}
	if est := estimateReportSize(r); est < footprint {
		t.Fatalf("estimate %d < in-memory footprint %d (byte cap would not bound memory)", est, footprint)
	}
}

// GPT M-06-R3: concurrent producers plus shutdown while a backlog is
// undeliverable — every produced report is accounted exactly once,
// and the persisted counter matches.
func TestM06R3ConcurrentProducersShutdownAccounting(t *testing.T) {
	dir := t.TempDir()
	ch, err := NewChannel("https://127.0.0.1:1", "token", dir, 9)
	if err != nil {
		t.Fatal(err)
	}
	cancel, done := runChannel(t, ch)
	_ = done
	const producers = 8
	const perProducer = 25
	var wg sync.WaitGroup
	for p := 0; p < producers; p++ {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			for i := 0; i < perProducer; i++ {
				ch.enqueue(Report{NodeID: p + 1, End: time.Now()})
			}
		}(p)
	}
	wg.Wait()
	time.Sleep(1200 * time.Millisecond) // let send attempts fail
	cancel()
	<-done
	produced := producers * perProducer
	if got := int(ch.drops.Load()); got != produced {
		t.Fatalf("drops after shutdown = %d, want %d (every undeliverable report counted once)", got, produced)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "diag-m1-dropped-9"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != fmt.Sprint(produced) {
		t.Fatalf("persisted drops = %q, want %q", raw, fmt.Sprint(produced))
	}
}

// GPT M-06-R3: concurrent producers against a flapping panel
// (failing, then recovering) — after full drain, landed + dropped
// accounts for every produced report exactly once.
func TestM06R3FlappingPanelConcurrentAccounting(t *testing.T) {
	ingest := &fakeIngest{fail503: true}
	srv := httptest.NewTLSServer(http.HandlerFunc(ingest.handler))
	defer srv.Close()
	ch := newTestChannel(t, srv)
	runChannel(t, ch)
	base := time.Now().Add(-4 * windowSize).Truncate(windowSize)
	const nodes = 17
	const windows = 4
	produced := nodes * windows
	var wg sync.WaitGroup
	for w := 0; w < windows; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			start := base.Add(time.Duration(w) * windowSize)
			for n := 1; n <= nodes; n++ {
				ch.enqueue(windowReport(n, start))
			}
		}(w)
	}
	wg.Wait()
	time.Sleep(1200 * time.Millisecond)
	if got := ingest.attemptCount(); got == 0 {
		t.Fatal("sender never attempted delivery while panel was failing")
	}
	ingest.setFail(false)
	waitFor(t, "flapping backlog full accounting", 180*time.Second, func() bool {
		return ch.queue.len() == 0 &&
			ingest.landedTotal()+int(ch.drops.Load()) == produced
	})
	if got := ingest.landedTotal(); got == 0 {
		t.Fatal("nothing landed after recovery")
	}
}
