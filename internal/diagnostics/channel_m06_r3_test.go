package diagnostics

import (
	"fmt"
	"testing"
	"time"
)

// GPT M-06-R2-R1 regression: the reviewer's deterministic
// counterexample — 3 nodes, capacity 1, fixed arrival order 1,2,3,
// sender paused. Under position-based eviction node 1 starved on
// every window. With identity-rotation priority the retained node
// must rotate across windows and every node must be retained at
// least once over six windows.
func TestM06R2R1GPTCounterexampleRotation(t *testing.T) {
	ch := &Channel{queue: newReportQueue()}
	defer ch.queue.drain()
	ch.queue.maxReports = 1
	base := time.Now().Add(-6 * windowSize).Truncate(windowSize)
	survivors := make(map[int]int)
	for w := 0; w < 6; w++ {
		start := base.Add(time.Duration(w) * windowSize)
		for n := 1; n <= 3; n++ {
			ch.enqueue(windowReport(n, start))
		}
		if got := ch.queue.len(); got != 1 {
			t.Fatalf("window %d: queued = %d, want 1", w, got)
		}
		head, ok := ch.queue.pop()
		if !ok {
			t.Fatalf("window %d: queue empty", w)
		}
		survivors[head.NodeID]++
		// Re-admit the survivor: the sender is paused, so the
		// retained report stays queued across windows.
		ch.queue.push(head, time.Now(), func() {})
	}
	for n := 1; n <= 3; n++ {
		if survivors[n] == 0 {
			t.Fatalf("node %d never retained across 6 windows (starved); survivors=%v", n, survivors)
		}
	}
}

// GPT M-06-R2-R1 sweep: across node/capacity combinations with
// capacity below the node count, the union of per-window survivor
// sets must cover every node — eviction loss rotates by identity.
func TestM06R2R1RotationSweep(t *testing.T) {
	combos := []struct{ nodes, cap int }{
		{2, 1}, {3, 1}, {5, 2}, {17, 3}, {17, 10},
	}
	base := time.Now().Add(-20 * windowSize).Truncate(windowSize)
	for _, combo := range combos {
		t.Run(fmt.Sprintf("nodes=%d/cap=%d", combo.nodes, combo.cap), func(t *testing.T) {
			ch := &Channel{queue: newReportQueue()}
			defer ch.queue.drain()
			ch.queue.maxReports = combo.cap
			union := make(map[int]bool)
			// Step-1 rotation sweeps the retained set by one node per
			// window, so full coverage needs nodes-cap+1 windows; 20
			// covers every combo here.
			for w := 0; w < 20; w++ {
				start := base.Add(time.Duration(w) * windowSize)
				for n := 1; n <= combo.nodes; n++ {
					ch.enqueue(windowReport(n, start))
				}
				ch.queue.mu.Lock()
				for _, item := range ch.queue.items {
					union[item.report.NodeID] = true
				}
				ch.queue.mu.Unlock()
			}
			if len(union) != combo.nodes {
				t.Fatalf("nodes=%d cap=%d: survivor union covers %d nodes, want %d (fixed starvation remains)",
					combo.nodes, combo.cap, len(union), combo.nodes)
			}
			if got := ch.drops.Load(); got == 0 {
				t.Fatalf("nodes=%d cap=%d: drops = 0, eviction never triggered", combo.nodes, combo.cap)
			}
		})
	}
}

// GPT M-06-R2-R1-R1 regression: the reviewer's byte-cap
// counterexample — 2 nodes, 512B reports, 1000B byte hard cap, so
// exactly one report is retainable while the count soft limit is
// 128. A capacity-derived rotation step (128 mod 2 = 0) would never
// rotate priority and node 2 would starve. With the fixed step of
// 1, retention must alternate and both nodes must be retained.
func TestM06R2R1R1ByteCapRotation(t *testing.T) {
	ch := &Channel{queue: newReportQueue()}
	defer ch.queue.drain()
	ch.queue.maxBytes = 1000 // one 512B report fits; two do not
	base := time.Now().Add(-4 * windowSize).Truncate(windowSize)
	retained := make(map[int]int)
	for w := 0; w < 4; w++ {
		start := base.Add(time.Duration(w) * windowSize)
		for n := 1; n <= 2; n++ {
			ch.enqueue(windowReport(n, start))
		}
		if got := ch.queue.len(); got != 1 {
			t.Fatalf("window %d: queued = %d, want 1 (byte cap)", w, got)
		}
		ch.queue.mu.Lock()
		retained[ch.queue.items[0].report.NodeID]++
		ch.queue.mu.Unlock()
	}
	if got := ch.drops.Load(); got == 0 {
		t.Fatal("drops = 0: byte-cap eviction never triggered")
	}
	for n := 1; n <= 2; n++ {
		if retained[n] == 0 {
			t.Fatalf("node %d never retained under byte-cap rotation (starved); retained=%v", n, retained)
		}
	}
}

// GPT M-06-R3-R1: pop must clear the vacated slot so the backing
// array does not retain the removed report's data.
func TestM06R3R1PopZeroesSlot(t *testing.T) {
	q := newReportQueue()
	defer q.drain()
	r := Report{NodeID: 7, Users: make([]UserRow, 3)}
	q.push(r, time.Now(), func() {})
	q.mu.Lock()
	backing := q.items[:cap(q.items)]
	q.mu.Unlock()
	if _, ok := q.pop(); !ok {
		t.Fatal("pop failed")
	}
	if backing[0].report.Users != nil || backing[0].size != 0 {
		t.Fatalf("vacated slot not cleared: %+v", backing[0])
	}
}

// GPT M-06-R3-R1: eviction removal must clear the vacated tail slot.
func TestM06R3R1RemoveAtZeroesTail(t *testing.T) {
	q := newReportQueue()
	defer q.drain()
	for n := 1; n <= 3; n++ {
		q.push(Report{NodeID: n, Users: make([]UserRow, n)}, time.Now(), func() {})
	}
	backing := q.items[:cap(q.items)]
	q.removeAt(0)
	if got := len(q.items); got != 2 {
		t.Fatalf("len after removeAt = %d, want 2", got)
	}
	if q.items[0].report.NodeID != 2 || q.items[1].report.NodeID != 3 {
		t.Fatalf("order after removeAt = [%d %d], want [2 3]", q.items[0].report.NodeID, q.items[1].report.NodeID)
	}
	if backing[2].report.Users != nil || backing[2].size != 0 {
		t.Fatalf("tail slot not cleared: %+v", backing[2])
	}
}

// GPT M-06-R3-R1: a single report whose estimated size alone
// exceeds the byte hard cap is rejected and counted, never queued;
// a within-cap report is still admitted.
func TestM06R3R1OversizedSingleReportRejected(t *testing.T) {
	ch := &Channel{queue: newReportQueue()}
	defer ch.queue.drain()
	ch.queue.maxBytes = 1000
	ch.enqueue(Report{NodeID: 1}) // ~512B estimated: admitted
	if got := ch.queue.len(); got != 1 {
		t.Fatalf("queued = %d, want 1 (small report admitted)", got)
	}
	ch.enqueue(Report{NodeID: 2, Users: make([]UserRow, 100)}) // ~16.5KB: rejected
	if got := ch.drops.Load(); got != 1 {
		t.Fatalf("drops = %d, want 1 (oversized single report counted)", got)
	}
	if got := ch.queue.len(); got != 1 {
		t.Fatalf("queued = %d, want 1 (oversized report not queued)", got)
	}
}
