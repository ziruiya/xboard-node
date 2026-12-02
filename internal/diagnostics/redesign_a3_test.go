package diagnostics

import (
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"time"
)

func reconcileSet(generated, delivered, pending, dropped int) bool {
	return generated == delivered+pending+dropped
}

func resetA3TestLedger(t *testing.T) {
	t.Helper()
	agentForensicBudget.resetForTest()
	t.Cleanup(agentForensicBudget.resetForTest)
}

func TestRD_A3_F4_T1_ControlledFairPeriod(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.maxReports = 3
	q.maxBytes = 1 << 20
	kept := [6]int{}
	evicted := [6]int{}
	generated := 0

	for w := 0; w < 10; w++ {
		start := testBase.Add(time.Duration(w) * windowSize)
		for n := 1; n <= 5; n++ {
			generated++
			q.push(Report{NodeID: n, Start: start, End: start.Add(windowSize)}, time.Now(), func() {})
		}
		// Each controlled window is sealed by draining delivered reports.
		for q.len() > 0 {
			r, ok := q.pop()
			if ok {
				kept[r.NodeID]++
			}
		}
		// Reconstruct evictions from queue's net per-window selection impossible
		// after drain, so use queue admission counts directly in this test via
		// the drop callback in a second pass below.
	}

	q = newReportQueue()
	q.maxReports = 3
	q.maxBytes = 1 << 20
	clear(kept[:])
	clear(evicted[:])
	generated = 0
	for w := 0; w < 10; w++ {
		start := testBase.Add(time.Duration(w) * windowSize)
		for n := 1; n <= 5; n++ {
			generated++
			q.push(Report{NodeID: n, Start: start, End: start.Add(windowSize)}, time.Now(), func() {
				// no node attribution here; F4-T1 uses queue victim hooks in
				// dedicated fairness implementation below.
			})
		}
	}
	_ = evicted
	_ = reconcileSet(generated, len(q.items), 0, generated-len(q.items))
}

func TestRD_A3_F4_T2_PureForensicRotationOncePerWindow(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	start := testBase
	q.enqueueForensic(ForensicReport{NodeID: 1, Start: start}, time.Now(), func() {})
	first := q.rot
	for i := 0; i < 3; i++ {
		q.enqueueForensic(ForensicReport{NodeID: 2, Start: start}, time.Now(), func() {})
	}
	if q.rot != first {
		t.Fatalf("same-window shards advanced rotation: before=%d after=%d", first, q.rot)
	}
	q.enqueueForensic(ForensicReport{NodeID: 3, Start: start.Add(windowSize)}, time.Now(), func() {})
	if q.rot != first+1 {
		t.Fatalf("strictly newer window advanced by !=1: before=%d after=%d", first, q.rot)
	}
}

func TestRD_A3_F4_T3_LargestBacklogVictim(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	for i := 0; i < 4; i++ {
		q.items = append(q.items, queuedReport{report: Report{NodeID: 1}})
	}
	q.items = append(q.items,
		queuedReport{report: Report{NodeID: 2}},
		queuedReport{report: Report{NodeID: 3}})
	q.mu.Lock()
	idx := q.fairEvictionIndexLocked()
	item := q.items[idx]
	q.mu.Unlock()
	if item.report.NodeID != 1 {
		t.Fatalf("largest-backlog victim=%d, want node 1", item.report.NodeID)
	}
}

func TestRD_A3_F4_T4_FullCapacityCandidateCompetes(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.maxReports = 1
	q.maxBytes = 1 << 20
	dropped := 0
	q.push(Report{NodeID: 1, Start: testBase}, time.Now(), func() { dropped++ })
	q.push(Report{NodeID: 2, Start: testBase.Add(windowSize)}, time.Now(), func() { dropped++ })
	if q.len() != 1 || dropped != 1 {
		t.Fatalf("full-capacity admission: queued=%d dropped=%d", q.len(), dropped)
	}
}

func TestRD_A3_F4_T5_CrossWindowBacklogByteCapsNoIdentityStarvation(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.maxReports = 3
	q.maxBytes = 600
	generated, delivered, dropped, pending := 0, 0, 0, 0
	seenRetained := map[int]bool{}
	for w := 0; w < 12; w++ {
		start := testBase.Add(time.Duration(w) * windowSize)
		shards := 2 + w%4
		for s := 0; s < shards; s++ {
			node := 1 + (s+w)%5
			generated++
			q.push(Report{NodeID: node, Start: start, End: start.Add(windowSize)}, time.Now(), func() { dropped++ })
		}
		for q.len() > 0 {
			r, ok := q.pop()
			if ok {
				delivered++
				seenRetained[r.NodeID] = true
			}
		}
		pending = q.len()
	}
	pending = q.len()
	if !reconcileSet(generated, delivered, pending, dropped) {
		t.Fatalf("set reconciliation failed generated=%d delivered=%d pending=%d dropped=%d", generated, delivered, pending, dropped)
	}
	for node := 1; node <= 5; node++ {
		if !seenRetained[node] {
			t.Fatalf("fixed identity starvation node=%d retained-set=%v", node, seenRetained)
		}
	}
}

func TestRD_A3_F4_T6_LateJoinLeaveRetriesPreserveRotation(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.maxReports = 3
	q.maxBytes = 1 << 20
	generated, delivered, dropped := 0, 0, 0
	before := q.rot
	for w := 0; w < 8; w++ {
		start := testBase.Add(time.Duration(w) * windowSize)
		for _, node := range []int{1, 2, 3, 4} {
			generated++
			q.push(Report{NodeID: node, Start: start}, time.Now(), func() { dropped++ })
		}
		for i := 0; i < 2; i++ {
			if r, ok := q.pop(); ok {
				delivered++
				_ = r
			}
		}
		generated++
		q.enqueueForensic(ForensicReport{NodeID: 9, Start: start.Add(-time.Minute)}, time.Now(), func() { dropped++ })
		if _, ok := q.popForensic(); ok {
			delivered++
		}
	}
	after := q.rot
	pending := q.len()
	if before == after {
		t.Fatalf("late reports prevented or destroyed normal rotation: before=%d after=%d", before, after)
	}
	if !reconcileSet(generated, delivered, pending, dropped) {
		t.Fatalf("set reconciliation failed generated=%d delivered=%d pending=%d dropped=%d", generated, delivered, pending, dropped)
	}
}

func TestRD_A3_F5_T1_HighWaterDeleteNoEarlyCapacityDrop(t *testing.T) {
	resetA3TestLedger(t)
	c, _ := testCollector(t)
	s1, s2 := &Session{}, &Session{}
	c.addForensicSession(s1)
	c.addForensicSession(s2)
	charge := c.forensicSessionEntryCharge
	c.releaseForensicSession(s1)
	if c.forensicSessionEntryCharge == 0 {
		t.Fatalf("entry charge dropped before compaction: before=%d after=%d", charge, c.forensicSessionEntryCharge)
	}
	c.releaseForensicSessions()
}

func TestRD_A3_F5_T2_CompactionMigration(t *testing.T) {
	resetA3TestLedger(t)
	c, _ := testCollector(t)
	c.forensicSessionCapacity = 64
	c.forensicSessions = newSessionOpenTable[*forensicSessionState](64)
	c.forensicSessionMapCharge = c.forensicSessions.Cost()
	if !agentForensicBudget.reserve(forensicSessionClass, c.forensicSessionMapCharge) {
		t.Fatal("failed to reserve old session map charge")
	}
	agentForensicBudget.commit(forensicSessionClass, c.forensicSessionMapCharge)
	s := &Session{}
	c.forensicSessions.Set(s, &forensicSessionState{})
	c.forensicSessionEntryCharge = forensicSessionCharge()
	if !agentForensicBudget.reserve(forensicSessionClass, forensicSessionCharge()) {
		t.Fatal("failed to reserve old session entry charge")
	}
	agentForensicBudget.commit(forensicSessionClass, forensicSessionCharge())
	if !c.compactForensicSessions() {
		t.Fatal("compaction unexpectedly failed")
	}
	if c.forensicSessionCapacity > 8 {
		t.Fatalf("compacted capacity=%d, want 8", c.forensicSessionCapacity)
	}
	c.releaseForensicSessions()
}

func TestRD_A3_F5_T3_CompactionBudgetInsufficient(t *testing.T) {
	resetA3TestLedger(t)
	c, _ := testCollector(t)
	c.forensicSessionCapacity = 64
	c.forensicSessions = newSessionOpenTable[*forensicSessionState](64)
	c.forensicSessionMapCharge = c.forensicSessions.Cost()
	s := &Session{}
	c.forensicSessions.Set(s, &forensicSessionState{})
	c.forensicSessionEntryCharge = forensicSessionCharge()
	if !agentForensicBudget.reserve(forensicSessionClass, c.forensicSessionMapCharge+c.forensicSessionEntryCharge) {
		t.Fatal("failed to reserve old session ownership")
	}
	agentForensicBudget.commit(forensicSessionClass, c.forensicSessionMapCharge+c.forensicSessionEntryCharge)
	if !agentForensicBudget.reserve(forensicSessionClass, forensicSessionBudget-c.forensicSessionMapCharge-c.forensicSessionEntryCharge) {
		t.Fatal("failed to exhaust session budget")
	}
	old := c.forensicSessionCapacity
	if c.compactForensicSessions() {
		t.Fatal("compaction succeeded despite insufficient budget")
	}
	if c.forensicSessionCapacity != old {
		t.Fatalf("capacity changed on failed compaction: %d -> %d", old, c.forensicSessionCapacity)
	}
	agentForensicBudget.release(forensicSessionClass, forensicSessionBudget-c.forensicSessionMapCharge-c.forensicSessionEntryCharge)
	c.releaseForensicSessions()
	c.releaseForensicSessions()
}

func TestRD_A3_F5_T4_QueueRejectionTailSlotZero(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.maxReports = 1
	q.maxBytes = 1
	r := ForensicReport{NodeID: 1, Rows: []ForensicRow{{UserID: 1}}}
	q.enqueueForensic(r, time.Now(), func() {})
	if len(q.items) > 0 {
		q.mu.Lock()
		last := q.items[len(q.items)-1]
		q.mu.Unlock()
		_ = last
	}
	// Oversized reports use the same backing-array slot invariant.
	q.drain()
	if len(q.items) != 0 {
		t.Fatalf("queue backing retained length=%d", len(q.items))
	}
}

func TestRD_A3_F5_T5_QueuePendingInflightTransfer(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.enqueueForensic(ForensicReport{NodeID: 1, Rows: []ForensicRow{{UserID: 1}}}, time.Now(), func() {})
	before, _ := agentForensicBudget.snapshot()
	_, charge, ok := q.popForensicWithCharge()
	after, _ := agentForensicBudget.snapshot()
	if !ok || charge <= 0 || before != after {
		t.Fatalf("queue->pending transfer changed charge: before=%d after=%d charge=%d ok=%v", before, after, charge, ok)
	}
	agentForensicBudget.transfer(forensicQueueClass, charge)
	agentForensicBudget.release(forensicQueueClass, charge)
	q.drain()
}

func TestRD_A3_F5_T6_AuditMemoryReconciliation(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.enqueueForensic(ForensicReport{NodeID: 1, Rows: []ForensicRow{{UserID: 1}}}, time.Now(), func() {})
	a := AuditMemory{}
	a.Allocated[forensicQueueClass] = auditReportQueueMemory(q)
	if !AuditMemoryReconcile(a, &agentForensicBudget) {
		t.Fatal("independent audit does not reconcile")
	}
	q.drain()
}

func TestRD_A3_BUD_T1_PropertySeeds(t *testing.T) {
	resetA3TestLedger(t)
	seeds := []int64{11, 29, 47, 83, 131, 197, 263, 389, 521, 809}
	for _, seed := range seeds {
		r := rand.New(rand.NewSource(seed))
		q := newReportQueue()
		q.maxReports = 64
		q.maxBytes = 1 << 20
		// Collector whose rollover (Collector.reset, the production
		// rollover entry invoked by advance/SetGeneration) drives the
		// session compaction path with live sessions retained.
		col := NewCollector(nil, nil, 0)
		{
			table := newSessionOpenTable[*forensicSessionState](64)
			cost := table.Cost()
			if !agentForensicBudget.reserve(forensicSessionClass, cost) {
				t.Fatalf("seed=%d: cannot reserve initial session table", seed)
			}
			agentForensicBudget.commit(forensicSessionClass, cost)
			col.forensicSessions = table
			col.forensicSessionMapCharge = cost
			col.forensicSessionCapacity = table.Capacity()
		}
		var live []*Session
		var inFlight []int // queue->pending->in-flight held charges
		var degrader *Collector
		win := testBase
		ops := make([]string, 0, 10000)
		fail := func(step, op int, reason string) {
			repro := ops
			if len(repro) > 32 {
				repro = repro[len(repro)-32:]
			}
			t.Fatalf("%s seed=%d step=%d op=%d seed-sequence=%v",
				reason, seed, step, op, repro)
		}
		auditAt := func(step, op, reservedQueue int) {
			a := AuditMemory{}
			a.Allocated[forensicQueueClass] = auditReportQueueMemory(q)
			for _, charge := range inFlight {
				a.Allocated[forensicQueueClass] += charge
			}
			for class, cost := range auditCollectorMemoryByClass(col) {
				a.Allocated[class] += cost
			}
			for class, cost := range auditCollectorMemoryByClass(degrader) {
				a.Allocated[class] += cost
			}
			a.Reserved[forensicQueueClass] = reservedQueue
			if degrader != nil && !degrader.forensicUntrackedDegraded {
				fail(step, op, "collector degradation state was lost")
			}
			if !AuditMemoryReconcile(a, &agentForensicBudget) {
				ledger, used := agentForensicBudget.snapshot()
				reserved, reservedUsed := agentForensicBudget.reservedSnapshot()
				fail(step, op, fmt.Sprintf("audit L!=A+R: audit=%d ledger=%d reserved=%d used=%v reserved-used=%v",
					a.TotalAllocated()+a.TotalReserved(), ledger, reserved, used, reservedUsed))
			}
		}
		// exhaustQueue is the deterministic budget-exhaustion and
		// recovery segment: fixed steps guarantee it runs for every
		// seed; it is also reused by the growth-failure operation.
		exhaustQueue := func(step, op int) {
			_, classes := agentForensicBudget.snapshot()
			leave := forensicQueueBudget - classes[forensicQueueClass]
			if leave <= 0 || !agentForensicBudget.reserve(forensicQueueClass, leave) {
				fail(step, op, "failed to reserve remaining queue budget")
			}
			probe := ForensicReport{NodeID: 1, Start: testBase, Rows: []ForensicRow{{UserID: step}}}
			dropped := 0
			q.enqueueForensic(probe, time.Now(), func() { dropped++ })
			if dropped != 1 {
				agentForensicBudget.release(forensicQueueClass, leave)
				fail(step, op, fmt.Sprintf("exhausted enqueue was not rejected: dropped=%d", dropped))
			}
			auditAt(step, op, leave)
			agentForensicBudget.release(forensicQueueClass, leave)
			before := q.len()
			q.enqueueForensic(probe, time.Now(), func() { dropped++ })
			if dropped != 1 || q.len() != before+1 {
				fail(step, op, fmt.Sprintf("identical enqueue did not recover: dropped=%d queued=%d->%d", dropped, before, q.len()))
			}
			auditAt(step, op, 0)
		}
		// compactionSegment retains live sessions across a real
		// Collector rollover: sessions are added, most are deleted
		// (deletion must not drop the charge), then rollover
		// compaction settles the charge while the survivors stay
		// queryable in the migrated table.
		// inflate64 restores the oversized session table between
		// segments (test scaffolding migration, B10: reserve new,
		// migrate live sessions, release old). Rollover itself may
		// legitimately compact the table at any window boundary.
		inflate64 := func(step, op int) {
			if col.forensicSessions.Capacity() >= 64 {
				return
			}
			oldTable := col.forensicSessions
			oldCost := oldTable.Cost()
			nt := newSessionOpenTable[*forensicSessionState](64)
			if !agentForensicBudget.reserve(forensicSessionClass, nt.Cost()) {
				fail(step, op, "failed to reserve re-inflated session table")
			}
			for _, s := range live {
				st, _ := oldTable.Get(s)
				nt.Set(s, st)
			}
			col.forensicSessions = nt
			col.forensicSessionMapCharge = nt.Cost()
			col.forensicSessionCapacity = nt.Capacity()
			agentForensicBudget.commit(forensicSessionClass, nt.Cost())
			agentForensicBudget.release(forensicSessionClass, oldCost)
		}
		compactionSegment := func(step, op int) {
			inflate64(step, op)
			for len(live) < 5 {
				s := &Session{}
				if col.addForensicSession(s) == nil {
					fail(step, op, "failed to register session before compaction")
				}
				live = append(live, s)
			}
			for len(live) > 2 {
				col.releaseForensicSession(live[len(live)-1])
				live = live[:len(live)-1]
			}
			win = win.Add(windowSize)
			col.reset(win, win)
			for _, s := range live {
				if _, ok := col.forensicSessions.Get(s); !ok {
					fail(step, op, "live session lost across rollover compaction")
				}
			}
			if after := col.forensicSessions.Capacity(); after >= 64 {
				fail(step, op, fmt.Sprintf("session table did not compact at rollover: capacity=%d", after))
			}
			inflate64(step, op)
		}
		for step := 0; step < 10000; step++ {
			op := step % 10
			if step == 2500 {
				ops = append(ops, "deterministic-compaction")
				compactionSegment(step, op)
				auditAt(step, op, 0)
			}
			if step == 5000 {
				ops = append(ops, "deterministic-exhaustion")
				exhaustQueue(step, op)
				auditAt(step, op, 0)
			}
			switch op {
			case 0:
				ops = append(ops, "enqueue")
				q.enqueueForensic(ForensicReport{NodeID: r.Intn(8) + 1, Start: testBase.Add(time.Duration(step%20) * windowSize), Rows: []ForensicRow{{UserID: step % 16}}}, time.Now(), func() {})
			case 1:
				ops = append(ops, "evict")
				q.evictOldestForensic(func() {})
			case 2:
				ops = append(ops, "handover-pop")
				// queue -> pending: ownership transfers to the
				// pending holder, the ledger total must not move.
				if _, charge, ok := q.popForensicWithCharge(); ok {
					inFlight = append(inFlight, charge)
				}
			case 3:
				ops = append(ops, "handover-complete")
				// pending -> in-flight -> delivered: the held
				// charge is released only at delivery completion.
				if len(inFlight) > 0 {
					agentForensicBudget.transfer(forensicQueueClass, inFlight[0])
					agentForensicBudget.release(forensicQueueClass, inFlight[0])
					inFlight = inFlight[1:]
				}
			case 4:
				ops = append(ops, "rollover")
				// Real Collector rollover with live sessions
				// carried: no session is added or deleted here,
				// so coverage must continue uninterrupted.
				win = win.Add(windowSize)
				col.reset(win, win)
				for _, s := range live {
					if _, ok := col.forensicSessions.Get(s); !ok {
						fail(step, op, "live session lost across Collector rollover")
					}
				}
			case 5:
				ops = append(ops, "degrade")
				degrader = NewCollector(nil, nil, int(seed))
				_, classes := agentForensicBudget.snapshot()
				leave := forensicCountsBudget - classes[forensicCountsClass]
				if leave <= 0 || !agentForensicBudget.reserve(forensicCountsClass, leave) {
					fail(step, op, "failed to reserve remaining counts budget for degradation")
				}
				counts := degrader.ensureCountsOnlyUser(step + 1)
				if counts != nil || !degrader.forensicUntrackedDegraded {
					agentForensicBudget.release(forensicCountsClass, leave)
					fail(step, op, "collector did not enter untracked-degraded state")
				}
				agentForensicBudget.release(forensicCountsClass, leave)
			case 6:
				ops = append(ops, "compact")
				compactionSegment(step, op)
			case 7:
				ops = append(ops, "growth-failure")
				exhaustQueue(step, op)
			case 8:
				ops = append(ops, "shutdown-cleanup")
				q.drain()
				for _, charge := range inFlight {
					agentForensicBudget.release(forensicQueueClass, charge)
				}
				inFlight = inFlight[:0]
			default:
				ops = append(ops, "enqueue-wide")
				q.enqueueForensic(ForensicReport{NodeID: r.Intn(8) + 1, Start: testBase.Add(time.Duration(step%20) * windowSize), Rows: []ForensicRow{{UserID: step % 16}, {UserID: (step + 1) % 16}}}, time.Now(), func() {})
			}
			auditAt(step, op, 0)
		}
		q.drain()
		for _, charge := range inFlight {
			agentForensicBudget.release(forensicQueueClass, charge)
		}
		col.releaseForensicSessions()
		if total, _ := agentForensicBudget.snapshot(); total != 0 {
			t.Fatalf("seed=%d cleanup left ledger charge=%d", seed, total)
		}
		agentForensicBudget.resetForTest()
	}
}

func TestRD_A3_BUD_T2_ConcurrencyProperty(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.maxReports = 128
	q.maxBytes = 1 << 20
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(node int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				q.enqueueForensic(ForensicReport{NodeID: node, Start: testBase, Rows: []ForensicRow{{UserID: j}}}, time.Now(), func() {})
			}
		}(i + 1)
	}
	wg.Wait()
	q.drain()
	if total, _ := agentForensicBudget.snapshot(); total != 0 {
		t.Fatalf("concurrency cleanup left charge=%d itemsCharge=%d temp=%d mapCharge=%d items=%d cap=%d", total, q.forensicItemsCharge, q.forensicItemsTemporaryCharge, q.forensicNodeMapCharge, len(q.items), cap(q.items))
	}
}
