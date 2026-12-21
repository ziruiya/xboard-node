package diagnostics

import (
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"
	"unsafe"
)

func rd2A3ControlCost(ch *Channel, ack chan forensicPersistAck) int {
	cost := 0
	if ch.forensicPersistSignal != nil {
		cost += forensicChanOverhead + cap(ch.forensicPersistSignal)*int(unsafe.Sizeof(forensicPersistRequest{}))
	}
	if ch.forensicWake != nil {
		cost += forensicChanOverhead + cap(ch.forensicWake)*int(unsafe.Sizeof(struct{}{}))
	}
	if ch.stateLog != nil {
		cost += forensicChanOverhead + cap(ch.stateLog)*int(unsafe.Sizeof(""))
	}
	if ack != nil {
		cost += forensicChanOverhead + cap(ack)*int(unsafe.Sizeof(forensicPersistAck{}))
	}
	return cost
}

func rd2A3Audit(c *Collector, ch *Channel, pending *ForensicReport, ack chan forensicPersistAck) AuditMemory {
	a := AuditMemory{Allocated: auditCollectorMemoryByClass(c), LedgerSelfBacking: auditLedgerBacking(&agentForensicBudget)}
	// The M1 report backing predates LOG-2. Its schedule containers are charged.
	a.Allocated[forensicQueueClass] = rd2A2ScheduleCost(ch.queue) + auditReportQueueMemory(ch.forensicQueue)
	if pending != nil {
		a.Allocated[forensicQueueClass] += int(unsafe.Sizeof(*pending)) + len(pending.Rows)*int(unsafe.Sizeof(ForensicRow{}))
	}
	a.Allocated[forensicBufferClass] = rd2A3ControlCost(ch, ack)
	return a
}

func rd2A3Check(t *testing.T, stage string, a AuditMemory) {
	t.Helper()
	total, used := agentForensicBudget.snapshot()
	want := a.Allocated
	for class, reserved := range a.Reserved {
		want[class] += reserved
	}
	if !AuditMemoryReconcile(a, &agentForensicBudget) || used != want || total > ForensicMemoryBudget {
		t.Fatalf("%s: ledger total=%d classes=%v want=%v audit=%+v", stage, total, used, want, a)
	}
}

func rd2A3Reserve(t *testing.T, l *forensicBudgetLedger, class forensicBudgetClass, size int) uint64 {
	t.Helper()
	h, ok := l.reserveHandle(class, size)
	if !ok {
		t.Fatalf("reserve %d bytes in class %d failed", size, class)
	}
	return h
}

func TestRDRework_BUD_T4_OwnershipBoundRelease(t *testing.T) {
	var l forensicBudgetLedger
	// Verdict counterexample: A1=100/A2=100 (allocated), R=200 (reserved).
	hA1 := rd2A3Reserve(t, &l, forensicQueueClass, 100)
	hA2 := rd2A3Reserve(t, &l, forensicQueueClass, 100)
	if !l.commitHandle(hA1) || !l.commitHandle(hA2) {
		t.Fatal("commit A1/A2 failed")
	}
	hR := rd2A3Reserve(t, &l, forensicQueueClass, 200)
	l.releaseHandle(hA1)
	l.releaseHandle(hA2)
	if reserved, _ := l.reservedSnapshot(); reserved != 200 {
		t.Fatalf("reserved=%d, want R's 200", reserved)
	}
	if records := l.records[forensicQueueClass]; len(records) != 1 || records[0].id != hR {
		t.Fatalf("R did not survive A1 and A2 release: %+v", records)
	}
	mustPanic := func(name string, settle func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("%s did not panic", name)
			}
		}()
		settle()
	}
	mustPanic("release R while reserved", func() { l.releaseHandle(hR) })
	mustPanic("abort settled A1", func() { l.abortHandle(hA1) })
	l.abortHandle(hR)
	hAggregate := rd2A3Reserve(t, &l, forensicQueueClass, 200)
	if !l.commitHandle(hAggregate) {
		t.Fatal("commit aggregate failed")
	}
	l.releaseHandle(hAggregate)
	if total, _ := l.snapshot(); l.used[forensicQueueClass] != 0 ||
		len(l.records[forensicQueueClass]) != 0 || total != auditLedgerBacking(&l) {
		t.Fatalf("ownership survived equivalent settlements: total=%d records=%+v", total, l.records[forensicQueueClass])
	}
}

func TestRD2A3_BUD_RecordGrowthHardCap(t *testing.T) {
	// Leave enough room for the payload alone at the first doubling.
	var near forensicBudgetLedger
	for _, class := range []forensicBudgetClass{forensicSketchClass, forensicCountsClass, forensicQueueClass, forensicBufferClass} {
		rd2A3Reserve(t, &near, class, forensicBudgetCaps[class])
	}
	initial, _ := near.snapshot()
	growth := 16 * ledgerRecordSize
	rd2A3Reserve(t, &near, forensicSessionClass, ForensicMemoryBudget-initial-growth-growth-15)
	for i := 1; i < 16; i++ {
		rd2A3Reserve(t, &near, forensicSessionClass, 1)
	}
	before, _ := near.snapshot()
	if _, ok := near.reserveHandle(forensicSessionClass, 1); ok {
		t.Fatal("reservation crossed the hard cap by growing ledger backing")
	}
	if after, _ := near.snapshot(); after != before || cap(near.records[forensicSessionClass]) != 16 {
		t.Fatal("failed reservation changed ledger backing or occupancy")
	}
}

func TestRD_A3_BUD_T1_PropertySeeds(t *testing.T) {
	for seed := int64(1); seed <= 10; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			resetA3TestLedger(t)
			c, ch := testCollector(t)
			q := ch.forensicQueue
			q.maxReports = 16
			rng := rand.New(rand.NewSource(seed))
			now := testBase
			var active []*Session
			var pending *ForensicReport
			var handle uint64
			var drops int
			drop := func() { drops++ }
			enqueue := func() {
				q.enqueueForensic(ForensicReport{NodeID: c.node, Start: c.start,
					Rows: []ForensicRow{{UserID: 1 + rng.Intn(128)}}}, now, drop)
			}
			open := func() {
				// open returns nil under budget pressure; a nil entry
				// would panic closeAt instead of exercising the model.
				if s := c.open(now, 1+rng.Intn(128), rd2A2Source, rd2A2Target, false, 443); s != nil {
					active = append(active, s)
				}
			}
			closeAt := func(i int) {
				active[i].closeReason(now, ReasonEstablished)
				active[i] = active[len(active)-1]
				active = active[:len(active)-1]
			}
			check := func(stage string, step int) {
				t.Helper()
				rd2A3Check(t, fmt.Sprintf("%s step %d", stage, step), rd2A3Audit(c, ch, pending, nil))
			}
			if !c.installForensicSessionTable(64) {
				t.Fatal("initial session table unavailable")
			}
			for i := 0; i <= 64; i++ {
				open()
				if i <= q.maxReports {
					enqueue()
				}
				check("exhaustion", i)
			}
			if c.forensicSessions.Len() != 64 || q.len() != q.maxReports || drops == 0 {
				t.Fatal("session and queue bounds were not exercised")
			}
			for len(active) > 3 {
				closeAt(rng.Intn(len(active)))
				check("recovery close", len(active))
			}
			// A production rollover compacts the 64-slot table while carrying sessions.
			now = c.start.Add(windowSize)
			c.advance(now)
			if c.forensicSessions.Capacity() != 8 || c.forensicSessions.Len() != len(active) {
				t.Fatal("rollover did not compact with live session ownership")
			}
			check("recovery rollover", 0)
			q.drain()
			check("recovery drain", 1)

			var hits [10]int
			for step := 0; step < 10000; step++ {
				op := rng.Intn(100)
				switch {
				case op < 27:
					open()
					hits[0]++
				case op < 47:
					if len(active) > 0 {
						closeAt(rng.Intn(len(active)))
						hits[1]++
					}
				case op < 65:
					enqueue()
					hits[2]++
				case op < 75:
					if pending == nil {
						var ok bool
						pending, _, handle, ok = q.popForensicWithCharge()
						if ok {
							hits[3]++
						}
					}
				case op < 84:
					if pending != nil {
						agentForensicBudget.releaseHandle(handle)
						pending, handle = nil, 0
						hits[4]++
					}
				case op < 90:
					if q.evictOldestForensic(drop) {
						hits[5]++
					}
				case op < 93:
					now = c.start.Add(windowSize)
					c.advance(now)
					hits[6]++
				case op < 95:
					c.compactForensicSessions()
					hits[7]++
				case op < 98:
					c.SetForensicEnabled(rng.Intn(2) == 0)
					hits[8]++
				default:
					// A fresh queue needs item growth even though its schedule tables exist.
					probe := newReportQueue()
					reserve := forensicQueueBudget - rd2A3Audit(c, ch, pending, nil).Allocated[forensicQueueClass] - auditReportQueueMemory(probe)
					held := rd2A3Reserve(t, &agentForensicBudget, forensicQueueClass, reserve)
					before := drops
					probe.enqueueForensic(ForensicReport{NodeID: c.node}, now, drop)
					if probe.items != nil || drops != before+1 {
						t.Fatal("failed growth left backing or did not reject")
					}
					a := rd2A3Audit(c, ch, pending, nil)
					a.Allocated[forensicQueueClass] += auditReportQueueMemory(probe)
					a.Reserved[forensicQueueClass] = reserve
					rd2A3Check(t, "failed growth", a)
					agentForensicBudget.abortHandle(held)
					probe.drain()
					hits[9]++
				}
				check("random", step)
			}
			for op, count := range hits {
				if count == 0 {
					t.Fatalf("operation %d was never exercised", op)
				}
			}
			if pending != nil {
				agentForensicBudget.releaseHandle(handle)
			}
		})
	}
}

func TestRDRework_BUD_T2_ConcurrentOwnershipHardCap(t *testing.T) {
	resetA3TestLedger(t)
	ch := rd2ActiveChannel(t, t.TempDir(), 603)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprint(w, `{"ack":true,"code":"QUEUED"}`)
	}))
	defer server.Close()
	rd2UseReceiver(ch, server)
	cancel, done := rdRunChannel(t, ch)
	defer cancel()
	c := rd2Collector(t, ch, 42)
	base := c.start
	stop, sampled := make(chan struct{}), make(chan struct{})
	var samples, peak int
	go func() {
		defer close(sampled)
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				total, _ := agentForensicBudget.snapshot()
				peak = max(peak, total)
				samples++
			}
		}
	}()
	var workers sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := 0; i < 500; i++ {
				now := base.Add(time.Duration(i/125)*windowSize + time.Second)
				s := c.open(now, 1+worker*64+i%64, rd2A2Source, rd2A2Target, false, 443)
				if s != nil {
					s.closeReason(now, ReasonEstablished)
				}
				ch.dropForensic() // Force real owner wakeups and on-disk watermark updates.
			}
		}()
	}
	workers.Add(1)
	go func() {
		defer workers.Done()
		for window := 1; window <= 4; window++ {
			time.Sleep(3 * time.Millisecond)
			c.mu.Lock()
			c.advance(base.Add(time.Duration(window) * windowSize))
			c.mu.Unlock()
		}
	}()
	workers.Wait()
	rdWaitFor(t, "real owner persisted sampled workload", func() bool {
		ch.persistenceMu.Lock()
		defer ch.persistenceMu.Unlock()
		return ch.forensicPersisted > 0
	})
	cancel()
	rd2Await(t, done, 3*time.Second, "delivery and owner shutdown")
	rd2Await(t, ch.ownerExited, 3*time.Second, "owner exit")
	close(stop)
	<-sampled
	raw, err := os.ReadFile(ch.forensicState)
	if err != nil {
		t.Fatal(err)
	}
	state, ok := parseForensicStateFile(raw)
	if !ok || !state.CleanShutdown || state.Value < 2000 || samples == 0 || peak > ForensicMemoryBudget {
		t.Fatalf("state=%+v valid=%t samples=%d peak=%d", state, ok, samples, peak)
	}
	c.releaseForensicUsers()
	c.releaseForensicSessions()
	rd2A3Check(t, "joined", AuditMemory{LedgerSelfBacking: auditLedgerBacking(&agentForensicBudget)})
	t.Logf("%d samples, peak %d bytes, durable watermark %d", samples, peak, state.Value)
}

func TestRDRework_BUD_T3_CategoryCoverageCharged(t *testing.T) {
	resetA3TestLedger(t)
	ch := rd2ActiveChannel(t, t.TempDir(), 604)
	defer ch.releaseForensicControlCharge()
	defer ch.queue.drain()
	defer ch.forensicQueue.drain()
	c := NewCollector(ch, nil, 42)
	defer c.releaseForensicSessions()
	defer c.releaseForensicUsers()

	// B01–B06: sketch, counts row, overflow registry, live and retired
	// session sidecars, queued report and both queues' scheduling objects.
	u, _ := c.ensureForensicUser(1)
	c.markForensicDegraded(2)
	live, retired := &Session{}, &Session{}
	if u == nil || c.forensicCounts.Len() != 1 || c.forensicOverflowUsers.Len() != 1 ||
		!c.installForensicSessionTable(64) || c.addForensicSession(live) == nil || c.addForensicSession(retired) == nil {
		t.Fatal("could not establish all collector allocation classes")
	}
	c.releaseForensicSession(retired)
	report := ForensicReport{NodeID: 42, Start: testBase, Rows: []ForensicRow{{UserID: 1}}}
	ch.forensicQueue.enqueueForensic(report, testBase, func() { t.Fatal("report dropped") })
	rd2A3Check(t, "B01–B06 queued and B09/B11 controls", rd2A3Audit(c, ch, nil, nil))
	pending, _, pendingHandle, ok := ch.forensicQueue.popForensicWithCharge()
	if !ok {
		t.Fatal("missing pending report")
	}
	defer agentForensicBudget.releaseHandle(pendingHandle)
	rd2A3Check(t, "B08 pending", rd2A3Audit(c, ch, pending, nil))

	// B09: construct and own an actual ACK channel, then exercise the
	// DRAINING discard path after ownership transfer to the channel owner.
	ackHandle, ok := agentForensicBudget.reserveHandle(forensicBufferClass, forensicAckChannelCharge)
	if !ok {
		t.Fatal("ACK reservation failed")
	}
	requestAck := make(chan forensicPersistAck, 1)
	request := forensicPersistRequest{ack: requestAck, ackHandle: ackHandle}
	agentForensicBudget.commitHandle(ackHandle)
	rd2A3Check(t, "B09 ACK survives caller timeout", rd2A3Audit(c, ch, pending, request.ack))
	ch.setSubsystemState(SubsystemDraining)
	if ch.handleOwnerRequest(request) {
		t.Fatal("non-final request stopped owner")
	}
	if ack := <-request.ack; ack != (forensicPersistAck{}) {
		t.Fatalf("discarded request ACK=%+v", ack)
	}
	rd2A3Check(t, "B09 ACK disposed by draining owner", rd2A3Audit(c, ch, pending, nil))

	// B09 snapshot, B10 parse, B11 ledger backing. Idle transient costs
	// are zero after successful write/parse and after an early write abort.
	snapshot := forensicStateFile{Value: 1, Seq: 1, CleanShutdown: false}
	if err := ch.writeForensicState(snapshot); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(ch.forensicState)
	if err != nil {
		t.Fatal(err)
	}
	if parsed, ok := parseForensicStateFile(raw); !ok || parsed != snapshot {
		t.Fatalf("persisted snapshot=%+v valid=%t", parsed, ok)
	}
	rd2A3Check(t, "B09/B10 idle", rd2A3Audit(c, ch, pending, nil))

	// B10: capture the real old table before migration. Recompute both
	// Cost() values after migration while both are still owned.
	old := c.forensicSessions
	forensicCompactionHook = func(stage string) {
		if stage == "migrated" {
			a := rd2A3Audit(c, ch, pending, nil)
			a.Allocated[forensicSessionClass] += old.Cost()
			rd2A3Check(t, "B10 migration peak", a)
		}
	}
	defer func() { forensicCompactionHook = nil }()
	if !c.compactForensicSessions() || c.forensicSessions == old {
		t.Fatal("compaction did not migrate the table")
	}
	rd2A3Check(t, "B10 migration complete", rd2A3Audit(c, ch, pending, nil))
}

func TestRD2A3_BUD_FailedReserveLeavesNoObjects(t *testing.T) {
	resetA3TestLedger(t)
	session := rd2A2Exhaust(t, forensicSessionClass)
	sketch := rd2A2Exhaust(t, forensicSketchClass)
	counts := rd2A2Exhaust(t, forensicCountsClass)
	queue := rd2A2Exhaust(t, forensicQueueClass)
	// The advisory partitions sum to the hard cap. Leave room for ledger
	// backing while blocking every buffer allocation large enough to need it.
	c := NewCollector(nil, nil, 42)
	if c.addForensicSession(&Session{}) != nil || c.forensicSessions != nil ||
		c.forensicSessionMapCharge != 0 || c.forensicSessionEntryCharge != 0 {
		t.Fatal("failed B04 reservation left session storage")
	}
	u, row := c.ensureForensicUser(42)
	if u != nil || row != nil || c.forensicUsers != nil || c.forensicCounts != nil ||
		c.forensicOverflowUsers != nil || c.forensicUserMapBaseCharge != 0 ||
		c.forensicCountsMapBaseCharge != 0 || c.forensicOverflowMapBaseCharge != 0 {
		t.Fatal("failed B01–B03 reservations left user storage")
	}
	q := newReportQueue()
	q.ensureForensicCoverage()
	if q.nodes != nil || q.pos != nil || q.forensicNodeCounts != nil ||
		q.order != nil || q.scratchNodes != nil || q.scratchCounts != nil ||
		q.forensicNodeMapCharge != 0 || q.forensicAuxCharge != 0 {
		t.Fatal("failed B06 reservation left schedule storage")
	}
	queue()
	counts()
	sketch()
	session()

	buffer := rd2A2Exhaust(t, forensicBufferClass)
	ch, err := NewChannel("https://panel.example.invalid", "token", t.TempDir(), 605)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.queue.drain()
	defer ch.forensicQueue.drain()
	if ch.forensicPersistSignal != nil || ch.forensicWake != nil || ch.stateLog != nil || ch.forensicControlCharge != 0 {
		t.Fatal("failed B09/B11 reservation left control channels")
	}
	if err := ch.dirtyMarkForensic(); err == nil || ch.ownerAck != nil {
		t.Fatal("failed B09 ACK reservation did not refuse startup")
	}
	if err := ch.writeForensicState(forensicStateFile{}); err == nil {
		t.Fatal("failed B09 write reservation produced output")
	}
	if _, err := os.Stat(ch.forensicState); !os.IsNotExist(err) {
		t.Fatalf("failed B09 write left a file: %v", err)
	}
	if _, ok := parseForensicStateFile([]byte(`{"value":0,"seq":0,"clean_shutdown":false,"counter_base_unverified":false}`)); ok {
		t.Fatal("failed B10 parse reservation produced a result")
	}
	drops := 0
	ch.forensicQueue.enqueueForensic(ForensicReport{NodeID: 42}, testBase, func() { drops++ })
	if drops != 1 || ch.forensicQueue.items != nil || ch.forensicQueue.forensicItemsCharge != 0 {
		t.Fatal("failed B08 marshal reservation left a queued report")
	}
	if retry, accepted := ch.sendForensic(t.Context(), ForensicReport{}); retry || accepted {
		t.Fatal("failed B08 send reservation reached delivery")
	}
	c.channel, c.windowState = ch, WindowOpen
	ch.setSubsystemState(SubsystemActive)
	c.sealForensic()
	if ch.forensicQueue.len() != 0 || c.windowState == WindowDelivering {
		t.Fatal("failed B07 seal reservation left a surviving shard")
	}
	buffer()
	rd2A3Check(t, "after failed reserves", rd2A3Audit(c, ch, nil, nil))
}

func TestRD2A3_BUD_UnsentStartupACKReleased(t *testing.T) {
	resetA3TestLedger(t)
	ch := &Channel{forensicExitBudget: time.Millisecond}
	if err := ch.dirtyMarkForensic(); err == nil {
		t.Fatal("startup unexpectedly sent to nil owner signal")
	}
	rd2A3Check(t, "unsent ACK", AuditMemory{LedgerSelfBacking: auditLedgerBacking(&agentForensicBudget)})
}
