package diagnostics

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func testForensicReport(node int, start time.Time) ForensicReport {
	return ForensicReport{
		Type:   "diag.forensic.v1",
		NodeID: node,
		Start:  start,
		End:    start.Add(windowSize),
		Rows:   []ForensicRow{{UserID: node}},
	}
}

// Forensic submissions must never change M1's established report encoding.
func TestR1DualChannelForensicFloodDoesNotBlockM1(t *testing.T) {
	ingest := &fakeIngest{}
	srv := httptest.NewTLSServer(http.HandlerFunc(ingest.handler))
	defer srv.Close()
	ch := newTestChannel(t, srv)
	ch.forensicQueue.maxReports = 16
	runChannel(t, ch)
	start := time.Now().Add(-windowSize).Truncate(windowSize)
	for i := 1; i <= 40; i++ {
		ch.enqueueForensic(testForensicReport(i, start))
	}
	const m1Reports = 12
	for i := 1; i <= m1Reports; i++ {
		ch.enqueue(windowReport(i, start))
	}
	waitFor(t, "all M1 reports under forensic load", 20*time.Second, func() bool {
		return ingest.landedM1Total() == m1Reports
	})
	if got := ch.drops.Load(); got != 0 {
		t.Fatalf("M1 drops=%d under forensic flood; want 0", got)
	}
	if got := ch.forensicDrops.Load(); got == 0 {
		t.Fatal("forensic queue did not account for its bounded overload")
	}
}

func TestR1ForensicFailureDoesNotBlockM1AndShutdownAccountsPending(t *testing.T) {
	ingest := &fakeIngest{failForensic: true}
	srv := httptest.NewTLSServer(http.HandlerFunc(ingest.handler))
	defer srv.Close()
	ch := newTestChannel(t, srv)
	cancel, done := runChannel(t, ch)
	start := time.Now().Add(-windowSize).Truncate(windowSize)
	ch.enqueueForensic(testForensicReport(1, start))
	waitFor(t, "forensic failure attempt", 5*time.Second, func() bool {
		return ingest.forensicAttemptCount() > 0
	})
	ch.enqueue(windowReport(1, start))
	waitFor(t, "healthy M1 delivery during forensic backoff", 5*time.Second, func() bool {
		return ingest.landedM1Total() == 1
	})
	if got := ch.drops.Load(); got != 0 {
		t.Fatalf("M1 drops=%d, want 0", got)
	}
	if got := ch.forensicDrops.Load(); got != 0 {
		t.Fatalf("forensic drops before shutdown=%d, want pending retry retained", got)
	}
	cancel()
	<-done
	if got := ch.forensicDrops.Load(); got != 1 {
		t.Fatalf("forensic drops after shutdown=%d, want one pending report", got)
	}
}

func TestR1ForensicRetryPendingIsNotOverwritten(t *testing.T) {
	ingest := &fakeIngest{failForensic: true}
	srv := httptest.NewTLSServer(http.HandlerFunc(ingest.handler))
	defer srv.Close()
	ch := newTestChannel(t, srv)
	ch.forensicRetryDelay = 50 * time.Millisecond
	runChannel(t, ch)
	start := time.Now().Add(-windowSize).Truncate(windowSize)
	for i := 1; i <= 3; i++ {
		ch.enqueueForensic(testForensicReport(i, start))
	}
	waitFor(t, "first forensic retry", 5*time.Second, func() bool {
		return ingest.forensicAttemptCount() > 0
	})
	if got := ch.forensicQueue.len(); got != 2 {
		t.Fatalf("queued forensic reports=%d while first is pending, want 2", got)
	}
	if got := ch.forensicDrops.Load(); got != 0 {
		t.Fatalf("forensic drops while retry pending=%d, want 0", got)
	}
	ingest.setForensicFail(false)
	waitFor(t, "all forensic reports after recovery", 10*time.Second, func() bool {
		return ingest.landedForensicTotal() == 3 && ch.forensicQueue.len() == 0
	})
	if got := ch.forensicDrops.Load(); got != 0 {
		t.Fatalf("forensic drops after recovery=%d, want 0", got)
	}
}

func TestR1ForensicEnableSwitchLeavesM1Enabled(t *testing.T) {
	c, ch := testCollector(t)
	c.SetForensicEnabled(false)
	session := c.open(testBase.Add(time.Second), 1001, netipAddr("192.0.2.1"),
		netipAddr("198.51.100.1"), false, 443)
	if session == nil {
		t.Fatal("M1 session was disabled with forensic collection")
	}
	session.close(testBase.Add(2*time.Second), false)
	c.advance(testBase.Add(windowSize))
	if _, ok := ch.queue.pop(); !ok {
		t.Fatal("M1 report missing while forensic collection is disabled")
	}
	if got := ch.forensicQueue.len(); got != 0 {
		t.Fatalf("forensic queue length=%d while disabled, want 0", got)
	}
}

func netipAddr(value string) netip.Addr {
	return netip.MustParseAddr(value)
}

func TestR1GlobalForensicBudgetAcrossCollectors(t *testing.T) {
	totalCaps := 0
	for _, classCap := range forensicBudgetCaps {
		totalCaps += classCap
	}
	if totalCaps > ForensicMemoryBudget {
		t.Fatalf("forensic budget class caps=%d exceed global cap=%d", totalCaps, ForensicMemoryBudget)
	}
	if int(unsafe.Sizeof(HyperLogLog{})) != HLLRegisters {
		t.Fatalf("HLL register size=%d, want %d", unsafe.Sizeof(HyperLogLog{}), HLLRegisters)
	}
	const embeddedRegisters = 5 * HLLRegisters
	if int(unsafe.Sizeof(forensicUserWindow{})) < embeddedRegisters {
		t.Fatalf("sketch user size=%d omits embedded HLL registers", unsafe.Sizeof(forensicUserWindow{}))
	}
	actualSketchCharge := int(unsafe.Sizeof(forensicUserWindow{})) +
		int(unsafe.Sizeof(SpaceSaving{})) +
		SpaceSavingCapacity*int(unsafe.Sizeof(ssCounter{}))
	if got := forensicSketchCharge(); got != actualSketchCharge {
		t.Fatalf("full-user charge=%d, want p=10 structure/backing allocations %d (including %d register bytes)",
			got, actualSketchCharge, embeddedRegisters)
	}
	if got, want := forensicCountsCharge(),
		int(unsafe.Sizeof(forensicCountsOnlyUser{})); got != want {
		t.Fatalf("counts-only charge=%d, want lightweight structure/map charge %d", got, want)
	}
	if got, want := forensicSessionCharge(),
		int(unsafe.Sizeof(forensicSessionState{})); got != want {
		t.Fatalf("session metadata charge=%d, want sidecar and map-entry allocation size %d", got, want)
	}
	if unsafe.Sizeof(forensicCountsOnlyUser{})*4 >= unsafe.Sizeof(forensicUserWindow{}) {
		t.Fatalf("counts-only size=%d is not lightweight compared with sketch user size=%d",
			unsafe.Sizeof(forensicCountsOnlyUser{}), unsafe.Sizeof(forensicUserWindow{}))
	}
	for _, collectorsCount := range []int{17, 19} {
		t.Run(fmt.Sprintf("collectors=%d", collectorsCount), func(t *testing.T) {
			agentForensicBudget.resetForTest()
			t.Cleanup(agentForensicBudget.resetForTest)
			if total, _ := agentForensicBudget.snapshot(); total != auditLedgerBacking(&agentForensicBudget) {
				t.Fatalf("budget not clean before load: %d bytes", total)
			}
			runtime.GC()
			var before runtime.MemStats
			runtime.ReadMemStats(&before)
			rssBefore, rssAvailable := processRSSBytes()

			collectors := make([]*Collector, 0, collectorsCount)
			t.Cleanup(func() {
				for _, c := range collectors {
					c.releaseForensicUsers()
				}
			})
			for i := 0; i < collectorsCount; i++ {
				c := NewCollector(nil, nil, i+1)
				collectors = append(collectors, c)
				for user := 1; user <= 1024; user++ {
					c.ensureForensicUser(user)
				}
			}
			runtime.GC()
			var after runtime.MemStats
			runtime.ReadMemStats(&after)
			rssAfter, rssAvailableAfter := processRSSBytes()
			total, classes := agentForensicBudget.snapshot()
			if total > ForensicMemoryBudget {
				t.Fatalf("ledger used=%d, exceeds %d-byte process budget", total, ForensicMemoryBudget)
			}
			if classes[forensicSketchClass] == 0 || classes[forensicCountsClass] == 0 {
				t.Fatalf("load did not exercise both sketch and counts-only states: %v", classes)
			}
			fullUsers, countsUsers := 0, 0
			for _, c := range collectors {
				fullUsers += c.forensicUsers.Len()
				countsUsers += c.forensicCounts.Len()
			}
			if fullUsers+countsUsers != collectorsCount*1024 {
				t.Fatalf("represented users=%d (full=%d counts-only=%d), want all %d users accounted",
					fullUsers+countsUsers, fullUsers, countsUsers, collectorsCount*1024)
			}
			if heapDelta := int64(after.HeapAlloc) - int64(before.HeapAlloc); heapDelta > int64(ForensicMemoryBudget) {
				t.Fatalf("heap increase=%d exceeds %d-byte forensic budget", heapDelta, ForensicMemoryBudget)
			}
			rssAllowance := uint64(0)
			if raceInstrumentationEnabled() {
				rssAllowance = 16 << 20
			}
			if rssAvailable && rssAvailableAfter && rssAfter > rssBefore &&
				rssAfter-rssBefore > ForensicMemoryBudget+rssAllowance {
				t.Fatalf("RSS increase=%d exceeds %d-byte forensic budget",
					rssAfter-rssBefore, ForensicMemoryBudget+rssAllowance)
			}

			for _, c := range collectors {
				c.releaseForensicUsers()
			}
			if total, _ := agentForensicBudget.snapshot(); total != auditLedgerBacking(&agentForensicBudget) {
				t.Fatalf("budget not fully released after collectors: %d bytes", total)
			}
		})
	}
}

func TestA02R2LedgerFourItemAssertions(t *testing.T) {
	agentForensicBudget.resetForTest()
	t.Cleanup(agentForensicBudget.resetForTest)
	t.Run("independent map bases", func(t *testing.T) {
		agentForensicBudget.resetForTest()
		c := NewCollector(nil, nil, 42)
		totalBefore, classesBefore := agentForensicBudget.snapshot()
		backingBefore := auditLedgerBacking(&agentForensicBudget)

		if !c.reserveForensicOverflowMapBase() {
			t.Fatal("overflow map base reserve failed")
		}
		overflowCost := c.forensicOverflowMapBaseCharge
		total, classes := agentForensicBudget.snapshot()
		backingAfter := auditLedgerBacking(&agentForensicBudget)
		if total-totalBefore != overflowCost+backingAfter-backingBefore ||
			classes[forensicCountsClass]-classesBefore[forensicCountsClass] != overflowCost ||
			c.forensicOverflowMapBaseCharge != overflowCost ||
			c.forensicCountsMapBaseCharge != 0 {
			t.Fatalf("overflow map base changed ledger incorrectly: before=%v after=%v", classesBefore, classes)
		}
		agentForensicBudget.abortHandle(c.forensicOverflowMapBaseHandle)
		c.forensicOverflowMapBaseHandle = 0
		c.forensicOverflowMapBaseCharge = 0

		if !c.reserveForensicCountsMapBase() {
			t.Fatal("counts map base reserve failed")
		}
		countsCost := c.forensicCountsMapBaseCharge
		total, classes = agentForensicBudget.snapshot()
		backingAfterCounts := auditLedgerBacking(&agentForensicBudget)
		if total-totalBefore != countsCost+backingAfterCounts-backingBefore ||
			classes[forensicCountsClass]-classesBefore[forensicCountsClass] != countsCost ||
			c.forensicCountsMapBaseCharge != countsCost ||
			c.forensicOverflowMapBaseCharge != 0 {
			t.Fatalf("counts map base changed ledger incorrectly: before=%v after=%v", classesBefore, classes)
		}
		c.releaseForensicUsers()
		if total, _ := agentForensicBudget.snapshot(); total != auditLedgerBacking(&agentForensicBudget) {
			t.Fatalf("independent map bases not fully released: got=%d want=%d", total, totalBefore)
		}
	})

	t.Run("session entry and window reset", func(t *testing.T) {
		agentForensicBudget.resetForTest()
		c := NewCollector(nil, nil, 43)
		totalBefore, classesBefore := agentForensicBudget.snapshot()
		backingBefore := auditLedgerBacking(&agentForensicBudget)
		s := &Session{}
		state := c.addForensicSession(s)
		if state == nil {
			t.Fatal("session sidecar reserve failed")
		}
		total, classes := agentForensicBudget.snapshot()
		backingAfter := auditLedgerBacking(&agentForensicBudget)
		wantEntry := c.forensicSessions.Cost() + c.forensicSessionEntryCharge
		if total-totalBefore != wantEntry+backingAfter-backingBefore ||
			classes[forensicSessionClass]-classesBefore[forensicSessionClass] != wantEntry {
			t.Fatalf("session reserve=%d, want map+entry %d; ledger=%v", total-totalBefore, wantEntry, classes)
		}

		c.releaseForensicSession(s)
		totalAfterDelete, classesAfterDelete := agentForensicBudget.snapshot()
		if totalAfterDelete != total ||
			classesAfterDelete[forensicSessionClass] != classes[forensicSessionClass] {
			t.Fatal("session entry charge was released by in-window deletion")
		}

		c.releaseForensicSessionLedger()
		total, classes = agentForensicBudget.snapshot()
		if total != auditLedgerBacking(&agentForensicBudget) ||
			classes[forensicSessionClass] != classesBefore[forensicSessionClass] {
			t.Fatalf("session ledger after window reset: before=%v after=%v", classesBefore, classes)
		}
	})

	t.Run("forensic node counts entry", func(t *testing.T) {
		agentForensicBudget.resetForTest()
		if total, _ := agentForensicBudget.snapshot(); total != auditLedgerBacking(&agentForensicBudget) {
			t.Fatalf("budget not clean before node map test: %d", total)
		}
		q := newReportQueue()
		report := testForensicReport(77, testBase)
		q.enqueueForensic(report, time.Now(), func() {
			t.Fatal("first forensic report dropped")
		})
		// The node-map charge covers the three tables plus the
		// reusable stale-scan scratch backing (NU-4, M-2417).
		wantCharge := q.nodes.Cost() + q.pos.Cost() + q.forensicNodeCounts.Cost() +
			cap(q.scratchStale)*int(unsafe.Sizeof(int(0)))
		if q.forensicNodeMapCharge != wantCharge {
			t.Fatalf("first node map charge=%d, want explicit table capacity %d", q.forensicNodeMapCharge, wantCharge)
		}
		if _, classes := agentForensicBudget.snapshot(); classes[forensicQueueClass] == 0 {
			t.Fatal("node map entry did not contribute queue ledger charge")
		}
		if _, ok := q.popForensic(); !ok {
			t.Fatal("queued forensic report missing")
		}
		if q.forensicNodeMapCharge == 0 {
			t.Fatalf("deletion released table capacity before compaction: charge=%d", q.forensicNodeMapCharge)
		}
		q.drain()
		if total, _ := agentForensicBudget.snapshot(); total != auditLedgerBacking(&agentForensicBudget) {
			t.Fatalf("node and queue ledger not released after removal/drain: %d", total)
		}
	})

	t.Run("queue backing array doubling", func(t *testing.T) {
		agentForensicBudget.resetForTest()
		if total, _ := agentForensicBudget.snapshot(); total != auditLedgerBacking(&agentForensicBudget) {
			t.Fatalf("budget not clean before expansion test: %d", total)
		}
		q := newReportQueue()
		q.maxReports = 16
		for i := 1; i <= 8; i++ {
			q.enqueueForensic(testForensicReport(i, testBase), time.Now(), func() {
				t.Fatal("report unexpectedly dropped during expansion")
			})
		}
		if cap(q.items) != 8 {
			t.Fatalf("initial cap=%d, want 8", cap(q.items))
		}
		q.enqueueForensic(testForensicReport(9, testBase), time.Now(), func() {
			t.Fatal("report unexpectedly dropped at doubling")
		})
		if cap(q.items) != 16 {
			t.Fatalf("doubled cap=%d, want 16", cap(q.items))
		}
		wantCharge := 16 * int(unsafe.Sizeof(queuedReport{}))
		if q.forensicItemsCharge != wantCharge {
			t.Fatalf("forensicItemsCharge=%d, want final actual-capacity charge %d", q.forensicItemsCharge, wantCharge)
		}
		if q.forensicItemsTemporaryCharge != 0 {
			t.Fatalf("temporary expansion charge remained after copy: %d", q.forensicItemsTemporaryCharge)
		}
		q.drain()
		if total, _ := agentForensicBudget.snapshot(); total != auditLedgerBacking(&agentForensicBudget) {
			t.Fatalf("expanded queue ledger not released after drain: %d", total)
		}
	})
}

func TestForensicQueueBudgetTracksReportAndBackingArray(t *testing.T) {
	agentForensicBudget.resetForTest()
	t.Cleanup(agentForensicBudget.resetForTest)
	if total, _ := agentForensicBudget.snapshot(); total != auditLedgerBacking(&agentForensicBudget) {
		t.Fatalf("budget not clean before queue test: %d bytes", total)
	}
	q := newReportQueue()
	q.enqueueForensic(ForensicReport{Type: "diag.forensic.v1", Rows: []ForensicRow{{UserID: 1}}}, time.Now(), func() {
		t.Fatal("queue unexpectedly dropped the report")
	})
	total, classes := agentForensicBudget.snapshot()
	// RD-06/B06: the order slice and eviction scratch slices are charged
	// too (forensicAuxCharge), on top of the schedule-table charge.
	want := cap(q.items)*int(unsafe.Sizeof(queuedReport{})) +
		int(unsafe.Sizeof(ForensicReport{})) + int(unsafe.Sizeof(ForensicRow{})) +
		rd2A2ScheduleCost(q)
	if classes[forensicQueueClass] != want || total != want+auditLedgerBacking(&agentForensicBudget) {
		t.Fatalf("queue charge=%d total=%d, want report+row+backing allocation %d",
			classes[forensicQueueClass], total, want)
	}
	if _, ok := q.popForensic(); !ok {
		t.Fatal("queued report missing")
	}
	q.drain()
	if total, _ := agentForensicBudget.snapshot(); total != auditLedgerBacking(&agentForensicBudget) {
		t.Fatalf("queue allocations remained charged after drain: %d", total)
	}
}

func processRSSBytes() (uint64, bool) {
	raw, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 2 {
		return 0, false
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0, false
	}
	return pages * uint64(os.Getpagesize()), true
}
