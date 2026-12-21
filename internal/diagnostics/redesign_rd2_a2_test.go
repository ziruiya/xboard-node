package diagnostics

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"
	"unsafe"
)

const (
	rd2A2SketchUser  = MaxForensicCountsOnlyUsers + 1
	rd2A2MissingUser = MaxForensicCountsOnlyUsers + 2
)

var (
	rd2A2Source = netip.MustParseAddr("192.0.2.10")
	rd2A2Target = netip.MustParseAddr("203.0.113.7")
)

func rd2A2Activity(c *Collector, now time.Time, id int, reason CloseReason) {
	// open can return nil (collector disabled or budget exhausted);
	// dereferencing it would panic and hide the real setup failure.
	if s := c.open(now, id, rd2A2Source, rd2A2Target, false, 443); s != nil {
		s.closeReason(now, reason)
	}
}

func rd2A2Exhaust(t *testing.T, class forensicBudgetClass) func() {
	t.Helper()
	_, used := agentForensicBudget.snapshot()
	remaining := forensicBudgetCaps[class] - used[class]
	total, _ := agentForensicBudget.snapshot()
	remaining = min(remaining, ForensicMemoryBudget-total)
	if remaining <= 0 {
		return func() {}
	}
	handle, ok := agentForensicBudget.reserveHandle(class, remaining)
	if !ok {
		t.Fatalf("could not exhaust budget class %d", class)
	}
	release := sync.OnceFunc(func() { agentForensicBudget.abortHandle(handle) })
	t.Cleanup(release)
	return release
}

func rd2A2FillSaturatedWindow(t *testing.T, c *Collector, now time.Time) {
	t.Helper()
	rd2A2Activity(c, now, rd2A2SketchUser, ReasonEstablished)
	user, ok := c.forensicUsers.Get(rd2A2SketchUser)
	if !ok || !user.ip4Observed || !user.portObserved || len(user.top.counters) == 0 {
		t.Fatal("window did not acquire a real sketch before saturation")
	}
	release := rd2A2Exhaust(t, forensicSessionClass)
	for id := 1; id <= MaxForensicCountsOnlyUsers; id++ {
		rd2A2Activity(c, now, id, ReasonEstablished)
	}
	if c.forensicOverflowUsers.Len() != MaxForensicOverflowUsers ||
		c.forensicCounts.Len() != MaxForensicCountsOnlyUsers {
		t.Fatalf("overflow=%d counts-only=%d; both registries must be full",
			c.forensicOverflowUsers.Len(), c.forensicCounts.Len())
	}
	rd2A2Activity(c, now, rd2A2MissingUser, ReasonEstablished)
	release()
}

func rd2A2NoEstimates(t *testing.T, row ForensicRow) {
	t.Helper()
	for name, present := range map[string]bool{
		"dest_ip_est_v4":     row.DestIPEstV4 != nil,
		"dest_ip_est_v6":     row.DestIPEstV6 != nil,
		"dest_prefix_est_v4": row.DestPrefixEstV4 != nil,
		"dest_prefix_est_v6": row.DestPrefixEstV6 != nil,
		"dest_port_est":      row.DestPortEst != nil,
		"dest_top1_share":    row.DestTop1Share != nil,
		"dest_top5_share":    row.DestTop5Share != nil,
	} {
		if present {
			t.Errorf("user %d estimate %s present in saturated window", row.UserID, name)
		}
	}
}

func rd2A2RowCount(row ForensicRow) uint64 {
	return row.DomainTargetSessions + row.PortWeb + row.PortDNS + row.PortMail + row.PortOtherLow +
		row.PortHigh + row.PortUDPOther + row.TaxonomyDialFail + row.TaxonomyPolicyClose + row.TaxonomyEstablishedClose
}

func rd2A2SaturatedRows(t *testing.T, q *reportQueue) map[int]ForensicRow {
	t.Helper()
	rows := make(map[int]ForensicRow)
	for r, ok := q.popForensic(); ok; r, ok = q.popForensic() {
		if !r.SketchOverflowSaturated {
			t.Fatal("saturated window emitted a shard without its saturation flag")
		}
		for _, row := range r.Rows {
			if _, exists := rows[row.UserID]; exists {
				t.Fatalf("duplicate seal row for user %d", row.UserID)
			}
			rows[row.UserID] = row
		}
	}
	return rows
}

func TestRD2A2_F3_T5_SaturatedWireWithCompleteShardCoverage(t *testing.T) {
	resetA3TestLedger(t)
	c, ch := testCollector(t)
	rd2A2FillSaturatedWindow(t, c, testBase)
	c.mu.Lock()
	c.advance(testBase.Add(windowSize))
	c.mu.Unlock()

	shards := make(map[int]bool)
	wantShards, sketchRows, rowCount := 0, 0, 0
	for report, ok := ch.forensicQueue.popForensic(); ok; report, ok = ch.forensicQueue.popForensic() {
		body, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		var wire struct {
			Start      time.Time                    `json:"window_start_utc"`
			Saturated  bool                         `json:"sketch_overflow_saturated"`
			ShardIndex int                          `json:"shard_index"`
			ShardTotal int                          `json:"shard_total"`
			Rows       []map[string]json.RawMessage `json:"forensic_rows"`
		}
		if err := json.Unmarshal(body, &wire); err != nil {
			t.Fatal(err)
		}
		if wantShards == 0 {
			wantShards = wire.ShardTotal
		}
		if !wire.Saturated || !wire.Start.Equal(testBase) || wire.ShardTotal != wantShards ||
			wire.ShardIndex < 1 || wire.ShardIndex > wantShards || shards[wire.ShardIndex] {
			t.Fatalf("invalid saturated wire shard %d/%d", wire.ShardIndex, wire.ShardTotal)
		}
		shards[wire.ShardIndex] = true
		for _, row := range wire.Rows {
			var id int
			if err := json.Unmarshal(row["user_id"], &id); err != nil {
				t.Fatal(err)
			}
			rowCount++
			if id == rd2A2SketchUser {
				sketchRows++
			}
			if id == rd2A2MissingUser {
				t.Fatal("unstorable user reached the wire")
			}
			for _, key := range []string{"dest_ip_est_v4", "dest_ip_est_v6", "dest_prefix_est_v4",
				"dest_prefix_est_v6", "dest_port_est", "dest_top1_share", "dest_top5_share"} {
				if value, exists := row[key]; exists {
					t.Errorf("wire user %d unexpectedly has %s=%s", id, key, value)
				}
			}
		}
	}
	if wantShards == 0 || len(shards) != wantShards || sketchRows != 1 || rowCount != MaxForensicCountsOnlyUsers+1 {
		t.Fatalf("wire coverage: shards=%d/%d sketch rows=%d total rows=%d", len(shards), wantShards, sketchRows, rowCount)
	}
}

func rd2A2ReconcileQueue(t *testing.T, q *reportQueue) {
	t.Helper()
	audit := AuditMemory{LedgerSelfBacking: auditLedgerBacking(&agentForensicBudget)}
	audit.Allocated[forensicQueueClass] = auditReportQueueMemory(q)
	if !AuditMemoryReconcile(audit, &agentForensicBudget) {
		total, classes := agentForensicBudget.snapshot()
		t.Fatalf("queue audit=%+v ledger=%d classes=%v", audit, total, classes)
	}
}

func TestRD2A2_F4_T2_ForensicOnlyRotation(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	delivered := 0
	onDrop := func() { t.Fatal("unexpected forensic drop") }
	for window := 0; window < 3; window++ {
		start := testBase.Add(time.Duration(window) * windowSize)
		for shard := 1; shard <= 2; shard++ {
			q.enqueueForensic(ForensicReport{NodeID: 1, Start: start, ShardIndex: shard}, start, onDrop)
			if q.rot != window || !q.lastStart.Equal(start) {
				t.Fatalf("window %d shard %d: rotation=%d start=%v", window, shard, q.rot, q.lastStart)
			}
			r, ok := q.popForensic()
			if !ok || r.NodeID != 1 || !r.Start.Equal(start) || r.ShardIndex != shard {
				t.Fatalf("unexpected delivered shard: %+v", r)
			}
			delivered++
		}
	}
	if delivered != 6 || q.len() != 0 {
		t.Fatalf("generated=6 delivered=%d pending=%d", delivered, q.len())
	}
	rd2A2ReconcileQueue(t, q)
}

func TestRD2A2_F4_T3_LargestBacklogIsFirstVictim(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	onUnexpectedDrop := func() { t.Fatal("unexpected setup drop") }
	for _, node := range []int{1, 2, 1, 3, 1} {
		q.enqueueForensic(ForensicReport{NodeID: node, Start: testBase}, testBase, onUnexpectedDrop)
	}
	oldest := q.items[0].forensic
	q.maxReports = 5
	last := map[int]int{1: 3, 2: 2, 3: 1} // Includes the incoming report from node 2.
	var victims []int
	q.enqueueForensic(ForensicReport{NodeID: 2, Start: testBase}, testBase, func() {
		current := make(map[int]int)
		for _, item := range q.items {
			current[item.nodeID()]++
			if item.forensic == oldest {
				t.Error("oldest report of node 1 was retained")
			}
		}
		for node, count := range last {
			if current[node] < count {
				victims = append(victims, node)
			}
		}
		last = current
	})
	if len(victims) != 1 || victims[0] != 1 || q.len()+len(victims) != 6 {
		t.Fatalf("victims=%v pending=%d for 6 generated reports", victims, q.len())
	}
	rd2A2ReconcileQueue(t, q)
}

func TestRD2A2_F4_T6_LateJoinLeaveAndRetry(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.maxReports = 2
	type key struct {
		node, shard int
		start       time.Time
	}
	reportKey := func(r *ForensicReport) key { return key{r.NodeID, r.ShardIndex, r.Start} }
	generated, discarded, delivered := map[key]int{}, map[key]int{}, map[key]int{}
	pending := func() map[key]int {
		result := make(map[key]int)
		for _, item := range q.items {
			result[reportKey(item.forensic)]++
		}
		return result
	}
	check := func(wantRot int, wantStart time.Time) {
		t.Helper()
		queued := pending()
		if q.rot != wantRot || !q.lastStart.Equal(wantStart) {
			t.Fatalf("rotation=%d start=%s, want %d and %s", q.rot, q.lastStart, wantRot, wantStart)
		}
		for id, count := range generated {
			if count != queued[id]+discarded[id]+delivered[id] {
				t.Fatalf("report %v generated=%d queued=%d delivered=%d discarded=%d",
					id, count, queued[id], delivered[id], discarded[id])
			}
		}
		rd2A2ReconcileQueue(t, q)
	}
	enqueue := func(r ForensicReport, wantRot int, wantStart time.Time, wantDrops int) {
		t.Helper()
		before := pending()
		id := reportKey(&r)
		before[id]++
		generated[id]++
		drops := 0
		q.enqueueForensic(r, wantStart, func() { drops++ })
		after := pending()
		losses := 0
		for id, count := range before {
			lost := count - after[id]
			if lost < 0 {
				t.Fatalf("report %v appeared without a corresponding submission", id)
			}
			losses += lost
			discarded[id] += lost
		}
		if drops != wantDrops || losses != drops {
			t.Fatalf("loss callback=%d observed=%d want=%d", drops, losses, wantDrops)
		}
		check(wantRot, wantStart)
	}
	next := testBase.Add(windowSize)
	enqueue(ForensicReport{NodeID: 1, Start: testBase}, 0, testBase, 0)
	enqueue(ForensicReport{NodeID: 2, Start: testBase}, 0, testBase, 0)
	for _, wantNode := range []int{1, 2} {
		r, ok := q.popForensic()
		if !ok || r.NodeID != wantNode {
			t.Fatalf("departing-window delivery=%+v, want node %d", r, wantNode)
		}
		delivered[reportKey(r)]++
		check(0, testBase)
	}
	// Node 2 leaves and node 3 joins. A delayed shard then arrives from
	// node 2, followed by an exact retry of that delayed report.
	enqueue(ForensicReport{NodeID: 1, Start: next}, 1, next, 0)
	enqueue(ForensicReport{NodeID: 3, Start: next}, 1, next, 0)
	late := ForensicReport{NodeID: 2, Start: testBase, ShardIndex: 2}
	enqueue(late, 1, next, 1)
	if discarded[key{node: 1, start: next}] != 1 || q.items[1].forensic.NodeID != 2 {
		t.Fatal("the late candidate did not displace the lowest-retention singleton")
	}
	firstLate := q.items[1].forensic
	enqueue(late, 1, next, 1)
	if discarded[reportKey(&late)] != 1 || q.items[1].forensic == firstLate {
		t.Fatal("retry did not evict the older report from its own duplicate backlog")
	}
	for q.len() != 0 {
		r, ok := q.popForensic()
		if !ok {
			t.Fatal("queued forensic report could not be delivered")
		}
		delivered[reportKey(r)]++
		check(1, next)
	}
}

func rd2A2ScheduleCost(q *reportQueue) int {
	return q.nodes.Cost() + q.pos.Cost() + q.forensicNodeCounts.Cost() +
		(cap(q.order)+cap(q.scratchNodes)+cap(q.scratchCounts)+cap(q.scratchStale))*int(unsafe.Sizeof(int(0)))
}

func rd2A2SendAudit(t *testing.T, ch *Channel) func(string, int, bool, int, int) {
	t.Helper()
	q := ch.forensicQueue
	persist, wake, _, log := forensicControlCharges(cap(ch.forensicPersistSignal), cap(ch.forensicWake), 0, cap(ch.stateLog))
	return func(stage string, queueLen int, pending bool, pendingCharge, marshalCharge int) {
		t.Helper()
		if q.len() != queueLen || ch.forensicPending.Load() != pending {
			t.Fatalf("%s: queue len=%d pending=%t", stage, q.len(), ch.forensicPending.Load())
		}
		expected := AuditMemory{LedgerSelfBacking: auditLedgerBacking(&agentForensicBudget)}
		expected.Allocated[forensicQueueClass] = auditReportQueueMemory(ch.queue) + auditReportQueueMemory(q) + pendingCharge
		expected.Allocated[forensicBufferClass] = persist + wake + log
		expected.Allocated[forensicBufferClass] += marshalCharge
		total, used := agentForensicBudget.snapshot()
		if used[forensicQueueClass] != expected.Allocated[forensicQueueClass] ||
			!AuditMemoryReconcile(expected, &agentForensicBudget) {
			t.Fatalf("%s: ledger=%d classes=%v audit=%+v", stage, total, used, expected)
		}
	}
}

func TestRD2A2_F5_T5_ChannelSendRetainsChargeUntilACKOrTTL(t *testing.T) {
	resetA3TestLedger(t)
	reachedTransport, dispatch := make(chan struct{}), make(chan struct{})
	reachedServer, ack := make(chan struct{}), make(chan struct{})
	dispatchRequest := sync.OnceFunc(func() { close(dispatch) })
	sendACK := sync.OnceFunc(func() { close(ack) })
	reachServer := sync.OnceFunc(func() { close(reachedServer) })
	requests := make(chan ForensicReport, 3)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report ForensicReport
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		requests <- report
		if report.NodeID == 1 {
			// OnceFunc: a duplicate delivery must be recorded as a
			// duplicate (via requests), not panic on a double close.
			reachServer()
			<-ack
		}
		w.WriteHeader(http.StatusAccepted)
		if _, err := fmt.Fprint(w, `{"ack":true,"code":"QUEUED"}`); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	ch := rd2ActiveChannel(t, t.TempDir(), 501)
	rd2UseReceiver(ch, server)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	ch.client.Transport = rd2RoundTripper(func(r *http.Request) (*http.Response, error) {
		select {
		case <-reachedTransport:
		default:
			close(reachedTransport)
			<-dispatch
		}
		return transport.RoundTrip(r)
	})

	now := time.Now().UTC()
	report := ForensicReport{Type: "diag.forensic.v1", NodeID: 1, Start: now.Add(-windowSize), End: now,
		Rows: []ForensicRow{{UserID: 1, PortWeb: 1}}, ShardIndex: 1, ShardTotal: 1}
	if ch.enqueueForensic(report) != ForensicAccepted {
		t.Fatal("first report admission failed")
	}
	audit := rd2A2SendAudit(t, ch)
	charge := int(unsafe.Sizeof(report)) + len(report.Rows)*int(unsafe.Sizeof(ForensicRow{}))
	audit("queued", 1, false, 0, 0)
	_, queued := agentForensicBudget.snapshot()
	cancel, done := rdRunChannel(t, ch)
	stop := sync.OnceFunc(func() {
		dispatchRequest()
		sendACK()
		cancel()
		rd2Await(t, done, 3*time.Second, "channel shutdown")
	})
	defer stop()
	rd2Await(t, reachedTransport, 3*time.Second, "sender pop before HTTP dispatch")
	audit("pending", 0, true, charge, forensicMarshalBufferCharge)
	dispatchRequest()
	rd2Await(t, reachedServer, 3*time.Second, "HTTP request awaiting ACK")
	audit("in flight", 0, true, charge, forensicMarshalBufferCharge)
	if sent := <-requests; sent.NodeID != report.NodeID || len(sent.Rows) != 1 {
		t.Fatalf("unexpected HTTP report: %+v", sent)
	}
	sendACK()
	rdWaitFor(t, "QUEUED ACK release", func() bool { return !ch.forensicPending.Load() })
	audit("ACKed", 0, false, 0, 0)
	_, acked := agentForensicBudget.snapshot()
	if queued[forensicQueueClass]-acked[forensicQueueClass] != charge || ch.forensicDrops.Load() != 0 {
		t.Fatalf("ACK charge delta=%d drops=%d", queued[forensicQueueClass]-acked[forensicQueueClass], ch.forensicDrops.Load())
	}

	stop()
	// Enqueue the expired report before starting a fresh sender, so the
	// queued ledger read cannot race the tick which discards it.
	ttlChannel := rd2ActiveChannel(t, t.TempDir(), 502)
	rd2UseReceiver(ttlChannel, server)
	expired := report
	expired.NodeID = 2
	expired.End = now.Add(-reportTTL - windowSize)
	expired.Start = expired.End.Add(-windowSize)
	if ttlChannel.enqueueForensic(expired) != ForensicAccepted {
		t.Fatal("expired report did not enter the queue")
	}
	ttlAudit := rd2A2SendAudit(t, ttlChannel)
	ttlAudit("TTL queued", 1, false, 0, 0)
	_, ttlQueued := agentForensicBudget.snapshot()
	ttlCancel, ttlDone := rdRunChannel(t, ttlChannel)
	defer func() {
		ttlCancel()
		rd2Await(t, ttlDone, 3*time.Second, "TTL channel shutdown")
	}()
	rdWaitFor(t, "TTL discard", func() bool {
		value, _ := ttlChannel.forensicWatermarkSnapshot()
		return value == 1 && !ttlChannel.forensicPending.Load()
	})
	ttlAudit("TTL discarded", 0, false, 0, 0)
	_, ttlAfter := agentForensicBudget.snapshot()
	if ttlQueued[forensicQueueClass]-ttlAfter[forensicQueueClass] != charge ||
		ttlChannel.forensicDrops.Load() != 1 || len(requests) != 0 {
		t.Fatalf("TTL release delta=%d drops=%d unexpected HTTP requests=%d",
			ttlQueued[forensicQueueClass]-ttlAfter[forensicQueueClass], ttlChannel.forensicDrops.Load(), len(requests))
	}

}

func TestRD2A2_QueueScheduleReserveFailureAndRecovery(t *testing.T) {
	for _, tc := range []struct {
		name        string
		headroom    int
		tables, aux bool
	}{
		{name: "neither"},
		{name: "tables only", headroom: queueTablesCharge(), tables: true},
		{name: "aux only", headroom: queueAuxCharge(), aux: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetA3TestLedger(t)
			reserve := forensicBudgetCaps[forensicQueueClass] - tc.headroom
			handle, ok := agentForensicBudget.reserveHandle(forensicQueueClass, reserve)
			if !ok {
				t.Fatal("could not restrict schedule budget")
			}
			release := sync.OnceFunc(func() { agentForensicBudget.abortHandle(handle) })
			t.Cleanup(release)
			q := newReportQueue()
			q.maxReports = 2
			checkPartial := func() {
				t.Helper()
				if (q.nodes != nil) != tc.tables || (q.pos != nil) != tc.tables ||
					(q.forensicNodeCounts != nil) != tc.tables || q.tablesCovered != tc.tables ||
					(q.order != nil) != tc.aux || (q.scratchNodes != nil) != tc.aux ||
					(q.scratchCounts != nil) != tc.aux || q.auxCovered != tc.aux || q.budgetCovered {
					t.Fatal("partially covered queue has unexpected schedule allocations or flags")
				}
				expected := AuditMemory{LedgerSelfBacking: auditLedgerBacking(&agentForensicBudget)}
				expected.Allocated[forensicQueueClass] = rd2A2ScheduleCost(q)
				expected.Reserved[forensicQueueClass] = reserve
				if !AuditMemoryReconcile(expected, &agentForensicBudget) {
					t.Fatalf("partial coverage did not reconcile: %+v", expected)
				}
			}
			checkPartial()
			nodes, pos, counts := q.nodes, q.pos, q.forensicNodeCounts
			order := q.order
			dropped := 0
			onDrop := func() { dropped++ }
			q.enqueueForensic(ForensicReport{NodeID: 1, Start: testBase}, testBase, onDrop)
			if dropped != 1 || q.len() != 0 {
				t.Fatal("forensic admission succeeded with incomplete coverage")
			}
			// M1 must still remove the oldest report from node 1, which
			// has the largest backlog even without selector scratch.
			for i, id := range []int{1, 2, 1} {
				q.push(Report{NodeID: id, Generation: uint64(i + 1), Start: testBase}, testBase, onDrop)
			}
			for i, want := range []int{2, 1} {
				if r, ok := q.pop(); !ok || r.NodeID != want || r.Generation != uint64(i+2) {
					t.Fatalf("M1 selected the wrong victim: retained report %+v", r)
				}
			}
			if dropped != 2 {
				t.Fatalf("dropped %d reports, want one refusal and one eviction", dropped)
			}
			checkPartial()
			release()
			r := ForensicReport{NodeID: 3, Start: testBase}
			q.enqueueForensic(r, testBase, onDrop)
			if !q.budgetCovered || q.len() != 1 || dropped != 2 {
				t.Fatal("forensic admission did not recover after budget release")
			}
			if tc.tables && (q.nodes != nodes || q.pos != pos || q.forensicNodeCounts != counts) {
				t.Fatal("recovery rebuilt surviving schedule tables")
			}
			if tc.aux && &q.order[:1][0] != &order[:1][0] {
				t.Fatal("recovery rebuilt surviving schedule slices")
			}
			if tc.tables && (len(q.order) != 3 || q.order[0] != 1 || q.order[1] != 2 || q.order[2] != 3) {
				t.Fatalf("recovering auxiliary coverage lost stable node order: %v", q.order)
			}
		})
	}
}
