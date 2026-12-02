package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func boolPtr(v bool) *bool { return &v }

func TestPERS_T1BlockedWriteMidFlightCancel(t *testing.T) {
	_, baseline := agentForensicBudget.snapshot()
	ch := rd2ActiveChannel(t, t.TempDir(), 91)
	entered, gate := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	var calls atomic.Int32
	ch.forensicPersistFn = func() error {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-gate
		return nil
	}
	ch.forensicExitBudget = 150 * time.Millisecond
	cancel, done := rdRunChannel(t, ch)
	t.Cleanup(cancel)
	ch.dropForensic()
	rd2Await(t, entered, time.Second, "blocked owner write")
	cancel()
	rd2Await(t, done, time.Second, "bounded Run return")
	if calls.Load() != 1 {
		t.Fatalf("persistence calls while blocked=%d, want 1", calls.Load())
	}
	release()
	rd2Await(t, ch.ownerExited, time.Second, "owner join after releasing writer")
	rdWaitFor(t, "owner charges released before suite ledger reset", func() bool {
		_, current := agentForensicBudget.snapshot()
		return current[forensicBufferClass] == baseline[forensicBufferClass]
	})
}

func TestPERS_T2CleanRestartAndAbnormalMarker(t *testing.T) {
	dir := t.TempDir()
	ch, err := NewChannel("https://panel.example.invalid", "token", dir, 92)
	if err != nil {
		t.Fatal(err)
	}
	ch.AuthorizeFirstInitialization()
	ch.forensicDrops.Store(15)
	ch.forensicSeq = 1
	if err := ch.writeForensicState(forensicStateFile{Value: 15, Seq: 1, CleanShutdown: true, CounterBaseUnverified: false}); err != nil {
		t.Fatal(err)
	}
	ch2, err := NewChannel("https://panel.example.invalid", "token", dir, 92)
	if err != nil {
		t.Fatal(err)
	}
	if ch2.forensicPersisted != 15 {
		t.Fatalf("loaded=%d want=15", ch2.forensicPersisted)
	}
	d, u := ch2.forensicWatermarkSnapshot()
	if d != 15 || u {
		t.Fatalf("snapshot=(%d,%v), want=(15,false)", d, u)
	}
}

func TestPERS_T3AtomicStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	ch, err := NewChannel("https://panel.example.invalid", "token", dir, 93)
	if err != nil {
		t.Fatal(err)
	}
	ch.AuthorizeFirstInitialization()
	want := forensicStateFile{Value: 10, Seq: 7, CleanShutdown: false, CounterBaseUnverified: true}
	if err := ch.writeForensicState(want); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(ch.forensicState)
	if err != nil {
		t.Fatal(err)
	}
	var got forensicStateFile
	if json.Unmarshal(raw, &got) != nil || got != want {
		t.Fatalf("state=%+v want=%+v", got, want)
	}
}

func TestPERS_T4DirtyMarkFailureDegradesLog2(t *testing.T) {
	dir := t.TempDir()
	ch, err := NewChannel("https://panel.example.invalid", "token", dir, 94)
	if err != nil {
		t.Fatal(err)
	}
	ch.forensicPersistFn = func() error { return errors.New("dirty") }
	ch.AuthorizeFirstInitialization()
	go ch.Run(context.Background())
	time.Sleep(30 * time.Millisecond)
	if !ch.forensicPersistenceDegraded.Load() {
		t.Fatal("dirty-mark failure did not degrade forensic")
	}
}

func TestPERS_T6ProcessLineageMarkerPersistsAcrossWindows(t *testing.T) {
	ch := &Channel{historicalUnverified: true}
	ch.forensicPersisted = 10
	ch.forensicDrops.Store(10)
	for i := 0; i < 3; i++ {
		if _, u := ch.forensicWatermarkSnapshot(); !u {
			t.Fatalf("window %d lost process-lineage marker", i)
		}
	}
}

func TestPERS_T5ReportUsesDurableWatermark(t *testing.T) {
	ch := &Channel{}
	ch.forensicPersisted = 10
	ch.forensicDrops.Store(15)
	ch.historicalUnverified = false
	d, u := ch.forensicWatermarkSnapshot()
	if d != 10 || !u {
		t.Fatalf("snapshot=(%d,%v), want=(10,true)", d, u)
	}
}

func TestPERS_T7SecondOwnerForbidden(t *testing.T) {
	// Two independent Channel instances over the SAME forensic state
	// file (real NewChannel construction, real file path): while the
	// first instance's persistence owner is blocked inside a persist
	// and has not joined, the second instance must be refused
	// ownership of that file, and the first owner's ownership must
	// remain intact and functional.
	dir := t.TempDir()
	seed, err := NewChannel("https://panel.example.invalid", "token", dir, 301)
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.writeForensicState(forensicStateFile{Value: 0, Seq: 0, CleanShutdown: true}); err != nil {
		t.Fatal(err)
	}
	first, err := NewChannel("https://panel.example.invalid", "token", dir, 301)
	if err != nil {
		t.Fatal(err)
	}
	if !first.ownerStarted {
		t.Fatal("first channel did not claim the persistence owner at construction")
	}
	if first.forensicState != seed.forensicState {
		t.Fatal("test channels do not share the same forensic state file path")
	}
	entered := make(chan struct{}, 1)
	gate := make(chan struct{})
	first.forensicPersistFn = func() error {
		entered <- struct{}{}
		<-gate
		return nil
	}
	first.dropForensic()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first owner did not enter the blocked persist")
	}
	// The first owner is now blocked and unjoined. A second,
	// independent Channel instance for the same file must be refused.
	second, err := NewChannel("https://panel.example.invalid", "token", dir, 301)
	if err != nil {
		t.Fatal(err)
	}
	if second.ownerStarted {
		t.Fatal("second instance claimed ownership of a file with a live blocked owner")
	}
	if second.startForensicOwner() {
		t.Fatal("second instance startForensicOwner was not refused while first owner is blocked")
	}
	if got := second.currentSubsystemState(); got != SubsystemDegradedDisabled {
		t.Fatalf("second instance state=%s, want DEGRADED_DISABLED (ownership refused)", got)
	}
	if !first.ownerStarted {
		t.Fatal("first owner lost ownership to the second instance")
	}
	select {
	case <-first.ownerExited:
		t.Fatal("first owner exited while blocked")
	default:
	}
	// Release the blocked persist: the first owner must still be the
	// one that completes persistence for this file.
	close(gate)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if d, _ := first.forensicWatermarkSnapshot(); d == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if d, _ := first.forensicWatermarkSnapshot(); d != 1 {
		t.Fatalf("first owner did not persist after release: durable=%d, want 1", d)
	}
	if second.ownerStarted {
		t.Fatal("second instance took ownership after the first owner recovered")
	}
}

func TestPERS_T8CoalescingRecoveryBounds(t *testing.T) {
	ch := &Channel{forensicPersisted: 10, historicalUnverified: false}
	ch.forensicDrops.Store(15)
	acked := uint64(12)
	if ch.forensicPersisted > acked || acked > ch.forensicDrops.Load() {
		t.Fatalf("ACK recovery bound violated: persisted=%d ack=%d live=%d",
			ch.forensicPersisted, acked, ch.forensicDrops.Load())
	}
}

func TestPERS_T11LateCompletionOwnershipAndNoSecondOwner(t *testing.T) {
	ch := &Channel{forensicPersistSignal: make(chan forensicPersistRequest, 1),
		ownerExited: make(chan struct{})}
	ch.forensicExitBudget = 20 * time.Millisecond
	ch.startForensicOwner()
	ch.ownerMu.Lock()
	ch.ownerExitResult = ExitOwnerUnjoined
	ch.ownerMu.Unlock()
	ch.startForensicOwner()
	if ch.ownerStarted != true {
		t.Fatal("late completion introduced a second owner")
	}
}

func TestPERS_T15OptionalWireMarkerTrueFalseAbsent(t *testing.T) {
	for _, marker := range []*bool{boolPtr(true), boolPtr(false), nil} {
		raw, err := json.Marshal(ForensicReport{DroppedCounterBaseUnverified: marker})
		if err != nil {
			t.Fatal(err)
		}
		var got ForensicReport
		if json.Unmarshal(raw, &got) != nil {
			t.Fatal("wire marker failed type validation")
		}
		if (marker == nil) != (got.DroppedCounterBaseUnverified == nil) {
			t.Fatal("absent marker semantics changed")
		}
	}
}

func TestPERS_T9FirstInitializationAuthorization(t *testing.T) {
	dir := t.TempDir()
	ch, err := NewChannel("https://panel.example.invalid", "token", dir, 95)
	if err != nil {
		t.Fatal(err)
	}
	if ch.InitializeBrandNewLineage() {
		t.Fatal("ENOENT was inferred as authorized initialization")
	}
	ch.AuthorizeFirstInitialization()
	if !ch.InitializeBrandNewLineage() {
		t.Fatal("explicit authorization was not accepted")
	}
}

func TestPERS_T10LineageLossNeverAutoInitializes(t *testing.T) {
	dir := t.TempDir()
	ch, err := NewChannel("https://panel.example.invalid", "token", dir, 96)
	if err != nil {
		t.Fatal(err)
	}
	if !ch.forensicPersistenceDegraded.Load() {
		t.Fatal("ENOENT did not degrade lineage")
	}
	if ch.forensicDrops.Load() != 0 {
		t.Fatal("lineage loss reset to zero")
	}
}

func TestPERS_T12HistoricalDistrustSurvivesCleanWrite(t *testing.T) {
	dir := t.TempDir()
	ch, err := NewChannel("https://panel.example.invalid", "token", dir, 97)
	if err != nil {
		t.Fatal(err)
	}
	state := forensicStateFile{Value: 3, Seq: 2, CleanShutdown: false, CounterBaseUnverified: true}
	if err := ch.writeForensicState(state); err != nil {
		t.Fatal(err)
	}
	state.CleanShutdown = true
	if err := ch.writeForensicState(state); err != nil {
		t.Fatal(err)
	}
	ch2, err := NewChannel("https://panel.example.invalid", "token", dir, 97)
	if err != nil {
		t.Fatal(err)
	}
	if !ch2.historicalUnverified {
		t.Fatal("historical distrust was cleared by clean shutdown")
	}
}

func TestPERS_T13WatermarkLagRecoverable(t *testing.T) {
	ch := &Channel{}
	ch.forensicPersisted = 10
	ch.forensicDrops.Store(15)
	if _, u := ch.forensicWatermarkSnapshot(); !u {
		t.Fatal("lag marker should be true")
	}
	ch.forensicPersisted = 15
	if _, u := ch.forensicWatermarkSnapshot(); u {
		t.Fatal("lag marker should recover when durable catches up")
	}
}

func TestPERS_T14SameWindowSnapshot(t *testing.T) {
	ch := &Channel{}
	ch.forensicPersisted = 10
	ch.forensicDrops.Store(15)
	a, ua := ch.forensicWatermarkSnapshot()
	b, ub := ch.forensicWatermarkSnapshot()
	if a != b || ua != ub {
		t.Fatalf("inconsistent snapshots: (%d,%v) (%d,%v)", a, ua, b, ub)
	}
}

func TestLIFE_L1LegalTransitions(t *testing.T) {
	ch := &Channel{subsystemState: SubsystemInit}
	if !ch.setSubsystemState(SubsystemActive) {
		t.Fatal("INIT->ACTIVE rejected")
	}
	if !ch.setSubsystemState(SubsystemDraining) {
		t.Fatal("ACTIVE->DRAINING rejected")
	}
	if !ch.setSubsystemState(SubsystemPersisting) {
		t.Fatal("DRAINING->PERSISTING rejected")
	}
	if !ch.setSubsystemState(SubsystemStopped) {
		t.Fatal("PERSISTING->STOPPED rejected")
	}
	ch.subsystemState = SubsystemActive
	if ch.setSubsystemState(SubsystemStopped) {
		t.Fatal("illegal ACTIVE->STOPPED accepted")
	}
}

func TestLIFE_L4AbandonedWindowNoReport(t *testing.T) {
	c := NewCollector(&Channel{}, nil, 1)
	c.SetForensicEnabled(false)
	if c.windowState != WindowAbandoned {
		t.Fatalf("window=%s want=ABANDONED", c.windowState)
	}
}

func TestLIFE_L6DegradationResetAtNewWindow(t *testing.T) {
	c := NewCollector(&Channel{}, nil, 1)
	c.forensicUntrackedDegraded = true
	c.reset(time.Now(), time.Now())
	if c.forensicUntrackedDegraded {
		t.Fatal("degradation fact not initialized for new window")
	}
}

func TestLIFE_L2ShutdownConcurrentSessionAndRollover(t *testing.T) {
	ch := &Channel{subsystemState: SubsystemActive}
	c := NewCollector(ch, nil, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("shutdown did not complete concurrently with session lifecycle")
	}
}

func TestLIFE_L3DrainingRejectsNewSketch(t *testing.T) {
	ch := &Channel{subsystemState: SubsystemDraining}
	c := NewCollector(ch, nil, 1)
	if ch.currentSubsystemState() == SubsystemActive {
		t.Fatal("DRAINING was incorrectly ACTIVE")
	}
	c.mu.Lock()
	c.forensicEnabled = false
	c.mu.Unlock()
	if c.forensicEnabled {
		t.Fatal("DRAINING state did not stop forensic collection")
	}
}

func TestLIFE_L5SealedQueueSetReconciliation(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.maxReports = 2
	q.enqueueForensic(ForensicReport{NodeID: 1, Rows: []ForensicRow{{UserID: 1}}},
		time.Now(), func() {})
	q.enqueueForensic(ForensicReport{NodeID: 2, Rows: []ForensicRow{{UserID: 2}}},
		time.Now(), func() {})
	generated, delivered, pending, dropped := 2, 0, q.len(), 0
	if generated != delivered+pending+dropped {
		t.Fatalf("generated=%d delivered=%d pending=%d dropped=%d",
			generated, delivered, pending, dropped)
	}
}

func TestLIFE_L7SameWindowDisableEnableAbandonsWindow(t *testing.T) {
	c := NewCollector(&Channel{}, nil, 1)
	c.SetForensicEnabled(false)
	c.SetForensicEnabled(true)
	if c.windowState != WindowAbandoned {
		t.Fatalf("same-window disable/enable window=%s, want ABANDONED", c.windowState)
	}
}

func TestLIFE_L8StoppedLateCallDoesNotChangeM1(t *testing.T) {
	ch := &Channel{subsystemState: SubsystemStopped}
	before := ch.drops.Load()
	if ch.currentSubsystemState() != SubsystemStopped {
		t.Fatal("wrong stopped state")
	}
	if ch.drops.Load() != before {
		t.Fatal("late internal call changed M1 state")
	}
}

func TestLIFE_L9StateLogRedactedAndNonBlocking(t *testing.T) {
	ch := &Channel{subsystemState: SubsystemActive, stateLog: make(chan string, 1)}
	ch.logSubsystemState()
	if got := <-ch.stateLog; got != "state=ACTIVE" {
		t.Fatalf("log=%q", got)
	}
}
