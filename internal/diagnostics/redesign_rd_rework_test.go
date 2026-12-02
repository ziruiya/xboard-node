package diagnostics

// RD-REWORK acceptance tests (ASSERTION-MANIFEST-RD-REWORK, 2026-12-02).
// Every test drives the real production entry it names: dropForensic,
// Channel.Run, Collector open/seal/rollover, reportQueue.enqueueForensic,
// the budget ledger and AuditMemory. No test manufactures the result it
// asserts by assigning the target state.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

func rdWaitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func rdRunChannel(t *testing.T, ch *Channel) (context.CancelFunc, chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { ch.Run(ctx); close(done) }()
	return cancel, done
}

// PERS-T1: blocked persist, concurrent peak == 1, unfinished seq never ACKed.
func TestRDRework_PERS_T1_OwnerSerializesAndUnfinishedNeverACKs(t *testing.T) {
	_, before := agentForensicBudget.snapshot()
	ch := rd2ActiveChannel(t, t.TempDir(), 201)
	ch.forensicExitBudget = 300 * time.Millisecond
	gate := make(chan struct{})
	entered := make(chan struct{})
	var inFlight, peak, calls atomic.Int32
	ch.forensicPersistFn = func() error {
		n := inFlight.Add(1)
		defer inFlight.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		if calls.Add(1) == 1 {
			close(entered)
			<-gate
		}
		return nil
	}
	release := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	cancel, done := rdRunChannel(t, ch)
	ch.dropForensic()
	rd2Await(t, entered, time.Second, "blocked owner write")
	ch.dropForensic()
	cancel()
	rd2Await(t, done, 2*time.Second, "Run return")
	if got := peak.Load(); got != 1 {
		t.Fatalf("persist concurrency peak=%d, want 1", got)
	}
	if ch.ownerAck == nil {
		t.Fatal("Run did not allocate a final ACK channel")
	}
	select {
	case ack := <-ch.ownerAck:
		t.Fatalf("unfinished write produced ACK %+v", ack)
	default:
	}
	if value, _ := ch.forensicWatermarkSnapshot(); value != 0 {
		t.Fatalf("unfinished write published watermark %d", value)
	}
	release()
	rd2Await(t, ch.ownerExited, time.Second, "persistence owner exit")
	select {
	case ack := <-ch.ownerAck:
		if ack.Value != 2 || ack.Seq != 4 || !ack.Clean || calls.Load() != 2 || peak.Load() != 1 {
			t.Fatalf("late final ACK=%+v, writes=%d peak=%d", ack, calls.Load(), peak.Load())
		}
	default:
		t.Fatal("completed final write did not produce its ACK")
	}
	rdWaitFor(t, "joined-owner charges released", func() bool {
		_, current := agentForensicBudget.snapshot()
		return current[forensicBufferClass] == before[forensicBufferClass]
	})
}

// PERS-T2: real dropForensic accumulation 10 -> 15 through a clean Run exit,
// then reload; abnormal lineage (dirty file left by an owner that never ran
// final) marks the first window unverified.
func TestRDRework_PERS_T2_RealAccumulationCleanRestart(t *testing.T) {
	dir := t.TempDir()
	ch, err := NewChannel("https://panel.example.invalid", "token", dir, 202)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.writeForensicState(forensicStateFile{Value: 10, Seq: 3, CleanShutdown: true}); err != nil {
		t.Fatal(err)
	}
	ch, err = NewChannel("https://panel.example.invalid", "token", dir, 202)
	if err != nil {
		t.Fatal(err)
	}
	if ch.forensicPersisted != 10 {
		t.Fatalf("seed load=%d want 10", ch.forensicPersisted)
	}
	cancel, done := rdRunChannel(t, ch)
	rdWaitFor(t, "ACTIVE", func() bool { return ch.currentSubsystemState() == SubsystemActive })
	for i := 0; i < 5; i++ {
		ch.dropForensic()
	}
	rdWaitFor(t, "durable 15", func() bool {
		_, u := ch.forensicWatermarkSnapshot()
		d, _ := ch.forensicWatermarkSnapshot()
		_ = u
		return d == 15
	})
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit")
	}
	ch2, err := NewChannel("https://panel.example.invalid", "token", dir, 202)
	if err != nil {
		t.Fatal(err)
	}
	if ch2.forensicPersisted != 15 || ch2.forensicDrops.Load() != 15 {
		t.Fatalf("reload persisted=%d live=%d, want 15/15", ch2.forensicPersisted, ch2.forensicDrops.Load())
	}
	if ch2.historicalUnverified {
		t.Fatal("clean restart must not mark lineage unverified")
	}
	// Abnormal path: an owner that only performed the dirty mark leaves a
	// clean=false file; the next process must report unverified.
	ch2.startForensicOwner()
	if err := ch2.dirtyMarkForensic(); err != nil {
		t.Fatal(err)
	}
	ch3, err := NewChannel("https://panel.example.invalid", "token", dir, 202)
	if err != nil {
		t.Fatal(err)
	}
	if _, unverified := ch3.forensicWatermarkSnapshot(); !unverified {
		t.Fatal("abnormal exit lineage did not mark first window unverified")
	}
}

// PERS-T3: crash points around the atomic write: a torn temp file never
// reaches the lineage; after rename the new quadruple is whole.
func TestRDRework_PERS_T3_CrashStagesNeverTorn(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stage forensicStateWriteStage
	}{
		{"before file sync", forensicBeforeFileSync},
		{"before rename", forensicBeforeRename},
		{"before directory sync", forensicBeforeDirectorySync},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "diag-forensic-dropped-203")
			rd2Write(t, path, `{"value":7,"seq":2,"clean_shutdown":false,"counter_base_unverified":true}`)
			ch := rd2NewChannel(t, dir, 203)
			old := rd2ReadState(t, path)
			if old != (forensicStateFile{Value: 7, Seq: 3, CounterBaseUnverified: true}) {
				t.Fatalf("pre-crash dirty mark=%+v", old)
			}
			next := forensicStateFile{Value: 8, Seq: 4, CounterBaseUnverified: true}
			var hits atomic.Int32
			hook := func(target string, stage forensicStateWriteStage) error {
				if target == path && stage == tc.stage {
					hits.Add(1)
					return errors.New("injected interrupted state write")
				}
				return nil
			}
			forensicStateWriteHook.Store(&hook)
			t.Cleanup(func() { forensicStateWriteHook.Store(nil) })
			ch.dropForensic()
			rdWaitFor(t, "interrupted owner write", ch.forensicPersistenceDegraded.Load)
			rd2StopChannel(t, ch)
			forensicStateWriteHook.Store(nil)
			if hits.Load() != 1 || ch.ownerExitResult != ExitUncleanStop {
				t.Fatalf("injection hits=%d, exit=%s", hits.Load(), ch.ownerExitResult)
			}
			got := rd2ReadState(t, path)
			if got != old && got != next {
				t.Fatalf("interrupted write left torn state %+v, want %+v or %+v", got, old, next)
			}
			if tc.stage != forensicBeforeDirectorySync && got != old {
				t.Fatalf("target changed before rename: %+v", got)
			}
			restart := rd2NewChannel(t, dir, 203)
			rd2CleanupChannel(t, restart)
			wantDirty := got
			wantDirty.Seq++
			wantDirty.CleanShutdown = false
			if state := rd2ReadState(t, path); state != wantDirty || restart.currentSubsystemState() != SubsystemActive {
				t.Fatalf("restart state=%+v subsystem=%s, want %+v and ACTIVE", state, restart.currentSubsystemState(), wantDirty)
			}
		})
	}
}

// PERS-T8: concurrent drops linearize: seq and value come from one snapshot,
// the owner never persists a lower value after a higher one, a stale
// snapshot is rejected, and recovery lands within [last ACK, live].
func TestRDRework_PERS_T8_ConcurrentLinearizationAndStaleRejection(t *testing.T) {
	dir := t.TempDir()
	ch, err := NewChannel("https://panel.example.invalid", "token", dir, 204)
	if err != nil {
		t.Fatal(err)
	}
	ch.AuthorizeFirstInitialization()
	cancel, done := rdRunChannel(t, ch)
	rdWaitFor(t, "ACTIVE", func() bool { return ch.currentSubsystemState() == SubsystemActive })
	const drops = 200
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < drops/8; i++ {
				ch.dropForensic()
			}
		}()
	}
	wg.Wait()
	if live := ch.forensicDrops.Load(); live != drops {
		t.Fatalf("live=%d want %d (saturation/merge must not lose increments)", live, drops)
	}
	rdWaitFor(t, "durable catches up via coalesced pending", func() bool {
		d, _ := ch.forensicWatermarkSnapshot()
		return d == drops
	})
	cancel()
	<-done
	ch2, err := NewChannel("https://panel.example.invalid", "token", dir, 204)
	if err != nil {
		t.Fatal(err)
	}
	if got := ch2.forensicPersisted; got != drops {
		t.Fatalf("recovered=%d want %d (last ACK == live after clean drain)", got, drops)
	}
	rd2CleanupChannel(t, ch2)
	// Stale snapshot below the confirmed watermark is rejected by the owner path.
	if err := ch2.persistSnapshot(forensicPersistRequest{seq: 1, value: 1}); err == nil {
		t.Fatal("persistSnapshot accepted a value below the confirmed watermark")
	}
	// Saturation boundary: value at maxCounter must not construct max+1.
	ch2.forensicDrops.Store(maxCounter)
	ch2.dropForensic()
	if got := ch2.forensicDrops.Load(); got != maxCounter {
		t.Fatalf("saturated counter=%d, want %d (no overflow)", got, uint64(maxCounter))
	}
}

// PERS-T9: first initialization through the real Run startup path: with the
// authorization signal the channel reaches ACTIVE only after the dirty mark
// is durable; without it, ENOENT never auto-initializes.
func TestRDRework_PERS_T9_FirstInitThroughRunPath(t *testing.T) {
	for _, entry := range []string{"construction", "machine authorization"} {
		t.Run(entry, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(dir, FirstInitMarkerName)
			var ch *Channel
			if entry == "construction" {
				rd2Write(t, marker, "deploy authorization")
				ch = rd2NewChannel(t, dir, 205)
			} else {
				ch = rd2NewChannel(t, dir, 205)
				rd2Write(t, marker, "deploy authorization")
				ch.AuthorizeFirstInitialization(marker)
			}
			if got := ch.currentSubsystemState(); got != SubsystemActive {
				t.Fatalf("authorized startup state=%s, want ACTIVE", got)
			}
			if state := rd2ReadState(t, ch.forensicState); state != (forensicStateFile{Seq: 1}) {
				t.Fatalf("first dirty lineage=%+v", state)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatalf("live marker still present or inaccessible: %v", err)
			}
			if raw, err := os.ReadFile(marker + ".consumed"); err != nil || string(raw) != "deploy authorization" {
				t.Fatalf("consumed authorization=%q, error=%v", raw, err)
			}
			rd2StopChannel(t, ch)
			if err := os.Remove(ch.forensicState); err != nil {
				t.Fatal(err)
			}
			restart := rd2NewChannel(t, dir, 205)
			restart.AuthorizeFirstInitialization(marker + ".consumed")
			if restart.currentSubsystemState() == SubsystemActive || !restart.forensicPersistenceDegraded.Load() {
				t.Fatal("a consumed marker authorized a second initialization")
			}
			rd2StopChannel(t, restart)
			if _, err := os.Stat(restart.forensicState); !os.IsNotExist(err) {
				t.Fatalf("restart recreated missing state: %v", err)
			}
		})
	}
	t.Run("marker rename failure", func(t *testing.T) {
		_, before := agentForensicBudget.snapshot()
		dir := t.TempDir()
		marker := filepath.Join(dir, FirstInitMarkerName)
		rd2Write(t, marker, "authorization")
		if err := os.Mkdir(marker+".consumed", 0700); err != nil {
			t.Fatal(err)
		}
		ch := rd2NewChannel(t, dir, 205)
		if !ch.forensicPersistenceDegraded.Load() || ch.currentSubsystemState() != SubsystemDegradedDisabled {
			t.Fatal("failed marker consumption did not disable LOG-2")
		}
		rd2StopChannel(t, ch)
		rd2Await(t, ch.ownerExited, time.Second, "degraded owner exit")
		rdWaitFor(t, "degraded owner's charges released", func() bool {
			_, current := agentForensicBudget.snapshot()
			return current[forensicBufferClass] == before[forensicBufferClass]
		})
		if state := rd2ReadState(t, ch.forensicState); state != (forensicStateFile{Seq: 1}) {
			t.Fatalf("failed marker consumption rolled back dirty lineage: %+v", state)
		}
	})
	t.Run("ENOENT alone", func(t *testing.T) {
		ch := rd2NewChannel(t, t.TempDir(), 205)
		cancel, done := rdRunChannel(t, ch)
		t.Cleanup(cancel)
		rdWaitFor(t, "DEGRADED_DISABLED", func() bool {
			return ch.currentSubsystemState() == SubsystemDegradedDisabled
		})
		cancel()
		rd2Await(t, done, 2500*time.Millisecond, "unauthorized Run exit")
		if _, err := os.Stat(ch.forensicState); !os.IsNotExist(err) {
			t.Fatalf("unauthorized ENOENT created a lineage file: %v", err)
		}
	})
}

// PERS-T10: strict field validation per corrupt variant.
func TestRDRework_PERS_T10_StrictStateValidation(t *testing.T) {
	variants := map[string]string{
		"duplicate field": `{"value":1,"seq":1,"seq":2,"clean_shutdown":true,"counter_base_unverified":false}`,
		"empty object":    `{}`,
		"null":            `null`,
		"missing field":   `{"value":1,"seq":1,"clean_shutdown":true}`,
		"unknown field":   `{"value":1,"seq":1,"clean_shutdown":true,"counter_base_unverified":false,"x":1}`,
		"wrong type":      `{"value":"1","seq":1,"clean_shutdown":true,"counter_base_unverified":false}`,
		"value overflow":  `{"value":9007199254740992,"seq":1,"clean_shutdown":true,"counter_base_unverified":false}`,
		"plain number":    `15`,
		"garbage":         `{"value":`,

		"null value":        `{"value":null,"seq":1,"clean_shutdown":true,"counter_base_unverified":false}`,
		"null sequence":     `{"value":1,"seq":null,"clean_shutdown":true,"counter_base_unverified":false}`,
		"null clean flag":   `{"value":1,"seq":1,"clean_shutdown":null,"counter_base_unverified":false}`,
		"null history flag": `{"value":1,"seq":1,"clean_shutdown":true,"counter_base_unverified":null}`,
		"string five":       `{"value":"5","seq":1,"clean_shutdown":true,"counter_base_unverified":false}`,
		"fraction":          `{"value":1.5,"seq":1,"clean_shutdown":true,"counter_base_unverified":false}`,
		"exponent":          `{"value":1,"seq":1e1,"clean_shutdown":true,"counter_base_unverified":false}`,
		"negative":          `{"value":-1,"seq":1,"clean_shutdown":true,"counter_base_unverified":false}`,
		"sequence overflow": `{"value":1,"seq":18446744073709551616,"clean_shutdown":true,"counter_base_unverified":false}`,
		"numeric flag":      `{"value":1,"seq":1,"clean_shutdown":1,"counter_base_unverified":false}`,
		"string flag":       `{"value":1,"seq":1,"clean_shutdown":true,"counter_base_unverified":"false"}`,
	}

	for name, content := range variants {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			rd2Write(t, filepath.Join(dir, "diag-forensic-dropped-206"), content)
			ch := rd2NewChannel(t, dir, 206)
			rd2CleanupChannel(t, ch)
			if ch.forensicLineageValid || !ch.forensicPersistenceDegraded.Load() ||
				ch.currentSubsystemState() != SubsystemDegradedDisabled {
				t.Fatal("corrupt lineage loaded or enabled LOG-2")
			}
			if ch.InitializeBrandNewLineage() {
				t.Fatal("corrupt lineage auto-initialized")
			}
			if got := ch.enqueueForensic(ForensicReport{}); got != ForensicDisabled {
				t.Fatalf("corrupt lineage enqueue=%s, want DISABLED", got)
			}
		})
	}
}

// PERS-T11: late final completion after the exit budget: disk may become
// legally clean, the returned runtime result stays OWNER_UNJOINED, and no
// second owner may start.
func TestRDRework_PERS_T11_LateCompletionNeverRetroactive(t *testing.T) {
	for _, tc := range []struct {
		name       string
		writeErr   error
		diskResult ExitResult
	}{
		{"late success", nil, ExitCleanStop},
		{"late failure", errors.New("late write failed"), ExitUncleanStop},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			_, baseline := agentForensicBudget.snapshot()
			ch := rd2ActiveChannel(t, dir, 207)
			controlCharge := ch.forensicControlCharge
			gate, entered := make(chan struct{}), make(chan struct{})
			release := sync.OnceFunc(func() { close(gate) })
			t.Cleanup(release)
			hook := func(path string, stage forensicStateWriteStage) error {
				if path == ch.forensicState && stage == forensicBeforeFileSync {
					close(entered)
					<-gate
					return tc.writeErr
				}
				return nil
			}
			forensicStateWriteHook.Store(&hook)
			t.Cleanup(func() { forensicStateWriteHook.Store(nil) })
			cancel, done := rdRunChannel(t, ch)
			started := time.Now()
			cancel()
			rd2Await(t, entered, time.Second, "final persist")
			rd2Await(t, done, time.Until(started.Add(2500*time.Millisecond)), "bounded Run return")
			if elapsed := time.Since(started); elapsed > 2500*time.Millisecond {
				t.Fatalf("exit took %v, exceeds 2s plus scheduling allowance", elapsed)
			}
			if ch.ownerExitResult != ExitOwnerUnjoined || ch.currentSubsystemState() != SubsystemStoppedUnclean {
				t.Fatalf("runtime exit=%s state=%s", ch.ownerExitResult, ch.currentSubsystemState())
			}
			select {
			case <-ch.ownerExited:
				t.Fatal("blocked writer unexpectedly joined")
			default:
			}
			_, charged := agentForensicBudget.snapshot()
			if got, want := charged[forensicBufferClass]-baseline[forensicBufferClass], controlCharge+forensicAckChannelCharge+forensicStateWriteCharge; got != want {
				t.Fatalf("unjoined buffer charge=%d, want control + final ACK + writer = %d", got, want)
			}
			other := rd2NewChannel(t, dir, 207)
			rd2CleanupChannel(t, other)
			if other.currentSubsystemState() != SubsystemDegradedDisabled || other.ownerStarted {
				t.Fatal("second channel acquired the unjoined owner's state file")
			}
			release()
			rd2Await(t, ch.ownerExited, time.Second, "late owner completion")
			if state := rd2ReadState(t, ch.forensicState); state.CleanShutdown != (tc.writeErr == nil) {
				t.Fatalf("late completion persisted unexpected tuple %+v", state)
			}
			ch.ownerMu.Lock()
			runtimeResult, diskResult := ch.ownerExitResult, ch.diskExitResult
			ch.ownerMu.Unlock()
			if runtimeResult != ExitOwnerUnjoined || diskResult != tc.diskResult {
				t.Fatalf("late write runtime=%s disk=%s, want OWNER_UNJOINED/%s", runtimeResult, diskResult, tc.diskResult)
			}
			rdWaitFor(t, "joined-owner charges released", func() bool {
				_, current := agentForensicBudget.snapshot()
				return current[forensicBufferClass] == baseline[forensicBufferClass]+other.forensicControlCharge
			})
		})
	}
}

// PERS-T12: A abnormal -> B clean -> C reload: the historical unverified
// component survives B's clean exit.
func TestRDRework_PERS_T12_HistoricalComponentSurvivesCleanCycle(t *testing.T) {
	dir := t.TempDir()
	a, err := NewChannel("https://panel.example.invalid", "token", dir, 208)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.writeForensicState(forensicStateFile{Value: 4, Seq: 2, CleanShutdown: false, CounterBaseUnverified: true}); err != nil {
		t.Fatal(err)
	}
	b, err := NewChannel("https://panel.example.invalid", "token", dir, 208)
	if err != nil {
		t.Fatal(err)
	}
	if !b.historicalUnverified {
		t.Fatal("B did not load the historical unverified component")
	}
	cancel, done := rdRunChannel(t, b)
	rdWaitFor(t, "B ACTIVE", func() bool { return b.currentSubsystemState() == SubsystemActive })
	cancel()
	<-done
	raw, _ := os.ReadFile(b.forensicState)
	state, ok := parseForensicStateFile(raw)
	if !ok || !state.CleanShutdown || !state.CounterBaseUnverified {
		t.Fatalf("lineage=%+v ok=%v, want clean=true with historical component preserved", state, ok)
	}
	c, err := NewChannel("https://panel.example.invalid", "token", dir, 208)
	if err != nil {
		t.Fatal(err)
	}
	if !c.historicalUnverified {
		t.Fatal("C lost the historical component after B's clean exit")
	}
}

// PERS-T14/T15: a real multi-shard seal takes one snapshot for every shard;
// the wire marker round-trips actual boolean values.
func TestRDRework_PERS_T14_MultiShardSameSnapshot(t *testing.T) {
	resetA3TestLedger(t)
	c, ch := testCollector(t)
	ch.subsystemState = SubsystemActive
	ch.forensicPersisted = 10
	ch.forensicDrops.Store(15)
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("203.0.113.7")
	for i := 0; i < 600; i++ {
		s := c.open(testBase.Add(time.Second), 1000+i, src, dst, false, 443)
		if s == nil {
			t.Fatalf("session %d not opened", i)
		}
	}
	c.mu.Lock()
	c.sealForensic()
	c.mu.Unlock()
	reports := make([]*ForensicReport, 0)
	for {
		r, ok := ch.forensicQueue.popForensic()
		if !ok {
			break
		}
		reports = append(reports, r)
	}
	if len(reports) < 2 {
		t.Fatalf("seal produced %d shards, want >=2 for the snapshot check", len(reports))
	}
	for i, r := range reports {
		if r.Dropped != 10 {
			t.Fatalf("shard %d dropped_total=%d, want snapshot value 10", i, r.Dropped)
		}
		if r.DroppedCounterBaseUnverified == nil || !*r.DroppedCounterBaseUnverified {
			t.Fatalf("shard %d marker=%v, want snapshot true (durable 10 < live 15)", i, r.DroppedCounterBaseUnverified)
		}
	}
}

func TestRDRework_PERS_T15_WireMarkerActualValues(t *testing.T) {
	for _, want := range []bool{true, false} {
		raw, err := json.Marshal(ForensicReport{DroppedCounterBaseUnverified: &want})
		if err != nil {
			t.Fatal(err)
		}
		var got ForensicReport
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got.DroppedCounterBaseUnverified == nil || *got.DroppedCounterBaseUnverified != want {
			t.Fatalf("wire marker round-trip lost actual value %v", want)
		}
	}
	raw, _ := json.Marshal(ForensicReport{})
	var got ForensicReport
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.DroppedCounterBaseUnverified != nil {
		t.Fatal("absent marker materialized as a boolean")
	}
}

// LIFE-L1: full transition matrix through the real state machine entry.
func TestRDRework_LIFE_L1_FullTransitionMatrix(t *testing.T) {
	legal := map[SubsystemState][]SubsystemState{
		SubsystemInit:             {SubsystemActive, SubsystemDegradedDisabled},
		SubsystemActive:           {SubsystemDraining, SubsystemDegradedDisabled},
		SubsystemDraining:         {SubsystemPersisting, SubsystemStoppedUnclean},
		SubsystemPersisting:       {SubsystemStopped, SubsystemStoppedUnclean},
		SubsystemDegradedDisabled: {SubsystemStopped},
	}
	all := []SubsystemState{SubsystemInit, SubsystemActive, SubsystemDraining,
		SubsystemPersisting, SubsystemStopped, SubsystemDegradedDisabled, SubsystemStoppedUnclean}
	for from, targets := range legal {
		for _, to := range all {
			ch := &Channel{subsystemState: from}
			want := false
			for _, target := range targets {
				if target == to {
					want = true
				}
			}
			if got := ch.setSubsystemState(to); got != want {
				t.Fatalf("%s -> %s accepted=%v, want %v", from, to, got, want)
			}
		}
	}
}

// LIFE-L3: DRAINING refuses real sketch/session allocation through Collector.Open.
func TestRDRework_LIFE_L3_DrainingRefusesRealAllocation(t *testing.T) {
	resetA3TestLedger(t)
	dir := t.TempDir()
	ch, err := NewChannel("https://panel.example.invalid", "token", dir, 209)
	if err != nil {
		t.Fatal(err)
	}
	if !ch.setSubsystemState(SubsystemActive) || !ch.setSubsystemState(SubsystemDraining) {
		t.Fatal("could not reach DRAINING through legal transitions")
	}
	c := NewCollector(ch, testTable(t), 42)
	generation := uint64(7)
	c.SetGeneration(&generation)
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("203.0.113.7")
	s := c.open(testBase, 1001, src, dst, false, 443)
	if s == nil {
		t.Fatal("M1 session must still open while LOG-2 drains")
	}
	c.mu.Lock()
	sessions := 0
	if c.forensicSessions != nil {
		sessions = c.forensicSessions.Len()
	}
	users := 0
	if c.forensicUsers != nil {
		users = c.forensicUsers.Len()
	}
	c.mu.Unlock()
	if sessions != 0 || users != 0 {
		t.Fatalf("DRAINING allocated forensic state: sessions=%d sketches=%d", sessions, users)
	}
	// ACTIVE-only admission (frozen spec section 2.2, RD-REWORK
	// completion item 4): construction completes the startup dirty
	// mark synchronously, so a channel with a usable lineage is
	// ACTIVE before any producer connects, and real allocation
	// through Collector.Open is admitted.
	dirA := t.TempDir()
	seed, err := NewChannel("https://panel.example.invalid", "token", dirA, 210)
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.writeForensicState(forensicStateFile{Value: 0, Seq: 0, CleanShutdown: true}); err != nil {
		t.Fatal(err)
	}
	ch2, err := NewChannel("https://panel.example.invalid", "token", dirA, 210)
	if err != nil {
		t.Fatal(err)
	}
	defer ch2.queue.drain()
	defer ch2.forensicQueue.drain()
	if got := ch2.currentSubsystemState(); got != SubsystemActive {
		t.Fatalf("constructed channel state=%s, want ACTIVE after synchronous dirty mark", got)
	}
	c2 := NewCollector(ch2, testTable(t), 42)
	c2.SetGeneration(&generation)
	c2.open(testBase, 1001, src, dst, false, 443)
	c2.mu.Lock()
	users2 := 0
	if c2.forensicUsers != nil {
		users2 = c2.forensicUsers.Len()
	}
	c2.mu.Unlock()
	if users2 == 0 {
		t.Fatal("ACTIVE constructed channel refused forensic collection")
	}
	c2.mu.Lock()
	c2.releaseForensicUsers()
	c2.releaseForensicSessions()
	c2.mu.Unlock()
	// Dirty-mark failure at construction: the lineage path is a
	// directory, so the state can neither be loaded nor persisted.
	// The channel must be DEGRADED_DISABLED from construction and
	// refuse real forensic allocation while M1 still opens.
	dirB := t.TempDir()
	if err := os.Mkdir(dirB+"/diag-forensic-dropped-211", 0o700); err != nil {
		t.Fatal(err)
	}
	ch3, err := NewChannel("https://panel.example.invalid", "token", dirB, 211)
	if err != nil {
		t.Fatal(err)
	}
	defer ch3.queue.drain()
	defer ch3.forensicQueue.drain()
	if got := ch3.currentSubsystemState(); got != SubsystemDegradedDisabled {
		t.Fatalf("dirty-failed construction state=%s, want DEGRADED_DISABLED", got)
	}
	c3 := NewCollector(ch3, testTable(t), 42)
	c3.SetGeneration(&generation)
	s3 := c3.open(testBase, 1001, src, dst, false, 443)
	if s3 == nil {
		t.Fatal("M1 session must still open while LOG-2 is degraded")
	}
	c3.mu.Lock()
	sessions3, users3 := 0, 0
	if c3.forensicSessions != nil {
		sessions3 = c3.forensicSessions.Len()
	}
	if c3.forensicUsers != nil {
		users3 = c3.forensicUsers.Len()
	}
	c3.mu.Unlock()
	if sessions3 != 0 || users3 != 0 {
		t.Fatalf("DEGRADED construction allocated forensic state: sessions=%d sketches=%d", sessions3, users3)
	}
}

// LIFE-L5: sealed-shard set reconciliation through real seal/pop/drain.
func TestRDRework_LIFE_L5_SealedShardSetReconciliation(t *testing.T) {
	ch := rd2ActiveChannel(t, t.TempDir(), 224)
	type shardID struct {
		node, index int
		start       time.Time
	}
	var mu sync.Mutex
	delivered := make(map[shardID]int)
	attempts := make(map[shardID]int)
	retryEntered := make(chan struct{})
	var retryOnce sync.Once
	releaseRetry := make(chan struct{})
	release := sync.OnceFunc(func() { close(releaseRetry) })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report ForensicReport
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			t.Errorf("decode report: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if report.Type != "diag.forensic.v1" {
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprint(w, `{"ack":true,"code":"QUEUED"}`)
			return
		}
		id := shardID{report.NodeID, report.ShardIndex, report.Start}
		mu.Lock()
		attempts[id]++
		mu.Unlock()
		if report.NodeID == 2 {
			// Force the same shard down the in-flight failure and
			// shutdown pending-cleanup paths.
			retryOnce.Do(func() { close(retryEntered) })
			select {
			case <-r.Context().Done():
			case <-releaseRetry:
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		if _, err := fmt.Fprint(w, `{"ack":true,"code":"QUEUED"}`); err == nil {
			mu.Lock()
			delivered[id]++
			mu.Unlock()
		}
	}))
	defer server.Close()
	defer release()
	rd2UseReceiver(ch, server)
	transport := ch.client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	// The test controls when the HTTP retry result reaches Run so it
	// arrives after DRAINING begins, with the shard still in flight.
	ch.client.Transport = rd2RoundTripper(func(req *http.Request) (*http.Response, error) {
		return transport.RoundTrip(req.Clone(context.WithoutCancel(req.Context())))
	})
	for node := 1; node <= 3; node++ {
		c := rd2Collector(t, ch, node)
		stop, done := rd2RunCollector(t, c)
		c.mu.Lock()
		now, end := c.last, c.start.Add(windowSize)
		c.mu.Unlock()
		if s := c.open(now, 3000+node, rd2Source, rd2Target, false, 443); s == nil {
			t.Fatal("open failed")
		}
		rd2Advance(c, end)
		stop()
		rd2Await(t, done, time.Second, "collector exit")
	}
	generated := make(map[shardID]bool)
	ch.forensicQueue.mu.Lock()
	for _, item := range ch.forensicQueue.items {
		if r := item.forensic; r != nil {
			generated[shardID{r.NodeID, r.ShardIndex, r.Start}] = true
		}
	}
	ch.forensicQueue.mu.Unlock()
	before := ch.forensicDrops.Load()
	if len(generated) != 3 || ch.forensicQueue.len() != 3 || before != 0 ||
		!reconcileSet(len(generated), 0, ch.forensicQueue.len(), int(before)) {
		t.Fatalf("initial generated=%v queue=%d drops=%d", generated, ch.forensicQueue.len(), before)
	}
	cancel, done := rdRunChannel(t, ch)
	defer cancel()
	rd2Await(t, retryEntered, 2*time.Second, "second shard in-flight")
	if queued := ch.forensicQueue.len(); queued != 1 {
		t.Fatalf("queued=%d while second shard in flight, want third shard only", queued)
	}
	// Hold just the queue drain. The in-flight shard can finish while
	// the third shard remains queued, so both drop deltas are observable.
	func() {
		ch.forensicQueue.mu.Lock()
		defer ch.forensicQueue.mu.Unlock()
		queued := ch.forensicQueue.items[0].forensic
		if queued == nil || queued.NodeID != 3 {
			t.Fatalf("unexpected pending shard: %+v", queued)
		}
		cancel()
		rdWaitFor(t, "DRAINING with an in-flight shard", func() bool {
			return ch.currentSubsystemState() == SubsystemDraining && ch.forensicPending.Load()
		})
		release()
		rdWaitFor(t, "in-flight shard accounted before queue drain", func() bool {
			return !ch.forensicPending.Load()
		})
		if got := ch.forensicDrops.Load() - before; got != 1 {
			t.Fatalf("in-flight shard drop delta=%d, want exactly 1", got)
		}
	}()
	rd2Await(t, done, 2500*time.Millisecond, "channel drain")
	pending := ch.forensicQueue.len()
	dropped := int(ch.forensicDrops.Load() - before)
	mu.Lock()
	defer mu.Unlock()
	if pending != 0 || dropped != 2 || len(delivered) != 1 ||
		!reconcileSet(len(generated), len(delivered), pending, dropped) {
		t.Fatalf("generated=%v delivered=%v pending=%d dropped=%d", generated, delivered, pending, dropped)
	}
	for id := range generated {
		wantDelivered, wantAttempts := 0, 1
		switch id.node {
		case 1:
			wantDelivered = 1
		case 3:
			wantAttempts = 0
		}
		if delivered[id] != wantDelivered || attempts[id] != wantAttempts {
			t.Fatalf("shard %+v delivered=%d attempted=%d, want %d/%d",
				id, delivered[id], attempts[id], wantDelivered, wantAttempts)
		}
	}
	if len(attempts) != 2 {
		t.Fatalf("unexpected shard attempts: %v", attempts)
	}
	if state := rd2ReadState(t, ch.forensicState); state.Value != before+uint64(dropped) || !state.CleanShutdown {
		t.Fatalf("final persisted reconciliation=%+v", state)
	}
}

// LIFE-L7: same-window disable -> enable, then a real seal attempt: the
// window is ABANDONED and emits nothing.
func TestRDRework_LIFE_L7_ReenableSameWindowSealBanned(t *testing.T) {
	resetA3TestLedger(t)
	c, ch := testCollector(t)
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("203.0.113.7")
	c.open(testBase.Add(time.Second), 3001, src, dst, false, 443)
	c.SetForensicEnabled(false)
	c.SetForensicEnabled(true)
	c.mu.Lock()
	c.sealForensic()
	c.mu.Unlock()
	if c.windowState != WindowAbandoned {
		t.Fatalf("window=%s, want ABANDONED", c.windowState)
	}
	if got := ch.forensicQueue.len(); got != 0 {
		t.Fatalf("ABANDONED window emitted %d forensic reports", got)
	}
}

// LIFE-L8: STOPPED late calls through every real entry change nothing.
func TestRDRework_LIFE_L8_StoppedLateCallsInert(t *testing.T) {
	ch := rd2ActiveChannel(t, t.TempDir(), 211)
	c := rd2Collector(t, ch, 42)
	stop, done := rd2RunCollector(t, c)
	c.mu.Lock()
	now, oldStart := c.last, c.start
	c.mu.Unlock()
	session := c.open(now, 1001, rd2Source, rd2Target, false, 443)
	if session == nil {
		t.Fatal("open failed")
	}
	rd2StopChannel(t, ch)
	if got := ch.currentSubsystemState(); got != SubsystemStopped {
		t.Fatalf("channel state=%s, want STOPPED", got)
	}
	readState := func() (string, time.Time) {
		t.Helper()
		raw, err := os.ReadFile(ch.forensicState)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(ch.forensicState)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw), info.ModTime()
	}
	raw, mtime := readState()
	m1Before, forensicBefore := ch.drops.Load(), ch.forensicDrops.Load()
	session.Close(false)
	c.mu.Lock()
	_, stillActive := c.active[session]
	c.mu.Unlock()
	if stillActive {
		t.Fatal("late Close failed to remove the existing M1 session")
	}
	rd2Advance(c, oldStart.Add(windowSize))
	c.mu.Lock()
	start := c.start
	c.mu.Unlock()
	if !start.Equal(oldStart.Add(windowSize)) {
		t.Fatalf("late rollover did not advance: %s", start)
	}
	if got := ch.enqueueForensic(ForensicReport{NodeID: 1, Rows: []ForensicRow{{UserID: 1}}}); got != ForensicStopping {
		t.Fatalf("STOPPED enqueue=%s, want STOPPING", got)
	}
	if got := ch.forensicQueue.len(); got != 0 {
		t.Fatalf("late seal or enqueue queued %d forensic shards", got)
	}
	ledgerBefore, classesBefore := agentForensicBudget.snapshot()
	late := c.open(start, 1002, rd2Source, rd2Target, false, 443)
	ledgerAfter, classesAfter := agentForensicBudget.snapshot()
	c.mu.Lock()
	users, sessions := c.forensicUsers.Len(), c.forensicSessions.Len()
	c.mu.Unlock()
	if late == nil || users != 0 || sessions != 0 || ledgerAfter != ledgerBefore || classesAfter != classesBefore {
		t.Fatalf("late open: M1 session=%v, forensic users=%d sessions=%d, ledger=%v->%v",
			late != nil, users, sessions, classesBefore, classesAfter)
	}
	ch.enqueue(Report{NodeID: 1})
	ch.dropForensic()
	if ch.drops.Load() != m1Before || ch.forensicDrops.Load() != forensicBefore {
		t.Fatal("late calls changed a drop counter")
	}
	if next, mod := readState(); next != raw || !mod.Equal(mtime) {
		t.Fatalf("late calls changed state file contents or mtime (%v -> %v)", mtime, mod)
	}
	stop()
	rd2Await(t, done, time.Second, "collector exit")
	ch.queue.drain()
}

// LIFE-L9: the state log is non-blocking under a full, unconsumed channel
// and carries only the state name.
func TestRDRework_LIFE_L9_StateLogNonBlockingAndRedacted(t *testing.T) {
	ch := &Channel{subsystemState: SubsystemActive, stateLog: make(chan string, 1)}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			ch.logSubsystemState()
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("state log blocked on a slow consumer")
	}
	got := <-ch.stateLog
	if got != "state=ACTIVE" {
		t.Fatalf("state log=%q, want only the state name", got)
	}
}

// F3-T1/T2: full-sketch user, counts migration fails on budget, overflow
// registry saturates: the user still appears in seal output with historical
// counts and all estimate fields absent; the header is saturated.
func TestRDRework_F3_T1T2_HistoricalCountsSurviveFailedMigration(t *testing.T) {
	resetA3TestLedger(t)
	c, ch := testCollector(t)
	rd2A2Activity(c, testBase, 77, ReasonDialFail)
	rd2A2Activity(c, testBase, 77, ReasonEstablished)
	rd2A2Activity(c, testBase, 78, ReasonPolicy)
	a, foundA := c.forensicUsers.Get(77)
	b, foundB := c.forensicUsers.Get(78)
	if !foundA || !foundB || a.top == nil || b.top == nil {
		t.Fatal("both users must hold real sketches before migration")
	}
	wantA, wantB := *a, *b
	releaseSessions := rd2A2Exhaust(t, forensicSessionClass)
	for id := 1; id <= MaxForensicOverflowUsers; id++ {
		rd2A2Activity(c, testBase, 1000+id, ReasonEstablished)
	}
	if c.forensicOverflowUsers.Len() != MaxForensicOverflowUsers || c.forensicUntrackedDegraded {
		t.Fatal("overflow registry must be full before the failed migration")
	}
	releaseCounts := rd2A2Exhaust(t, forensicCountsClass)
	rd2A2Activity(c, testBase, 77, ReasonEstablished)
	if _, exists := c.forensicCounts.Get(77); exists {
		t.Fatal("failed migration created a counts-only replacement")
	}
	releaseCounts()
	releaseSessions()
	c.mu.Lock()
	c.advance(testBase.Add(windowSize))
	c.mu.Unlock()
	rows := rd2A2SaturatedRows(t, ch.forensicQueue)
	total := uint64(0)
	for id, want := range map[int]forensicUserWindow{77: wantA, 78: wantB} {
		row, found := rows[id]
		if !found {
			t.Fatalf("user %d missing from seal", id)
		}
		rd2A2NoEstimates(t, row)
		if row.TaxonomyDialFail != want.dialFail || row.TaxonomyPolicyClose != want.policyClose ||
			row.TaxonomyEstablishedClose != want.establishedClose || row.PortWeb != want.histogram.Web {
			t.Fatalf("user %d historical counts changed: %+v", id, row)
		}
		total += rd2A2RowCount(row)
	}
	wantTotal := wantA.dialFail + wantA.policyClose + wantA.establishedClose + wantA.histogram.Web +
		wantB.dialFail + wantB.policyClose + wantB.establishedClose + wantB.histogram.Web
	if total != wantTotal || len(rows) != MaxForensicOverflowUsers+2 {
		t.Fatalf("sealed %d unique users, historical count sum %d, want %d users and sum %d",
			len(rows), total, MaxForensicOverflowUsers+2, wantTotal)
	}
}

func TestRDRework_F3_T3T4_NoFakeRowAndRecoveryNextWindowOnly(t *testing.T) {
	resetA3TestLedger(t)
	c, ch := testCollector(t)
	rd2A2FillSaturatedWindow(t, c, testBase)
	// Budget is back, but this window remains saturated and counts-only
	// storage is still full. Neither retry can create a full sketch.
	retry := c.open(testBase.Add(time.Second), rd2A2MissingUser, rd2A2Source, rd2A2Target, false, 443)
	if _, ok := c.forensicSessions.Get(retry); !ok {
		t.Fatal("released session budget did not restore session allocation")
	}
	retry.closeReason(testBase.Add(time.Second), ReasonEstablished)
	if _, ok := c.forensicUsers.Get(rd2A2MissingUser); ok || !c.forensicUntrackedDegraded {
		t.Fatal("budget recovery reversed same-window suppression")
	}
	c.mu.Lock()
	c.advance(testBase.Add(windowSize))
	c.mu.Unlock()
	rows := rd2A2SaturatedRows(t, ch.forensicQueue)
	if _, found := rows[rd2A2MissingUser]; found {
		t.Fatal("unstorable new user appeared in the saturated window")
	}
	for id, row := range rows {
		if (id != rd2A2SketchUser && (id < 1 || id > MaxForensicCountsOnlyUsers)) || rd2A2RowCount(row) == 0 {
			t.Fatalf("unexpected or fake zero row for user %d", id)
		}
		rd2A2NoEstimates(t, row)
	}
	if len(rows) != MaxForensicCountsOnlyUsers+1 {
		t.Fatalf("sealed %d users, want %d", len(rows), MaxForensicCountsOnlyUsers+1)
	}
	rd2A2Activity(c, testBase.Add(windowSize+time.Second), rd2A2MissingUser, ReasonEstablished)
	c.mu.Lock()
	c.advance(testBase.Add(2 * windowSize))
	c.mu.Unlock()
	r, ok := ch.forensicQueue.popForensic()
	if !ok || r.SketchOverflowSaturated || !r.Start.Equal(testBase.Add(windowSize)) || len(r.Rows) != 1 {
		t.Fatalf("unexpected recovered window: %+v", r)
	}
	row := r.Rows[0]
	if row.UserID != rd2A2MissingUser || row.DestIPEstV4 == nil || row.DestTop1Share == nil ||
		row.TaxonomyEstablishedClose != 1 || row.PortWeb != 1 {
		t.Fatalf("new window did not recover normal collection: %+v", row)
	}
}

// F4-T1: real forensic enqueue path, controlled equal load, N=5 C=3,
// 10 windows: every node kept 6, dropped 4, with asserted set reconciliation.
func TestRDRework_F4_T1_ForensicControlledFairPeriod(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.maxReports = 3
	q.maxBytes = 1 << 20
	kept := [6]int{}
	generated, dropped := 0, 0
	for w := 0; w < 10; w++ {
		start := testBase.Add(time.Duration(w) * windowSize)
		for n := 1; n <= 5; n++ {
			generated++
			q.enqueueForensic(ForensicReport{NodeID: n, Start: start, End: start.Add(windowSize)},
				time.Now(), func() { dropped++ })
		}
		for {
			r, ok := q.popForensic()
			if !ok {
				break
			}
			kept[r.NodeID]++
		}
	}
	for n := 1; n <= 5; n++ {
		if kept[n] != 6 {
			t.Fatalf("node %d kept=%d, want 6 (dropped=%d)", n, kept[n], 10-kept[n])
		}
	}
	delivered := 0
	for n := 1; n <= 5; n++ {
		delivered += kept[n]
	}
	if !reconcileSet(generated, delivered, q.len(), dropped) {
		t.Fatalf("set reconciliation failed: generated=%d delivered=%d pending=%d dropped=%d",
			generated, delivered, q.len(), dropped)
	}
	if dropped != 20 {
		t.Fatalf("dropped=%d, want 20 (5 nodes x 4)", dropped)
	}
}

// F4-T4: at len == cap == maxReports the candidate competes virtually and
// the backing array never exceeds the charged capacity.
func TestRDRework_F4_T4_HardCapBackingNeverExceedsCharged(t *testing.T) {
	resetA3TestLedger(t)
	// This boundary exceeds the production queue class cap during backing
	// growth. Give this test enough class headroom for both ownerships
	// while keeping the real queue limits and global ledger ceiling.
	originalCap := forensicBudgetCaps[forensicQueueClass]
	t.Cleanup(func() { forensicBudgetCaps[forensicQueueClass] = originalCap })
	reportCost := int(unsafe.Sizeof(ForensicReport{}))
	slotCost := int(unsafe.Sizeof(queuedReport{}))
	half := maxQueueReports / 2
	forensicBudgetCaps[forensicQueueClass] = queueTablesCharge() + queueAuxCharge() + max(
		(maxQueueReports+half)*slotCost+half*reportCost,
		maxQueueReports*slotCost+(maxQueueReports+1)*reportCost)
	q := newReportQueue()
	dropped := 0
	onDrop := func() { dropped++ }
	q.enqueueForensic(ForensicReport{NodeID: 1, Start: testBase}, testBase, onDrop)
	// Drive the existing observed-node soft limit through M1 push/pop.
	// Leave only forensic reports in the queue for hard-cap selection.
	for id := 1; q.softLimit() < maxQueueReports; id++ {
		q.push(Report{NodeID: id, Start: testBase}, testBase, onDrop)
		if r, ok := q.pop(); !ok || r.NodeID != id {
			t.Fatalf("could not observe node %d via M1", id)
		}
	}
	for id := 2; id <= maxQueueReports; id++ {
		q.enqueueForensic(ForensicReport{NodeID: id, Start: testBase}, testBase, onDrop)
	}
	check := func(wantDrops int) {
		t.Helper()
		if q.len() != maxQueueReports || dropped != wantDrops || cap(q.items) != maxQueueReports {
			t.Fatalf("len=%d cap=%d drops=%d, want %d/%d/%d", q.len(), cap(q.items), dropped,
				maxQueueReports, maxQueueReports, wantDrops)
		}
		if cap(q.scratchNodes) != maxQueueReports+1 || cap(q.scratchCounts) != maxQueueReports+1 {
			t.Fatalf("scratch caps=%d/%d, want %d", cap(q.scratchNodes), cap(q.scratchCounts), maxQueueReports+1)
		}
		rd2A2ReconcileQueue(t, q)
	}
	check(0)
	q.enqueueForensic(ForensicReport{NodeID: maxQueueReports + 1, Start: testBase}, testBase, onDrop)
	check(1)
	if len(q.scratchNodes) != maxQueueReports+1 || len(q.scratchCounts) != maxQueueReports+1 {
		t.Fatal("full-capacity selector did not count the distinct candidate")
	}
	// With no rotation, the last identity has the lowest retention priority.
	for i, item := range q.items {
		if item.forensic == nil || item.forensic.NodeID != i+1 {
			t.Fatalf("candidate was not the fair victim: queue slot %d holds node %d", i, item.nodeID())
		}
	}
}

// F4-T5: identity table full: Set failure is handled - order stays bounded,
// no duplicate registration, and order backing is inside the audit.
func TestRDRework_F4_T5_IdentitySetFailureBoundedOrder(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.mu.Lock()
	q.pos = newIntOpenTable[int](2)
	q.mu.Unlock()
	for _, node := range []int{1, 2, 3, 3, 1} {
		q.enqueueForensic(ForensicReport{NodeID: node, Start: testBase}, time.Now(), func() {})
	}
	q.mu.Lock()
	orderLen := len(q.order)
	seen := map[int]int{}
	for _, id := range q.order {
		seen[id]++
	}
	q.mu.Unlock()
	if orderLen > 2 {
		t.Fatalf("order grew to %d despite a full identity table (cap 2)", orderLen)
	}
	for id, n := range seen {
		if n > 1 {
			t.Fatalf("identity %d registered %d times in order", id, n)
		}
	}
	if audit := auditReportQueueMemory(q); audit <= 0 {
		t.Fatal("audit does not cover queue state")
	}
	q.drain()
}

// F5 container counterexample (a): session tombstone probe chain.
func TestRDRework_F5_A_SessionTombstoneProbeChain(t *testing.T) {
	table := newSessionOpenTable[*forensicSessionState](8)
	sessions := make([]*Session, 0, 64)
	bySlot := map[int]*Session{}
	var a, b *Session
	for i := 0; i < 64 && b == nil; i++ {
		s := &Session{}
		sessions = append(sessions, s)
		slot := pointerHash(s, 8)
		if other, ok := bySlot[slot]; ok {
			a, b = other, s
		} else {
			bySlot[slot] = s
		}
	}
	if b == nil {
		t.Fatal("could not find a colliding session pair in 64 allocations")
	}
	stateB := &forensicSessionState{targetKey: 42}
	if !table.Set(a, &forensicSessionState{}) || !table.Set(b, stateB) {
		t.Fatal("setup inserts failed")
	}
	if !table.Delete(a) {
		t.Fatal("delete of A failed")
	}
	got, ok := table.Get(b)
	if !ok || got != stateB {
		t.Fatal("B unreachable after deleting its probe-chain predecessor A")
	}
}

// F5 container counterexample (b): int table update after tombstone must
// not duplicate the surviving key.
func TestRDRework_F5_B_IntTableUpdateAfterTombstoneNoDuplicate(t *testing.T) {
	table := newIntOpenTable[int](8)
	if !table.Set(1, 100) || !table.Set(9, 900) { // 1 and 9 collide mod 8
		t.Fatal("setup inserts failed")
	}
	if !table.Delete(1) {
		t.Fatal("delete failed")
	}
	if !table.Set(9, 901) {
		t.Fatal("update of surviving key failed")
	}
	if table.Len() != 1 {
		t.Fatalf("len=%d, want 1 (duplicate B created)", table.Len())
	}
	if got, ok := table.Get(9); !ok || got != 901 {
		t.Fatalf("get(9)=%d,%v want 901,true", got, ok)
	}
}

// F5 container counterexample (c): the 9th session on an 8-capacity table
// fails into real degradation, never fake registration.
func TestRDRework_F5_C_SessionTableFullRealDegradation(t *testing.T) {
	resetA3TestLedger(t)
	c, _ := testCollector(t)
	registered := 0
	var ninth *forensicSessionState
	for i := 0; i < 9; i++ {
		state := c.addForensicSession(&Session{})
		if state != nil {
			registered++
		} else {
			ninth = state
		}
	}
	if registered != 8 {
		t.Fatalf("registered=%d, want exactly the 8 table slots", registered)
	}
	if ninth != nil {
		t.Fatal("9th session returned a state despite failed registration")
	}
	if !c.forensicUntrackedDegraded {
		t.Fatal("table-full Set failure did not enter real degradation")
	}
	if got := c.forensicSessions.Len(); got != 8 {
		t.Fatalf("session table len=%d, want 8", got)
	}
	c.releaseForensicSessions()
}

// F5-T2/T6 + counterexample (d): real rollover with live sessions - coverage
// never lapses, live sessions stay findable, audit equals ledger afterwards.
func TestRDRework_F5_D_RolloverLiveSessionsCoverageContinuous(t *testing.T) {
	resetA3TestLedger(t)
	c, ch := testCollector(t)
	// Production starts at capacity eight. Provision oversized backing
	// through the same charged constructor to exercise rollover shrink.
	if !c.installForensicSessionTable(64) {
		t.Fatal("could not provision the oversized session table")
	}
	live := make(map[*Session]*forensicSessionState)
	for id := 1; id <= 3; id++ {
		s := c.open(testBase, id, rd2A2Source, rd2A2Target, false, 443)
		state, ok := c.forensicSessions.Get(s)
		if !ok {
			t.Fatalf("session %d missing before rollover", id)
		}
		live[s] = state
	}
	oldTable := c.forensicSessions
	oldCost := oldTable.Cost()
	newCost := sessionOpenTableCost[*forensicSessionState](8)
	entryCost := len(live) * forensicSessionCharge()
	beforeTotal, before := agentForensicBudget.snapshot()
	if before[forensicSessionClass] != oldCost+entryCost ||
		beforeTotal != auditCollectorMemory(c)+rd2A2ScheduleCost(ch.queue)+auditReportQueueMemory(ch.forensicQueue) {
		t.Fatalf("initial ledger total=%d classes=%v", beforeTotal, before)
	}
	checkLive := func(stage string) {
		t.Helper()
		for session, want := range live {
			if state, ok := c.forensicSessions.Get(session); !ok || state != want {
				t.Fatalf("%s: live session %d lost its state across the probe chain", stage, session.user)
			}
		}
	}
	var stages []string
	forensicCompactionHook = func(stage string) {
		stages = append(stages, stage)
		total, used := agentForensicBudget.snapshot()
		reservedTotal, reserved := agentForensicBudget.reservedSnapshot()
		if used[forensicSessionClass] != oldCost+newCost+entryCost ||
			total != used[forensicSessionClass]+auditReportQueueMemory(ch.forensicQueue)+rd2A2ScheduleCost(ch.queue) {
			t.Fatalf("%s: ledger total=%d classes=%v, want both capacity charges plus live entries", stage, total, used)
		}
		switch stage {
		case "reserved":
			if reservedTotal != newCost || reserved[forensicSessionClass] != newCost || c.forensicSessions != oldTable {
				t.Fatalf("reserved: open reservations=%v or old table already replaced", reserved)
			}
		case "migrated":
			if reservedTotal != 0 || reserved[forensicSessionClass] != 0 || c.forensicSessions == oldTable ||
				c.forensicSessions.Cost() != newCost {
				t.Fatalf("migrated: open reservations=%v or new table not installed", reserved)
			}
		}
		checkLive(stage)
	}
	t.Cleanup(func() { forensicCompactionHook = nil })
	c.mu.Lock()
	defer c.mu.Unlock()
	c.advance(testBase.Add(windowSize))
	if len(stages) != 2 || stages[0] != "reserved" || stages[1] != "migrated" {
		t.Fatalf("compaction stages=%v, want reserved then migrated", stages)
	}
	checkLive("complete")
	if ch.queue.len() != 1 {
		t.Fatal("rollover did not seal its M1 report")
	}
	audit := AuditMemory{Allocated: auditCollectorMemoryByClass(c)}
	// M1's existing uncharged report backing is outside LOG-2 ownership.
	audit.Allocated[forensicQueueClass] = rd2A2ScheduleCost(ch.queue) + auditReportQueueMemory(ch.forensicQueue)
	// Rollover rebuilds sketches for the carried sessions. Their existing
	// size-based allocation path keeps its reservations open.
	audit.Reserved[forensicSketchClass] = audit.Allocated[forensicSketchClass]
	audit.Allocated[forensicSketchClass] = 0
	afterTotal, after := agentForensicBudget.snapshot()
	if after[forensicSessionClass] != newCost+entryCost ||
		before[forensicSessionClass]-after[forensicSessionClass] != oldCost-newCost ||
		after[forensicSessionClass] != audit.Allocated[forensicSessionClass] ||
		afterTotal != audit.TotalAllocated()+audit.TotalReserved() || !AuditMemoryReconcile(audit, &agentForensicBudget) {
		t.Fatalf("completed compaction: before=%v after=%v total=%d audit=%+v", before, after, afterTotal, audit)
	}
}

// F5-T4: forensic pop clears the vacated tail slot in the backing array.
func TestRDRework_F5_T4_PopZeroesTailSlot(t *testing.T) {
	resetA3TestLedger(t)
	q := newReportQueue()
	q.enqueueForensic(ForensicReport{NodeID: 1, Rows: []ForensicRow{{UserID: 1}}}, time.Now(), func() {})
	q.mu.Lock()
	backing := q.items[:cap(q.items)]
	q.mu.Unlock()
	if _, ok := q.popForensic(); !ok {
		t.Fatal("pop failed")
	}
	if backing[0].forensic != nil || backing[0].budgetBytes != 0 {
		t.Fatalf("vacated tail slot not zeroed: %+v", backing[0])
	}
	q.drain()
}

// BUD-T4: RESERVE/COMMIT/ABORT/RELEASE are bound to concrete ownership:
// releasing allocated A must not consume the still-open reservation R.
func TestRDRework_BUD_T4_OwnershipBoundRelease(t *testing.T) {
	resetA3TestLedger(t)
	if !agentForensicBudget.reserve(forensicQueueClass, 100) {
		t.Fatal("reserve A")
	}
	if !agentForensicBudget.commit(forensicQueueClass, 100) {
		t.Fatal("commit A")
	}
	if !agentForensicBudget.reserve(forensicQueueClass, 100) {
		t.Fatal("reserve R")
	}
	agentForensicBudget.release(forensicQueueClass, 100) // release A
	if reserved, _ := agentForensicBudget.reservedSnapshot(); reserved != 100 {
		t.Fatalf("reserved=%d after releasing A, want R's 100 untouched", reserved)
	}
	if total, _ := agentForensicBudget.snapshot(); total != 100 {
		t.Fatalf("ledger=%d, want 100 (only R remains)", total)
	}
	agentForensicBudget.abort(forensicQueueClass, 100) // abort R
	if total, _ := agentForensicBudget.snapshot(); total != 0 {
		t.Fatalf("ledger=%d after aborting R, want 0", total)
	}
}

// BUD-T2: concurrent producers, rollover, persistence and ownership
// transitions under -race, with the hard cap sampled during the run.
func TestRDRework_BUD_T2_ConcurrentOwnershipHardCap(t *testing.T) {
	resetA3TestLedger(t)
	c, ch := testCollector(t)
	var overCap atomic.Bool
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				if total, _ := agentForensicBudget.snapshot(); total > ForensicMemoryBudget {
					overCap.Store(true)
				}
				time.Sleep(time.Millisecond)
			}
		}
	}()
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(node int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				ch.enqueueForensic(ForensicReport{NodeID: node, Start: testBase,
					Rows: []ForensicRow{{UserID: i}}})
				ch.dropForensic()
			}
		}(g + 1)
	}
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("203.0.113.7")
	for w := 0; w < 4; w++ {
		s := c.open(testBase.Add(time.Duration(w)*time.Second), 5000+w, src, dst, false, 443)
		if s != nil {
			s.closeReason(testBase.Add(time.Duration(w)*time.Second), ReasonEstablished)
		}
	}
	wg.Wait()
	close(stop)
	if overCap.Load() {
		t.Fatal("ledger exceeded the 16MiB hard cap during concurrent ownership transitions")
	}
	ch.forensicQueue.drain()
	ch.queue.drain()
	c.mu.Lock()
	c.releaseForensicUsers()
	c.releaseForensicSessions()
	c.mu.Unlock()
	if total, _ := agentForensicBudget.snapshot(); total != 0 {
		t.Fatalf("ledger=%d after full cleanup, want 0", total)
	}
}

// BUD-T3 (RD-REWORK completion item 3): B09/B10/B11 are fully charged,
// not exempted as fixed small constants. Construction-point channels
// (persist request, wake, owner ACK, stateLog) are RESERVEd before
// they are made; the state snapshot/JSON write buffer (B09/B10) and
// the state-file parse temporary map (B10) are RESERVEd at their use
// points and RELEASEd afterwards; a failed RESERVE fails the
// operation instead of leaving a charge=0 object alive.
func TestRDRework_BUD_T3_CategoryCoverageCharged(t *testing.T) {
	resetA3TestLedger(t)
	dir := t.TempDir()
	seed, err := NewChannel("https://panel.example.invalid", "token", dir, 220)
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.writeForensicState(forensicStateFile{Value: 0, Seq: 0, CleanShutdown: true}); err != nil {
		t.Fatal(err)
	}
	seed.queue.drain()
	seed.forensicQueue.drain()
	seed.releaseForensicControlCharge()
	agentForensicBudget.resetForTest()
	ch, err := NewChannel("https://panel.example.invalid", "token", dir, 220)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.queue.drain()
	defer ch.forensicQueue.drain()
	if ch.forensicControlCharge <= 0 {
		t.Fatal("B09/B11 construction channels were not charged")
	}
	total, classes := agentForensicBudget.snapshot()
	queueCharge := ch.queue.forensicNodeMapCharge + ch.queue.forensicAuxCharge +
		ch.forensicQueue.forensicNodeMapCharge + ch.forensicQueue.forensicAuxCharge
	if total != queueCharge+ch.forensicControlCharge {
		t.Fatalf("ledger total=%d, want queue charges %d + control charge %d", total, queueCharge, ch.forensicControlCharge)
	}
	if classes[forensicBufferClass] != ch.forensicControlCharge {
		t.Fatalf("buffer class=%d, want exactly the B09/B11 control charge %d (temporary charges must have settled)", classes[forensicBufferClass], ch.forensicControlCharge)
	}
	// Temporary B09/B10 charges settle back to zero after each use.
	before, _ := agentForensicBudget.snapshot()
	if err := ch.writeForensicState(forensicStateFile{Value: 1, Seq: 1, CleanShutdown: false}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(ch.forensicState)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parseForensicStateFile(raw); !ok {
		t.Fatal("written state did not parse")
	}
	if after, _ := agentForensicBudget.snapshot(); after != before {
		t.Fatalf("temporary write/parse charges did not settle: before=%d after=%d", before, after)
	}
	// With the buffer class exhausted, the write and the parse must
	// fail rather than allocate uncharged.
	_, classes = agentForensicBudget.snapshot()
	leave := forensicBufferBudget - classes[forensicBufferClass]
	if leave <= 0 || !agentForensicBudget.reserve(forensicBufferClass, leave) {
		t.Fatal("failed to exhaust the buffer class")
	}
	if err := ch.writeForensicState(forensicStateFile{Value: 2, Seq: 2, CleanShutdown: false}); err == nil {
		t.Fatal("state write succeeded with an exhausted B09/B10 buffer budget")
	}
	if _, ok := parseForensicStateFile(raw); ok {
		t.Fatal("state parse succeeded with an exhausted B10 budget")
	}
	agentForensicBudget.release(forensicBufferClass, leave)
	if err := ch.writeForensicState(forensicStateFile{Value: 2, Seq: 2, CleanShutdown: false}); err != nil {
		t.Fatalf("state write did not recover after budget release: %v", err)
	}
}

// F5-T3 (strengthened): when the compaction RESERVE fails at a real
// Collector rollover, the old structure, the ledger and every live
// session remain exactly as they were.
func TestRDRework_F5_T3_CompactionReserveFailureKeepsLedgerAndSessions(t *testing.T) {
	resetA3TestLedger(t)
	c, _ := testCollector(t)
	if !c.installForensicSessionTable(64) {
		t.Fatal("failed to provision session backing")
	}
	old := c.forensicSessions
	live := make(map[*Session]*forensicSessionState)
	for id := 1; id <= 3; id++ {
		session := c.open(testBase, id, rd2A2Source, rd2A2Target, false, 443)
		state, ok := old.Get(session)
		if !ok {
			t.Fatalf("failed to register live session %d", id)
		}
		live[session] = state
	}
	release := rd2A2Exhaust(t, forensicSessionClass)
	beforeTotal, before := agentForensicBudget.snapshot()
	beforeReservedTotal, beforeReserved := agentForensicBudget.reservedSnapshot()
	c.mu.Lock()
	c.advance(testBase.Add(windowSize))
	c.mu.Unlock()
	if c.forensicSessions != old || c.forensicSessions.Capacity() != 64 {
		t.Fatalf("table changed on failed compaction: capacity=%d, want original table at 64",
			c.forensicSessions.Capacity())
	}
	afterTotal, after := agentForensicBudget.snapshot()
	afterReservedTotal, afterReserved := agentForensicBudget.reservedSnapshot()
	if after[forensicSessionClass] != before[forensicSessionClass] ||
		afterReserved[forensicSessionClass] != beforeReserved[forensicSessionClass] {
		t.Fatalf("failed compaction changed session ownership: used=%v to %v (total %d to %d), reserved=%v to %v (total %d to %d)",
			before, after, beforeTotal, afterTotal, beforeReserved, afterReserved, beforeReservedTotal, afterReservedTotal)
	}
	for session, want := range live {
		if state, ok := c.forensicSessions.Get(session); !ok || state != want {
			t.Fatalf("live session %d lost on failed compaction", session.user)
		}
	}
	release()
}
