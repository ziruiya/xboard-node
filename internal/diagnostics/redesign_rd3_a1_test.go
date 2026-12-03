package diagnostics

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func rd3PathAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be absent, stat returned %v", path, err)
	}
}

func rd3CheckConsumedMarker(t *testing.T, marker string) {
	t.Helper()
	rd3PathAbsent(t, marker)
	if raw, err := os.ReadFile(marker + ".consumed"); err != nil || string(raw) != "authorization" {
		t.Fatalf("consumed marker content=%q, error=%v", raw, err)
	}
}

func rd3CheckUnauthorizedRestart(t *testing.T, dir string, machine int) {
	t.Helper()
	ch := rd2NewChannel(t, dir, machine)
	state, admission := ch.currentSubsystemState(), ch.enqueueForensic(ForensicReport{})
	rd2StopChannel(t, ch)
	if state == SubsystemActive || admission != ForensicDisabled ||
		ch.InitializeBrandNewLineage() || !ch.forensicPersistenceDegraded.Load() {
		t.Fatalf("unauthorized restart state=%s, admission=%v", state, admission)
	}
	rd3PathAbsent(t, ch.forensicState)
	rd3PathAbsent(t, filepath.Join(dir, FirstInitMarkerName))
}

func TestRD3_PERS_A_ConsumedBeforeWriteFailure(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, FirstInitMarkerName)
	rd2Write(t, marker, "authorization")
	type markerObservation struct {
		liveErr     error
		consumedErr error
	}
	atWrite := make(chan markerObservation, 1)
	hook := func(path string, stage forensicStateWriteStage) error {
		if filepath.Dir(path) != dir || stage != forensicBeforeRename {
			return nil
		}
		_, liveErr := os.Lstat(marker)
		_, consumedErr := os.Stat(marker + ".consumed")
		atWrite <- markerObservation{liveErr, consumedErr}
		return errors.New("injected first lineage write failure")
	}
	forensicStateWriteHook.Store(&hook)
	defer forensicStateWriteHook.Store(nil)

	ch := rd2NewChannel(t, dir, 231)
	got := ch.currentSubsystemState()
	rd2StopChannel(t, ch)
	rd2Await(t, ch.ownerExited, time.Second, "failed startup owner exit")
	select {
	case observed := <-atWrite:
		if !os.IsNotExist(observed.liveErr) || observed.consumedErr != nil {
			t.Fatalf("marker at failed write: live error=%v, consumed error=%v", observed.liveErr, observed.consumedErr)
		}
	default:
		t.Fatal("startup did not reach injected persistence failure")
	}
	if got != SubsystemDegradedDisabled {
		t.Fatalf("failed startup state=%s", got)
	}
	rd3CheckConsumedMarker(t, marker)
	rd3PathAbsent(t, ch.forensicState)
	rd3CheckUnauthorizedRestart(t, dir, 231)
}

func TestRD3_PERS_B_ExistingLineageNeutralizesLiveMarker(t *testing.T) {
	for _, kind := range []string{"valid", "corrupt", "unreadable", "rename conflict"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			statePath := filepath.Join(dir, "diag-forensic-dropped-232")
			marker := filepath.Join(dir, FirstInitMarkerName)
			const valid = `{"value":17,"seq":8,"clean_shutdown":true,"counter_base_unverified":false}`
			switch kind {
			case "valid", "rename conflict":
				rd2Write(t, statePath, valid)
			case "corrupt":
				rd2Write(t, statePath, "{}")
			case "unreadable":
				if err := os.Mkdir(statePath, 0700); err != nil {
					t.Fatal(err)
				}
			}
			rd2Write(t, marker, "authorization")
			if kind == "rename conflict" {
				if err := os.Mkdir(marker+".consumed", 0700); err != nil {
					t.Fatal(err)
				}
			}
			ch := rd2NewChannel(t, dir, 232)
			defer func() {
				if ch.currentSubsystemState() != SubsystemStopped &&
					ch.currentSubsystemState() != SubsystemStoppedUnclean {
					rd2StopChannel(t, ch)
				}
			}()
			if kind == "valid" {
				if got := ch.currentSubsystemState(); got != SubsystemActive {
					t.Fatalf("valid lineage startup state=%s", got)
				}
				if state := rd2ReadState(t, statePath); state != (forensicStateFile{Value: 17, Seq: 9}) {
					t.Fatalf("loaded and dirtied lineage=%+v", state)
				}
			} else if got := ch.currentSubsystemState(); got != SubsystemDegradedDisabled {
				t.Fatalf("failed startup state=%s", got)
			}
			if kind == "rename conflict" {
				if raw, err := os.ReadFile(statePath); err != nil || string(raw) != valid {
					t.Fatalf("lineage after failed neutralization=%q, error=%v", raw, err)
				}
				return
			}
			rd3CheckConsumedMarker(t, marker)
			rd2StopChannel(t, ch)
			if err := os.Remove(statePath); err != nil {
				t.Fatal(err)
			}
			rd3CheckUnauthorizedRestart(t, dir, 232)
		})
	}
}

func TestRD3_PERS_C_NormalFirstInitialization(t *testing.T) {
	dir := t.TempDir()
	ch := rd2NewChannel(t, dir, 233)
	rd2CleanupChannel(t, ch)
	ch.AuthorizeFirstInitialization()
	if ch.InitializeBrandNewLineage() || ch.admitsForensic() {
		t.Fatal("authorization without a marker enabled first initialization")
	}
	rd3PathAbsent(t, ch.forensicState)
	marker := filepath.Join(dir, FirstInitMarkerName)
	rd2Write(t, marker, "authorization")
	ch.AuthorizeFirstInitialization(marker)
	if got := ch.currentSubsystemState(); got != SubsystemActive {
		t.Fatalf("authorized startup state=%s", got)
	}
	if state := rd2ReadState(t, ch.forensicState); state != (forensicStateFile{Seq: 1}) {
		t.Fatalf("first dirty lineage=%+v", state)
	}
	rd3CheckConsumedMarker(t, marker)
}

func TestRD3_PERS_D_RenameFailureDisablesFirstInitialization(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, FirstInitMarkerName)
	rd2Write(t, marker, "authorization")
	if err := os.Mkdir(marker+".consumed", 0700); err != nil {
		t.Fatal(err)
	}
	ch := rd2NewChannel(t, dir, 234)
	rd2CleanupChannel(t, ch)
	if got := ch.currentSubsystemState(); got != SubsystemDegradedDisabled || !ch.forensicPersistenceDegraded.Load() {
		t.Fatalf("failed rename startup state=%s, degraded=%v", got, ch.forensicPersistenceDegraded.Load())
	}
	rd3PathAbsent(t, ch.forensicState)
}

func TestRD3_LIFE_A_FinalPersistWithAdmittedDrop(t *testing.T) {
	ch := rd2ActiveChannel(t, t.TempDir(), 235)
	initial := rd2ReadState(t, ch.forensicState)
	entered, resume, producerDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	hook := func(producer *Channel) {
		if producer == ch {
			close(entered)
			<-resume
		}
	}
	forensicDropHook.Store(&hook)
	defer forensicDropHook.Store(nil)
	cancel, done := rdRunChannel(t, ch)
	defer func() {
		release()
		cancel()
		rd2Await(t, producerDone, time.Second, "drop producer exit")
		rd2Await(t, done, 2500*time.Millisecond, "channel exit")
	}()
	go func() {
		defer close(producerDone)
		ch.dropForensic()
	}()
	rd2Await(t, entered, time.Second, "admitted drop producer")
	cancel()
	rd2Await(t, done, 2500*time.Millisecond, "final persistence while producer is blocked")
	final := rd2ReadState(t, ch.forensicState)
	if final.CleanShutdown || final.Seq != initial.Seq+1 || final.Value != initial.Value ||
		ch.ownerExitResult != ExitUncleanStop || ch.currentSubsystemState() != SubsystemStoppedUnclean {
		t.Fatalf("final snapshot=%+v, exit=%s, state=%s", final, ch.ownerExitResult, ch.currentSubsystemState())
	}
	select {
	case <-producerDone:
		t.Fatal("producer returned before final persistence")
	default:
	}
	release()
	rd2Await(t, producerDone, time.Second, "late drop completion")
	if ch.forensicSeq != final.Seq || ch.forensicDrops.Load() != final.Value ||
		rd2ReadState(t, ch.forensicState) != final {
		t.Fatal("late completion changed the frozen watermark")
	}
}

func TestRD3_LIFE_B_FinalPersistWithProducersJoined(t *testing.T) {
	ch := rd2ActiveChannel(t, t.TempDir(), 236)
	ch.dropForensic()
	rd2StopChannel(t, ch)
	final := rd2ReadState(t, ch.forensicState)
	if !final.CleanShutdown || final.Value != 1 || ch.ownerExitResult != ExitCleanStop ||
		ch.currentSubsystemState() != SubsystemStopped {
		t.Fatalf("final snapshot=%+v, exit=%s, state=%s", final, ch.ownerExitResult, ch.currentSubsystemState())
	}
}

func TestRD3_LIFE_C_ConcurrentReportProducersAndShutdown(t *testing.T) {
	ch := rd2ActiveChannel(t, t.TempDir(), 237)
	cancel, done := rdRunChannel(t, ch)
	defer cancel()
	const workers, reports = 8, 30
	var producers sync.WaitGroup
	ready, start := make(chan struct{}, workers), make(chan struct{})
	results := make(chan forensicForensicCallStatus, workers*reports)
	for node := 1; node <= workers; node++ {
		producers.Add(1)
		go func() {
			defer producers.Done()
			for i := 0; i < reports; i++ {
				ch.observeForensicWindow(testBase, node)
				results <- ch.enqueueForensic(ForensicReport{NodeID: node, Start: testBase, End: testBase.Add(windowSize)})
				if i == 0 {
					ready <- struct{}{}
					<-start
				}
			}
		}()
	}
	for i := 0; i < workers; i++ {
		<-ready
	}
	close(start)
	cancel()
	producers.Wait()
	close(results)
	rd2Await(t, done, 2500*time.Millisecond, "concurrent channel exit")
	generated := 0
	for result := range results {
		switch result {
		case ForensicAccepted:
			generated++
		case ForensicStopping:
		default:
			t.Fatalf("unexpected report admission result %v", result)
		}
	}
	final := rd2ReadState(t, ch.forensicState)
	if generated < workers || !reconcileSet(generated, 0, ch.forensicQueue.len(), int(final.Value)) {
		t.Fatalf("expired shard reconciliation: generated=%d queue=%d final=%+v",
			generated, ch.forensicQueue.len(), final)
	}
	end := ch.currentSubsystemState()
	if end != SubsystemStopped && end != SubsystemStoppedUnclean {
		t.Fatalf("shutdown ended in %s", end)
	}
	for _, want := range []SubsystemState{SubsystemActive, SubsystemDraining, SubsystemPersisting, end} {
		select {
		case got := <-ch.stateLog:
			if got != "state="+string(want) {
				t.Fatalf("lifecycle regression: got %q, want %s", got, want)
			}
		default:
			t.Fatalf("missing lifecycle state %s", want)
		}
	}
	if len(ch.stateLog) != 0 || final.CleanShutdown != (end == SubsystemStopped) {
		t.Fatalf("unexpected terminal transition: state=%s, snapshot=%+v", end, final)
	}
}
