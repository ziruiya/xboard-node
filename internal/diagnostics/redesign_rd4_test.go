package diagnostics

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRD01_FirstInitRenameFailureCannotReauthorizeAfterRestart(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, FirstInitMarkerName)
	rd2Write(t, marker, "authorization")

	rename := func(old, new string) error {
		if old == marker && new == marker+".consumed" {
			return errors.New("injected marker rename failure")
		}
		return os.Rename(old, new)
	}
	firstInitMarkerRenameHook.Store(&rename)
	defer firstInitMarkerRenameHook.Store(nil)
	first := rd2NewChannel(t, dir, 240)
	firstInitMarkerRenameHook.Store(nil)

	if first.currentSubsystemState() != SubsystemDegradedDisabled ||
		!first.forensicPersistenceDegraded.Load() {
		t.Fatalf("failed marker consumption state=%s, degraded=%v",
			first.currentSubsystemState(), first.forensicPersistenceDegraded.Load())
	}
	if raw, err := os.ReadFile(marker); err != nil || string(raw) != "authorization" {
		t.Fatalf("live marker after rename failure=%q, error=%v", raw, err)
	}
	if raw, err := os.ReadFile(marker + ".spent"); err != nil || len(raw) == 0 {
		t.Fatalf("missing durable spent marker: content=%q, error=%v", raw, err)
	}
	rd3PathAbsent(t, first.forensicState)
	rd2StopChannel(t, first)

	restart := rd2NewChannel(t, dir, 240)
	restart.AuthorizeFirstInitialization(marker)
	if restart.InitializeBrandNewLineage() || restart.admitsForensic() ||
		restart.firstLineageAuth || !restart.forensicPersistenceDegraded.Load() {
		t.Fatalf("restart reauthorized a zero-lineage initialization in state %s",
			restart.currentSubsystemState())
	}
	cancel, done := rdRunChannel(t, restart)
	t.Cleanup(func() {
		cancel()
		rd2Await(t, done, 2500*time.Millisecond, "spent-marker restart shutdown")
	})
	rdWaitFor(t, "spent-marker restart reaches DEGRADED_DISABLED", func() bool {
		return restart.currentSubsystemState() == SubsystemDegradedDisabled
	})
	rd3PathAbsent(t, restart.forensicState)
}

func TestRD4_PERS_E_ResidualMarkerCannotAuthorizeAfterRenameFailure(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "diag-forensic-dropped-238")
	marker := filepath.Join(dir, FirstInitMarkerName)
	conflict := marker + ".consumed"
	const lineage = `{"value":17,"seq":8,"clean_shutdown":true,"counter_base_unverified":false}`
	rd2Write(t, statePath, lineage)
	rd2Write(t, marker, "authorization")
	if err := os.Mkdir(conflict, 0700); err != nil {
		t.Fatal(err)
	}

	first := rd2NewChannel(t, dir, 238)
	startupState := first.currentSubsystemState()
	rd2StopChannel(t, first)
	if startupState != SubsystemDegradedDisabled {
		t.Fatalf("startup with a rename conflict reached %s", startupState)
	}
	if raw, err := os.ReadFile(statePath); err != nil || string(raw) != lineage {
		t.Fatalf("existing lineage changed: content=%q, error=%v", raw, err)
	}
	if raw, err := os.ReadFile(marker); err != nil || string(raw) != "authorization" {
		t.Fatalf("live marker after rename failure: content=%q, error=%v", raw, err)
	}
	if raw, err := os.ReadFile(marker + ".spent"); err != nil || len(raw) == 0 {
		t.Fatalf("missing persistent void record: content=%q, error=%v", raw, err)
	}

	for _, path := range []string{statePath, conflict} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	restart := rd2NewChannel(t, dir, 238)
	assertUnauthorized := func(stage string) {
		t.Helper()
		if restart.InitializeBrandNewLineage() || restart.admitsForensic() ||
			!restart.forensicPersistenceDegraded.Load() {
			t.Fatalf("%s authorized a new lineage in state %s", stage, restart.currentSubsystemState())
		}
		rd3PathAbsent(t, statePath)
	}
	assertUnauthorized("constructor")
	restart.AuthorizeFirstInitialization(marker)
	assertUnauthorized("explicit authorization")
	cancel, done := rdRunChannel(t, restart)
	t.Cleanup(func() {
		cancel()
		rd2Await(t, done, 2500*time.Millisecond, "unauthorized restart shutdown")
	})
	rdWaitFor(t, "restart reaches DEGRADED_DISABLED", func() bool {
		return restart.currentSubsystemState() == SubsystemDegradedDisabled
	})
	assertUnauthorized("Run startup")
}

func TestRD4_PERS_F_FirstInitializationMarkerGate(t *testing.T) {
	t.Run("fresh live marker", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, FirstInitMarkerName)
		rd2Write(t, marker, "")

		ch := rd2NewChannel(t, dir, 239)
		rd2CleanupChannel(t, ch)
		if got := ch.currentSubsystemState(); got != SubsystemActive {
			t.Fatalf("authorized startup state=%s", got)
		}
		if state := rd2ReadState(t, ch.forensicState); state != (forensicStateFile{Seq: 1}) {
			t.Fatalf("first dirty lineage=%+v", state)
		}
		rd3PathAbsent(t, marker)
		if raw, err := os.ReadFile(marker + ".spent"); err != nil || len(raw) == 0 {
			t.Fatalf("missing persistent spent marker: content=%q, error=%v", raw, err)
		}
		if raw, err := os.ReadFile(marker + ".consumed"); err != nil || len(raw) != 0 {
			t.Fatalf("consumed empty marker: content=%q, error=%v", raw, err)
		}
	})
	t.Run("spent marker", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, FirstInitMarkerName)
		rd2Write(t, marker, "authorization")
		rd2Write(t, marker+".spent", "preexisting void record")

		ch := rd2NewChannel(t, dir, 239)
		rd2CleanupChannel(t, ch)
		ch.AuthorizeFirstInitialization(marker)
		if ch.InitializeBrandNewLineage() || ch.admitsForensic() ||
			!ch.forensicPersistenceDegraded.Load() {
			t.Fatalf("spent marker authorized a lineage in state %s", ch.currentSubsystemState())
		}
		rd3PathAbsent(t, ch.forensicState)
		rd3PathAbsent(t, marker+".consumed")
	})
}
