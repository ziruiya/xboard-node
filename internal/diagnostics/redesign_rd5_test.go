package diagnostics

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

const rd5Lineage = `{"value":17,"seq":8,"clean_shutdown":true,"counter_base_unverified":false}`

func rd5ResidualMarker(t *testing.T, dir string) (statePath, marker string) {
	t.Helper()
	statePath = filepath.Join(dir, "diag-forensic-dropped-238")
	marker = filepath.Join(dir, FirstInitMarkerName)
	rd2Write(t, statePath, rd5Lineage)
	rd2Write(t, marker, "authorization")
	for _, path := range []string{marker + ".consumed", marker + ".spent"} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	return statePath, marker
}

func TestRD5_PERS_G_AtomicVoidSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	statePath, marker := rd5ResidualMarker(t, dir)

	first := rd2NewChannel(t, dir, 238)
	startupState := first.currentSubsystemState()
	rd2StopChannel(t, first)
	if startupState != SubsystemDegradedDisabled {
		t.Fatalf("startup with both conflicts reached %s", startupState)
	}
	if raw, err := os.ReadFile(statePath); err != nil || string(raw) != rd5Lineage {
		t.Fatalf("existing lineage changed: content=%q, error=%v", raw, err)
	}
	if raw, err := os.ReadFile(marker); err != nil || string(raw) != "VOID" {
		t.Fatalf("live marker after replacement: content=%q, error=%v", raw, err)
	}
	rd3PathAbsent(t, marker+".voidtmp")

	for _, path := range []string{statePath, marker + ".consumed", marker + ".spent"} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		rd3PathAbsent(t, path)
	}
	restart := rd2NewChannel(t, dir, 238)
	assertUnauthorized := func(stage string) {
		t.Helper()
		if restart.InitializeBrandNewLineage() || restart.admitsForensic() ||
			!restart.forensicPersistenceDegraded.Load() {
			t.Fatalf("%s authorized a new lineage in state %s", stage, restart.currentSubsystemState())
		}
		rd3PathAbsent(t, statePath)
		rd3PathAbsent(t, marker+".consumed")
		rd3PathAbsent(t, marker+".spent")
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

func TestRD5_PERS_H_VoidTempOpenFailurePreservesLiveMarker(t *testing.T) {
	dir := t.TempDir()
	_, marker := rd5ResidualMarker(t, dir)
	if err := os.Mkdir(marker+".voidtmp", 0700); err != nil {
		t.Fatal(err)
	}

	ch := rd2NewChannel(t, dir, 238)
	rd2CleanupChannel(t, ch)
	if got := ch.currentSubsystemState(); got != SubsystemDegradedDisabled {
		t.Fatalf("startup with all three paths blocked reached %s", got)
	}
	if raw, err := os.ReadFile(marker); err != nil || string(raw) != "authorization" {
		t.Fatalf("live marker changed: content=%q, error=%v", raw, err)
	}
}

func TestRD5_PERS_I_SpentMarkerDurability(t *testing.T) {
	t.Run("I-1 existing regular file", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), FirstInitMarkerName)
		rd2Write(t, marker, "authorization")
		rd2Write(t, marker+".spent", "existing tombstone")
		if err := writeFirstInitMarkerSpent(marker); err != nil {
			t.Fatal(err)
		}
		if firstInitMarkerAuthorizes(marker) {
			t.Fatal("a live marker with a spent record authorized initialization")
		}
	})
	t.Run("I-2 directory at spent path", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), FirstInitMarkerName)
		if err := os.Mkdir(marker+".spent", 0700); err != nil {
			t.Fatal(err)
		}
		if err := writeFirstInitMarkerSpent(marker); err == nil {
			t.Fatal("a directory was accepted as a spent record")
		}
	})
	t.Run("I-3 create and confirm", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), FirstInitMarkerName)
		rd3PathAbsent(t, marker+".spent")
		if err := writeFirstInitMarkerSpent(marker); err != nil {
			t.Fatal(err)
		}
		if raw, err := os.ReadFile(marker + ".spent"); err != nil || len(raw) == 0 {
			t.Fatalf("missing nonempty spent record: content=%q, error=%v", raw, err)
		}
		if err := writeFirstInitMarkerSpent(marker); err != nil {
			t.Fatalf("confirming the newly created spent record: %v", err)
		}
	})
}
