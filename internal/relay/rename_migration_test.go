package relay

import (
	"os"
	"path/filepath"
	"testing"
)

// FP-N-30: a legacy relay-state.json is migrated to state.json on
// load and its contents survive.
func TestRelayStateLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, legacyStateFile)
	if err := os.WriteFile(legacy, []byte(`{"next_seq":{"a":7},"banked":{},"reported":{},"pending":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Manager{stateDir: dir}
	m.loadState()
	if m.state == nil || m.state.NextSeq["a"] != 7 {
		t.Fatalf("state = %+v", m.state)
	}
	if _, err := os.Stat(filepath.Join(dir, stateFileName)); err != nil {
		t.Fatalf("new state file missing after migration: %v", err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("legacy state file still exists: %v", err)
	}
}
