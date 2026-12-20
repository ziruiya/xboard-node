package log3

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// FP-N-30: legacy browse offsets (.browseoff-*.json) migrate to the
// neutral name (.off-*.json) on load without losing entries.
func TestBrowseOffsetsLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	hour := int64(1700000000)
	legacy := legacyBrowseOffsetsPath(dir, hour)
	if err := os.WriteFile(legacy, []byte(`{"k":[3,9]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got := loadBrowseOffsets(dir, hour)
	if got["k"] != [2]int{3, 9} {
		t.Fatalf("offsets = %v", got)
	}
	if _, err := os.Stat(browseOffsetsPath(dir, hour)); err != nil {
		t.Fatalf("new offsets file not created by migration: %v", err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("legacy offsets file still exists: %v", err)
	}
}

// FP-N-30: legacy browse exporter state (.browse-state.json) is
// picked up under the neutral name (.state.json).
func TestBrowseStateLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	hour := time.Now().Unix()
	st := &browseState{Version: browseStateVersion, StartedAt: 42, Exported: map[string]string{strconv.FormatInt(hour, 10): "fp"}, Disputed: map[string]string{}}
	legacyPath := filepath.Join(dir, legacyBrowseStateFile)
	if err := st.save(legacyPath); err != nil {
		t.Fatal(err)
	}
	loaded := loadBrowseState(filepath.Join(dir, browseStateFile), time.Now())
	if loaded.StartedAt != 42 || loaded.Exported[strconv.FormatInt(hour, 10)] != "fp" {
		t.Fatalf("migrated state = %+v", loaded)
	}
	if _, err := os.Stat(filepath.Join(dir, browseStateFile)); err != nil {
		t.Fatalf("new state file missing after migration: %v", err)
	}
}

// FP-N-30: the spill log uses the neutral name.
func TestFoldedSpillNeutralName(t *testing.T) {
	if got := foldedLogName(groupKey{spill: true}); got != ".spill.log" {
		t.Fatalf("spill name = %q", got)
	}
}
