package log3

import (
	"os"
	"path/filepath"
)

// migrateLegacyStateFile renames a pre-rename state file to its
// neutral name when only the legacy file exists, so no durable
// state is lost across the rename (FP-N-30).
func migrateLegacyStateFile(dir, newName, legacyName string) {
	if newName == legacyName {
		return
	}
	newPath := filepath.Join(dir, newName)
	if _, err := os.Stat(newPath); err == nil {
		return
	}
	legacyPath := filepath.Join(dir, legacyName)
	if _, err := os.Stat(legacyPath); err != nil {
		return
	}
	_ = os.Rename(legacyPath, newPath)
}
