//go:build windows

package diagnostics

import "os"

// lockForensicStateFile is a no-op on Windows: ownership there rests
// on the in-process registry alone, as it did before the flock was
// introduced on unix platforms.
func lockForensicStateFile(statePath string) (*os.File, error) {
	return nil, nil
}
