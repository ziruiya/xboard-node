//go:build !windows

package diagnostics

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// lockForensicStateFile takes an exclusive, non-blocking OS flock on a
// lock sibling of the forensic state file and returns the open file:
// the lock is held until the file is closed. It fails when another
// process already holds the lock.
func lockForensicStateFile(statePath string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(statePath+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}
