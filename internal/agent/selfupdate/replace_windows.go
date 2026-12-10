//go:build windows

package selfupdate

import (
	"fmt"
	"os"
	"strings"
)

// stagedPath is where the new binary is downloaded before it is checked; it
// keeps the .exe extension so Windows runs it for the version check.
func stagedPath(bin string) string { return strings.TrimSuffix(bin, ".exe") + ".new.exe" }

// replaceBinary puts staged in place of bin. Windows refuses to overwrite a
// running .exe but lets it be renamed, so the old one moves to bin.old (its
// process keeps running until the service restarts) and staged takes its name.
func replaceBinary(staged, bin string) error {
	old := bin + ".old"
	os.Remove(old) // left by an earlier update; fails harmlessly while still in use
	if err := os.Rename(bin, old); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("selfupdate: move the running agent aside: %w", err)
	}
	if err := os.Rename(staged, bin); err != nil {
		os.Rename(old, bin) // put the old one back
		return err
	}
	return nil
}

// cleanupReplaced removes the bin.old an earlier update left, once nothing runs it.
func cleanupReplaced(bin string) { os.Remove(bin + ".old") }
