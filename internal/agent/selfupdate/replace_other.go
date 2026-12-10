//go:build !windows

package selfupdate

import "os"

// replaceBinary puts staged in place of bin. On Unix a running binary can be
// replaced by rename.
func replaceBinary(staged, bin string) error { return os.Rename(staged, bin) }

// stagedPath is where the new binary is downloaded before it is checked.
func stagedPath(bin string) string { return bin + ".new" }

// cleanupReplaced removes what an earlier replaceBinary left behind.
func cleanupReplaced(bin string) {}
