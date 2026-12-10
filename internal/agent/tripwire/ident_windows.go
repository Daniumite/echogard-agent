//go:build windows

package tripwire

import "os"

// fileIdentity on Windows relies on size checks only (truncation is
// detected; rename-based rotation is detected when the new file is smaller).
func fileIdentity(fi os.FileInfo) any { return nil }
