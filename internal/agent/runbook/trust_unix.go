//go:build !windows

package runbook

import (
	"os"
	"syscall"
)

// RootOwned is the real check: owned by root, not group/world writable.
var RootOwned Trust = TrustUID(0)

func ownerUID(fi os.FileInfo) (uint32, bool) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Uid, true
	}
	return 0, false
}

// claimFile does nothing here: a file root writes is root's.
func claimFile(string) {}
