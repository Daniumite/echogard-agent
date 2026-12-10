//go:build !windows

package tripwire

import (
	"os"
	"syscall"
)

type devIno struct{ dev, ino uint64 }

// fileIdentity tells a rotated file (new inode) from the one being followed.
func fileIdentity(fi os.FileInfo) any {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return devIno{uint64(st.Dev), uint64(st.Ino)}
	}
	return nil
}
