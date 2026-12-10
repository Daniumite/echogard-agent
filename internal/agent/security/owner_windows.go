//go:build windows

package security

import "os"

func owner(fi os.FileInfo) (uid, gid uint32) { return 0, 0 }
