package runbook

import (
	"errors"
	"os"
)

// Trust decides whether a folder or file may be believed: owned by the
// trusted user and not writable by group or others. The returned error text
// finishes a sentence that starts with the file's role, e.g.
// "command is group-writable".
type Trust func(path string, fi os.FileInfo) error

// TrustUID trusts files owned by uid (0 on a real server) that group and
// others cannot write. Tests pass their own uid so they do not need root.
func TrustUID(uid uint32) Trust {
	return func(_ string, fi os.FileInfo) error {
		owner, ok := ownerUID(fi)
		if !ok {
			return errors.New("owner cannot be read on this platform")
		}
		if owner != uid {
			return errors.New("is not owned by root")
		}
		m := fi.Mode().Perm()
		if m&0o020 != 0 {
			return errors.New("is group-writable")
		}
		if m&0o002 != 0 {
			return errors.New("is world-writable")
		}
		return nil
	}
}
