//go:build !windows

package security

// commandEnv is the environment of every command: English output, a fixed
// PATH, no home.
func commandEnv() []string {
	return []string{"LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/nonexistent"}
}
