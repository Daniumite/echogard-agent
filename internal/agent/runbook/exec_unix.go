//go:build !windows

package runbook

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// ExecPath is the PATH given to every action.
const ExecPath = "/usr/sbin:/usr/bin:/sbin:/bin"

func execEnv() []string { return []string{"PATH=" + ExecPath, "LANG=C"} }

func execDir() string { return "/" }

func commandLine(command string, args []string) (string, []string) { return command, args }

func executable(fi os.FileInfo) bool { return fi.Mode().Perm()&0o111 != 0 }

func checkCommandPath(c string) error {
	switch {
	case c == "":
		return errors.New("command is missing")
	case !strings.HasPrefix(c, "/"):
		return errors.New("command must be an absolute path")
	case len(c) > 512 || strings.ContainsRune(c, 0) || hasControl(c):
		return errors.New("command is not a usable path")
	case filepath.Clean(c) != c || c == "/":
		return errors.New("command must be a clean absolute path (no .., //, or trailing /)")
	}
	return nil
}

// prepare puts the command in its own process group and makes a timeout
// kill the whole group, not only the first process.
func prepare(cmd *exec.Cmd) (attach func() (release func())) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	return func() func() { return func() {} }
}
