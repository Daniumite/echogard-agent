//go:build windows

package runbook

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/windows"
)

func systemRoot() string {
	if r := os.Getenv("SystemRoot"); r != "" {
		return r
	}
	return `C:\Windows`
}

// execEnv is the environment of every action: only the system folders
// PowerShell and COM need, PATH limited to System32.
func execEnv() []string {
	root := systemRoot()
	get := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	sys := filepath.Join(root, "System32")
	pf := get("ProgramFiles", `C:\Program Files`)
	return []string{
		"SystemRoot=" + root, "windir=" + root, "SystemDrive=" + get("SystemDrive", "C:"),
		"ProgramData=" + get("ProgramData", `C:\ProgramData`), "ProgramFiles=" + pf,
		"ProgramFiles(x86)=" + get("ProgramFiles(x86)", `C:\Program Files (x86)`),
		"CommonProgramFiles=" + get("CommonProgramFiles", `C:\Program Files\Common Files`),
		"ComSpec=" + filepath.Join(sys, "cmd.exe"),
		"TEMP=" + filepath.Join(root, "Temp"), "TMP=" + filepath.Join(root, "Temp"),
		"PATH=" + sys + ";" + filepath.Join(sys, "WindowsPowerShell", "v1.0"),
		"PATHEXT=.COM;.EXE",
		"PSModulePath=" + filepath.Join(sys, "WindowsPowerShell", "v1.0", "Modules") + ";" + filepath.Join(pf, "WindowsPowerShell", "Modules"),
	}
}

func execDir() string { return filepath.Join(systemRoot(), "System32") }

// powerShell is Windows PowerShell 5.1, present on every supported Windows.
func powerShell() string {
	return filepath.Join(systemRoot(), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
}

// commandLine runs a .ps1 through powershell.exe -File (no profile, no
// prompts; the machine's execution policy still applies) and an .exe as is.
func commandLine(command string, args []string) (string, []string) {
	if strings.EqualFold(filepath.Ext(command), ".ps1") {
		return powerShell(), append([]string{"-NoLogo", "-NoProfile", "-NonInteractive", "-File", command}, args...)
	}
	return command, args
}

// executable: Windows has no execute bit; checkCommandPath already allowed
// only .exe and .ps1.
func executable(os.FileInfo) bool { return true }

// checkCommandPath accepts a clean absolute path on a local drive to an
// .exe or .ps1 file. Batch files are refused: cmd.exe parses their
// arguments again, so a value could become a second command.
func checkCommandPath(c string) error {
	switch {
	case c == "":
		return errors.New("command is missing")
	case len(c) > 512 || strings.ContainsRune(c, 0) || hasControl(c) || strings.ContainsAny(c, `"<>|?*/`):
		return errors.New("command is not a usable path")
	case strings.HasPrefix(c, `\\`):
		return errors.New(`command must be on a local drive (no \\server or \\?\ paths)`)
	case len(c) < 4 || c[1] != ':' || c[2] != '\\' || !isLetter(c[0]):
		return errors.New(`command must be an absolute path like C:\Scripts\fix.ps1`)
	case strings.Contains(c[2:], ":"):
		return errors.New("command is not a usable path")
	case filepath.Clean(c) != c:
		return errors.New(`command must be a clean absolute path (no .., \\ or trailing \)`)
	}
	switch strings.ToLower(filepath.Ext(c)) {
	case ".exe", ".ps1":
		return nil
	case ".bat", ".cmd":
		return errors.New("command must be a .exe or .ps1 file (.bat and .cmd are not allowed: cmd.exe would read the arguments again)")
	}
	return errors.New("command must be a .exe or .ps1 file")
}

func isLetter(b byte) bool { return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' }

// prepare runs the command without a window and, once it started, puts it
// in a job object so a timeout ends it and everything it started. A child
// started in the instant before it joins the job is not covered.
func prepare(cmd *exec.Cmd) (attach func() (release func())) {
	var job atomic.Uintptr
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_NO_WINDOW}
	cmd.Cancel = func() error {
		if j := windows.Handle(job.Load()); j != 0 {
			windows.TerminateJobObject(j, 1)
		}
		if cmd.Process == nil {
			return nil
		}
		return cmd.Process.Kill()
	}
	return func() func() {
		j, err := windows.CreateJobObject(nil, nil)
		if err != nil {
			return func() {}
		}
		p, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
		if err == nil {
			if windows.AssignProcessToJobObject(j, p) == nil {
				job.Store(uintptr(j))
			}
			windows.CloseHandle(p)
		}
		if job.Load() == 0 {
			windows.CloseHandle(j)
			return func() {}
		}
		return func() {
			job.Store(0)
			windows.CloseHandle(j)
		}
	}
}
