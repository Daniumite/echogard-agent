//go:build windows

package security

import (
	"os"
	"path/filepath"
)

// commandEnv is the environment of every command: only the system folders
// PowerShell and COM need, PATH limited to System32.
func commandEnv() []string {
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
		"PSModulePath=" + filepath.Join(sys, "WindowsPowerShell", "v1.0", "Modules") + ";" + filepath.Join(pf, "WindowsPowerShell", "Modules"),
	}
}
