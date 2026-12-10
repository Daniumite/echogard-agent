package runbook

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// Version-2 requests install a new action (docs/m5-runbooks-api.md section 7).

// Limits on an install request.
const (
	// MaxInstallRequestBytes bounds a version-2 request: a 16 KB script
	// escaped in JSON plus the action fields.
	MaxInstallRequestBytes = 40 << 10
	// OpInstall is the only version-2 operation.
	OpInstall = "install"
)

// DefaultScriptsDir is where installed scripts go on Linux.
const DefaultScriptsDir = "/usr/local/sbin/echogard"

// InstallSupported reports whether this agent can install actions: Linux,
// and Windows (PowerShell scripts in C:\Program Files\EchoGard\actions,
// next to the starter ones install.ps1 writes).
func InstallSupported() bool { return runtime.GOOS == "linux" || runtime.GOOS == "windows" }

// scriptsDirFor is where this agent puts installed scripts.
func scriptsDirFor(configured string) string {
	if configured != "" {
		return configured
	}
	if runtime.GOOS == "windows" {
		pf := os.Getenv("ProgramFiles")
		if pf == "" {
			pf = `C:\Program Files`
		}
		return filepath.Join(pf, "EchoGard", "actions")
	}
	return DefaultScriptsDir
}

// installRequest is a signed version-2 request.
type installRequest struct {
	V         int                 `json:"v"`
	Op        string              `json:"op"`
	ServerID  string              `json:"server_id"`
	Nonce     string              `json:"nonce"`
	IssuedAt  int64               `json:"issued_at"`
	ExpiresAt int64               `json:"expires_at"`
	Key       string              `json:"key"`
	Install   payload.InstallSpec `json:"install"`
}

// CheckScript validates an install request's script for this system.
func CheckScript(s string) error { return CheckScriptFor(s, runtime.GOOS == "windows") }

// CheckScriptFor validates a script for Linux (it starts with #!) or for
// Windows (a PowerShell script, saved as NAME.ps1).
func CheckScriptFor(s string, windows bool) error {
	switch {
	case len(s) == 0 || len(s) > payload.MaxInstallScript:
		return errors.New("script must be 1-16384 bytes")
	case !windows && !strings.HasPrefix(s, "#!"):
		return errors.New("script must start with #! (for example #!/bin/sh)")
	case !utf8.ValidString(s) || strings.ContainsRune(s, 0):
		return errors.New("script must be text")
	}
	return nil
}

// InstallFiles returns the action file and the action it describes for
// spec, with its command in scriptsDir. It validates everything exactly
// like a file in actions.d.
func InstallFiles(spec payload.InstallSpec, scriptsDir string) ([]byte, Action, error) {
	return installFiles(spec, scriptsDir, runtime.GOOS == "windows")
}

// CheckInstall is the hub's check of an install request for a Linux or a
// Windows server; the agent checks again with its own paths.
func CheckInstall(spec payload.InstallSpec, windows bool) error {
	_, _, err := installFiles(spec, DefaultScriptsDir, windows)
	return err
}

func installFiles(spec payload.InstallSpec, scriptsDir string, windows bool) ([]byte, Action, error) {
	if err := CheckScriptFor(spec.Script, windows); err != nil {
		return nil, Action{}, err
	}
	if !nameRE.MatchString(spec.Name) {
		return nil, Action{}, errors.New("name must match [a-z0-9][a-z0-9-]{0,39}")
	}
	command := filepath.Join(scriptsDir, spec.Name)
	if windows {
		command += ".ps1"
	}
	if runtime.GOOS != "windows" {
		command = filepath.ToSlash(command)
	}
	y := yamlAction{Name: spec.Name, Title: spec.Title, Description: spec.Description, Mode: spec.Mode,
		Command: command}
	t := spec.Timeout
	if t == 0 {
		t = DefaultTimeout
	}
	y.Timeout = &t
	for _, a := range spec.Args {
		y.Args = append(y.Args, yamlArg{Name: a.Name, Values: a.Values})
	}
	data, err := yaml.Marshal(y)
	if err != nil {
		return nil, Action{}, err
	}
	data = append([]byte("# Installed by EchoGard after approval on a paired iPhone.\n"), data...)
	a, err := ParseAction(spec.Name+".yml", data)
	if err != nil {
		return nil, Action{}, err
	}
	return data, a, nil
}

// install writes spec's script and action file. The caller verified the
// signed request; this runs as root in the runner.
func (e *Engine) install(spec payload.InstallSpec) payload.RunResult {
	if !InstallSupported() {
		return reject(payload.ReasonNoInstall)
	}
	scripts := scriptsDirFor(e.ScriptsDir)
	yml, a, err := InstallFiles(spec, scripts)
	if err != nil {
		return reject(payload.ReasonBadAction + ": " + truncRunes(err.Error(), 120))
	}
	actionFile := filepath.Join(e.Dir, ActionsDir, a.Name+".yml")
	if !spec.Replace {
		for _, p := range []string{actionFile, a.Command} {
			if _, err := os.Lstat(p); err == nil {
				return reject(payload.ReasonExists)
			}
		}
	}
	if err := os.MkdirAll(scripts, 0o755); err != nil {
		return failed("scripts folder: " + shortErr(err))
	}
	// The script first: an action file never points at a missing script.
	if err := writeAtomic(a.Command, []byte(spec.Script), 0o755); err != nil {
		return failed("script: " + shortErr(err))
	}
	if err := writeAtomic(actionFile, yml, 0o644); err != nil {
		return failed("action file: " + shortErr(err))
	}
	return payload.RunResult{Status: payload.RunOK, Output: fmt.Sprintf("Installed %s (%s).\n", a.Name, a.Title)}
}

func failed(reason string) payload.RunResult {
	return payload.RunResult{Status: payload.RunFailed, ExitCode: -1, Reason: truncRunes(reason, 150)}
}

// writeAtomic writes data to a temporary file next to path and renames it
// into place, so a reader never sees half a file.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}
