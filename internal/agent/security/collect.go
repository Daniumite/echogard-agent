package security

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// CommandTimeout bounds every command.
const CommandTimeout = 60 * time.Second

// maxOutput caps how much of a command's output is read.
const maxOutput = 32 << 20

// Absolute paths of the commands. Nothing is looked up through PATH.
const (
	dpkgQuery = "/usr/bin/dpkg-query"
	aptBin    = "/usr/bin/apt"
	rpmBin    = "/usr/bin/rpm"
	dnfBin    = "/usr/bin/dnf"
	// apkDB is Alpine's installed-package database (read, not run).
	apkDB = "/lib/apk/db/installed"
)

// Files read.
const (
	osReleasePath   = "/etc/os-release"
	rebootRequired  = "/var/run/reboot-required"
	rebootPkgs      = "/var/run/reboot-required.pkgs"
	runningKernelOS = "/proc/sys/kernel/osrelease"
)

// Exec runs one command (absolute path, no shell) and returns its stdout.
// A non-zero exit is an *exec.ExitError (or any error with ExitCode()).
type Exec func(ctx context.Context, path string, args ...string) ([]byte, error)

// RunCommand is the real Exec: LANG=C, a minimal PATH, a timeout, and an
// output cap. Relative paths are refused.
func RunCommand(ctx context.Context, path string, args ...string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("refusing relative command path %q", path)
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, CommandTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = commandEnv()
	var out, errb bytes.Buffer
	cmd.Stdout = &limitWriter{w: &out, n: maxOutput}
	cmd.Stderr = &limitWriter{w: &errb, n: 4096}
	err := cmd.Run()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return out.Bytes(), errors.New("timed out")
		}
		if msg := firstLine(errb.String()); msg != "" {
			return out.Bytes(), &cmdError{err: err, msg: msg}
		}
	}
	return out.Bytes(), err
}

type cmdError struct {
	err error
	msg string
}

func (e *cmdError) Error() string { return e.msg }
func (e *cmdError) Unwrap() error { return e.err }

type limitWriter struct {
	w *bytes.Buffer
	n int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if room := l.n - l.w.Len(); room > 0 {
		l.w.Write(p[:min(len(p), room)])
	}
	return len(p), nil // swallow the rest so the command never blocks
}

func firstLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "WARNING:") {
			return l
		}
	}
	return ""
}

func exitCode(err error) int {
	var ee interface{ ExitCode() int }
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// Collector reads the security state of this machine. It keeps the last
// good package and update lists: a failed command sets Error and the old
// lists are reported again.
type Collector struct {
	Exec     Exec
	ReadFile func(string) ([]byte, error)
	Exists   func(string) bool
	Now      func() time.Time
	// OS is runtime.GOOS (replaceable for tests).
	OS string

	pkgs      []payload.Package
	updates   []payload.Update
	checkedAt int64
}

// NewCollector returns a collector that uses the real system.
func NewCollector() *Collector {
	return &Collector{Exec: RunCommand, ReadFile: os.ReadFile, Exists: func(p string) bool { _, err := os.Stat(p); return err == nil }, Now: time.Now, OS: runtime.GOOS}
}

func (c *Collector) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Collect gathers the report. The returned packages are the full inventory
// (the caller decides whether to send them); the report itself carries only
// the hash.
func (c *Collector) Collect(ctx context.Context) (payload.Security, []payload.Package) {
	sec := payload.Security{TS: c.now().Unix()}
	var errs []string
	if b, err := c.ReadFile(osReleasePath); err == nil {
		sec.Ecosystem = ParseOSRelease(string(b))
	}
	switch {
	case c.OS == "windows":
		c.collectWindows(ctx, &sec, &errs)
	case c.Exists(dpkgQuery):
		c.collectDeb(ctx, &sec, &errs)
	case c.Exists(rpmBin):
		c.collectRPM(ctx, &sec, &errs)
	case c.Exists(apkDB):
		if b, err := c.ReadFile(apkDB); err != nil {
			errs = append(errs, "apk: "+err.Error())
		} else if p := ParseApkInstalled(string(b)); len(p) > 0 {
			c.pkgs = capPackages(p)
		}
	default:
		errs = append(errs, "no dpkg, rpm or apk found")
	}
	sec.Packages = nil
	sec.PackagesHash = payload.PackagesHash(c.pkgs)
	sec.Updates = append([]payload.Update{}, c.updates...)
	sec.UpdatesChecked = c.checkedAt
	if len(errs) > 0 {
		sec.Error = clip(strings.Join(errs, "; "), payload.MaxSecurityError)
	}
	return sec, c.pkgs
}

func (c *Collector) collectDeb(ctx context.Context, sec *payload.Security, errs *[]string) {
	out, err := c.Exec(ctx, dpkgQuery, "-W", "-f", "${source:Package}\t${source:Version}\n")
	if err != nil {
		*errs = append(*errs, "dpkg-query: "+err.Error())
	} else if p := ParseDpkgSources(string(out)); len(p) > 0 {
		c.pkgs = capPackages(p)
	}
	out, err = c.Exec(ctx, aptBin, "list", "--upgradable")
	if err != nil {
		*errs = append(*errs, "apt: "+err.Error())
	} else {
		c.updates, c.checkedAt = ParseAptUpgradable(string(out)), c.now().Unix()
	}
	if c.Exists(rebootRequired) {
		sec.RebootRequired = true
		if b, err := c.ReadFile(rebootPkgs); err == nil {
			sec.RebootReason = ParseRebootPkgs(string(b))
		}
	}
}

func (c *Collector) collectRPM(ctx context.Context, sec *payload.Security, errs *[]string) {
	out, err := c.Exec(ctx, rpmBin, "-qa", "--qf", `%{SOURCERPM}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n`)
	if err != nil {
		*errs = append(*errs, "rpm: "+err.Error())
	} else if p := ParseRPMSources(string(out)); len(p) > 0 {
		c.pkgs = capPackages(p)
	}
	if c.Exists(dnfBin) {
		// check-update exits with 100 when updates exist
		out, err := c.Exec(ctx, dnfBin, "-q", "--cacheonly", "check-update")
		if err != nil && exitCode(err) != 100 {
			*errs = append(*errs, "dnf: "+err.Error())
		} else {
			ups := ParseDnfCheckUpdate(string(out))
			if sout, serr := c.Exec(ctx, dnfBin, "-q", "--cacheonly", "updateinfo", "list", "--security"); serr == nil {
				ups = MergeDnfSecurity(ups, ParseDnfSecurityList(string(sout)))
			} else {
				*errs = append(*errs, "dnf updateinfo: "+serr.Error())
			}
			c.updates, c.checkedAt = ups, c.now().Unix()
		}
	}
	if run, err := c.ReadFile(runningKernelOS); err == nil {
		for _, pkg := range []string{"kernel-core", "kernel"} {
			kout, kerr := c.Exec(ctx, rpmBin, "-q", pkg, "--qf", `%{VERSION}-%{RELEASE}.%{ARCH}\n`)
			if kerr != nil || strings.TrimSpace(string(kout)) == "" {
				continue
			}
			sec.RebootRequired, sec.RebootReason = KernelReboot(string(kout), string(run))
			break
		}
	}
}

func capPackages(p []payload.Package) []payload.Package {
	if len(p) > payload.MaxPackages {
		p = p[:payload.MaxPackages]
	}
	return p
}
