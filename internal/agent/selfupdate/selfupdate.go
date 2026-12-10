// Package selfupdate installs a newer signed agent release and rolls it back
// if the new agent does not report. It runs as root from a systemd oneshot
// (monagent-update.service), apart from the unprivileged agent.
//
// It trusts only the release key compiled into the running binary: the hub
// says which version to install, but the manifest signature, the version
// order and the binary hash are all checked here.
package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Daniumite/echogard-agent/internal/release"
)

// Updater holds everything one update run needs. Func fields are replaceable in tests.
type Updater struct {
	HubURL   string // from config.json
	Token    string // agent token
	Version  string // version of the running binary
	OS, Arch string
	Key      ed25519.PublicKey

	Bin      string // installed binary, /usr/local/bin/monagent
	StateDir string // keeps the previous binary, /var/lib/monagent-update
	LastOK   string // written by the agent after each accepted report, /var/lib/monagent/last-ok

	HTTP       *http.Client
	Restart    func(ctx context.Context) error                       // systemctl restart monagent
	RunVersion func(ctx context.Context, bin string) (string, error) // "<bin> version"
	Now        func() time.Time
	Sleep      func(ctx context.Context, d time.Duration) error
	Wait       time.Duration // how long the new agent has to report (default 150 s)
	Logf       func(format string, args ...any)
}

// Result says what a run did.
type Result struct {
	From, To   string
	Updated    bool // the new version runs and reported
	RolledBack bool
}

// ErrNoKey means this build has no release key, so it never updates.
var ErrNoKey = errors.New("selfupdate: this build has no release key; it never updates itself")

func (u *Updater) defaults() {
	if u.HTTP == nil {
		u.HTTP = &http.Client{Timeout: 5 * time.Minute}
	}
	if u.Now == nil {
		u.Now = time.Now
	}
	if u.Sleep == nil {
		u.Sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	if u.Wait == 0 {
		u.Wait = 150 * time.Second
	}
	if u.Logf == nil {
		u.Logf = func(string, ...any) {}
	}
	if u.Restart == nil {
		u.Restart = func(ctx context.Context) error {
			out, err := exec.CommandContext(ctx, "systemctl", "restart", "monagent").CombinedOutput()
			if err != nil {
				return fmt.Errorf("systemctl restart monagent: %v: %s", err, strings.TrimSpace(string(out)))
			}
			return nil
		}
	}
	if u.RunVersion == nil {
		u.RunVersion = func(ctx context.Context, bin string) (string, error) {
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, bin, "version").Output()
			return strings.TrimSpace(string(out)), err
		}
	}
}

func (u *Updater) api(path string) string { return strings.TrimRight(u.HubURL, "/") + path }

// Run asks the hub, and installs the offered release when it verifies.
func (u *Updater) Run(ctx context.Context) (Result, error) {
	u.defaults()
	cleanupReplaced(u.Bin)
	res := Result{From: u.Version}
	if len(u.Key) != ed25519.PublicKeySize {
		return res, ErrNoKey
	}
	if !release.Valid(u.Version) {
		return res, fmt.Errorf("selfupdate: running version %q is not a release; it never updates itself", u.Version)
	}
	offered, err := u.ask(ctx)
	if err != nil || offered == "" {
		return res, err
	}
	res.To = offered
	if !release.Newer(offered, u.Version) {
		return res, fmt.Errorf("selfupdate: hub offered %s, not newer than %s", offered, u.Version)
	}
	m, err := u.manifest(ctx)
	if err != nil {
		return res, u.fail(ctx, res, err)
	}
	if m.Version != offered {
		return res, u.fail(ctx, res, fmt.Errorf("selfupdate: signed release is %s, hub offered %s", m.Version, offered))
	}
	name := release.AgentFile(u.OS, u.Arch)
	f, ok := m.Files[name]
	if !ok {
		return res, u.fail(ctx, res, fmt.Errorf("selfupdate: release %s has no %s", m.Version, name))
	}
	staged := stagedPath(u.Bin)
	defer os.Remove(staged)
	if err := u.download(ctx, name, f, staged); err != nil {
		return res, u.fail(ctx, res, err)
	}
	if got, err := u.RunVersion(ctx, staged); err != nil || got != "monagent "+m.Version {
		return res, u.fail(ctx, res, fmt.Errorf("selfupdate: new binary did not start (%q, %v)", got, err))
	}
	prev := filepath.Join(u.StateDir, "monagent.prev")
	if err := copyFile(u.Bin, prev, 0o755); err != nil {
		return res, u.fail(ctx, res, fmt.Errorf("selfupdate: keep previous binary: %w", err))
	}
	start := u.Now()
	if err := replaceBinary(staged, u.Bin); err != nil {
		return res, u.fail(ctx, res, err)
	}
	u.Logf("installed monagent %s (was %s); restarting", m.Version, u.Version)
	if err := u.Restart(ctx); err != nil {
		u.Logf("restart failed: %v; rolling back", err)
		return u.rollback(ctx, res, prev, err)
	}
	if err := u.waitReport(ctx, m.Version, start); err != nil {
		u.Logf("new agent did not report: %v; rolling back", err)
		return u.rollback(ctx, res, prev, err)
	}
	res.Updated = true
	u.report(ctx, res, nil)
	return res, nil
}

func (u *Updater) rollback(ctx context.Context, res Result, prev string, cause error) (Result, error) {
	tmp := u.Bin + ".rollback"
	err := copyFile(prev, tmp, 0o755)
	if err == nil {
		err = replaceBinary(tmp, u.Bin)
	}
	if err == nil {
		err = u.Restart(ctx)
	}
	if err != nil {
		os.Remove(tmp)
		cause = fmt.Errorf("%v; rollback failed: %v", cause, err)
	} else {
		res.RolledBack = true
		cause = fmt.Errorf("%v; rolled back to %s", cause, res.From)
	}
	return res, u.fail(ctx, res, cause)
}

// fail reports the failure to the hub (best effort) and returns err.
func (u *Updater) fail(ctx context.Context, res Result, err error) error {
	u.report(ctx, res, err)
	return err
}

func (u *Updater) ask(ctx context.Context) (string, error) {
	q := url.Values{"os": {u.OS}, "arch": {u.Arch}, "version": {u.Version}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.api("/v1/agent/update?"+q.Encode()), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+u.Token)
	req.Header.Set("User-Agent", "monagent-update/"+u.Version)
	resp, err := u.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent:
		if why := resp.Header.Get("X-Update-Reason"); why != "" {
			u.Logf("no update: %s", why)
		}
		return "", nil
	case http.StatusOK:
		var out struct {
			Version string `json:"version"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out); err != nil {
			return "", err
		}
		return out.Version, nil
	default:
		return "", fmt.Errorf("selfupdate: hub answered %s", resp.Status)
	}
}

func (u *Updater) get(ctx context.Context, name string, limit int64) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.api("/download/"+url.PathEscape(name)), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "monagent-update/"+u.Version)
	resp, err := u.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("selfupdate: download %s: %s", name, resp.Status)
	}
	if resp.ContentLength > limit {
		resp.Body.Close()
		return nil, fmt.Errorf("selfupdate: %s is larger than expected", name)
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, limit+1), resp.Body}, nil
}

func (u *Updater) manifest(ctx context.Context) (release.Manifest, error) {
	read := func(name string) ([]byte, error) {
		body, err := u.get(ctx, name, release.MaxManifest)
		if err != nil {
			return nil, err
		}
		defer body.Close()
		b, err := io.ReadAll(body)
		if err == nil && len(b) > release.MaxManifest {
			err = fmt.Errorf("selfupdate: %s too large", name)
		}
		return b, err
	}
	m, err := read("release.json")
	if err != nil {
		return release.Manifest{}, err
	}
	sig, err := read("release.json.sig")
	if err != nil {
		return release.Manifest{}, err
	}
	return release.Verify(u.Key, m, sig)
}

func (u *Updater) download(ctx context.Context, name string, f release.File, dest string) error {
	body, err := u.get(ctx, name, f.Size)
	if err != nil {
		return err
	}
	defer body.Close()
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o700)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), body)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n != f.Size || hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return fmt.Errorf("selfupdate: %s does not match the signed release (size %d, want %d)", name, n, f.Size)
	}
	return os.Chmod(dest, 0o755)
}

// waitReport waits until the agent wrote last-ok for version after start.
func (u *Updater) waitReport(ctx context.Context, version string, start time.Time) error {
	deadline := start.Add(u.Wait)
	for {
		if b, err := os.ReadFile(u.LastOK); err == nil {
			f := strings.Fields(string(b))
			if len(f) == 2 && f[1] == version {
				if ts, err := strconv.ParseInt(f[0], 10, 64); err == nil && ts >= start.Unix() {
					return nil
				}
			}
		}
		if !u.Now().Before(deadline) {
			return fmt.Errorf("no report from %s within %v", version, u.Wait)
		}
		if err := u.Sleep(ctx, 5*time.Second); err != nil {
			return err
		}
	}
}

func (u *Updater) report(ctx context.Context, res Result, cause error) {
	if res.To == "" {
		return
	}
	body := map[string]any{"from": res.From, "to": res.To, "ok": cause == nil}
	if cause != nil {
		body["error"] = cause.Error()
	}
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.api("/v1/agent/update/result"), strings.NewReader(string(b)))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+u.Token)
	req.Header.Set("Content-Type", "application/json")
	if resp, err := u.HTTP.Do(req); err == nil {
		resp.Body.Close()
	}
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// WriteLastOK records an accepted report; the updater waits for it.
func WriteLastOK(path, version string, now time.Time) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.FormatInt(now.Unix(), 10)+" "+version+"\n"), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
