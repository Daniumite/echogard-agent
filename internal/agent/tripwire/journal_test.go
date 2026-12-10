package tripwire

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseJournalPath(t *testing.T) {
	tests := []struct {
		in      string
		unit    string
		ok      bool
		wantErr bool
	}{
		{"journal", "", true, false},
		{"journal:nginx.service", "nginx.service", true, false},
		{"journal:user@1000.service", "user@1000.service", true, false},
		{"journal:systemd-logind", "systemd-logind", true, false},
		{"journal:", "", true, true},
		{"journal:--all", "", true, true},
		{"journal:-u", "", true, true},
		{"journal:nginx service", "", true, true},
		{"journal:nginx;rm -rf /", "", true, true},
		{"journal:$(id)", "", true, true},
		{"journal:a\nb", "", true, true},
		{"journal:" + strings.Repeat("a", 129), "", true, true},
		{"journal:" + strings.Repeat("a", 128), strings.Repeat("a", 128), true, false},
		{"/var/log/syslog", "", false, false},
		{"journalx", "", false, false},
	}
	for _, tt := range tests {
		unit, ok, err := ParseJournalPath(tt.in)
		if ok != tt.ok || (err != nil) != tt.wantErr || (err == nil && unit != tt.unit) {
			t.Errorf("%q: unit=%q ok=%v err=%v", tt.in, unit, ok, err)
		}
	}
}

func TestCompileAcceptsJournalAndRejectsRelativePaths(t *testing.T) {
	if _, err := Compile(Spec{Path: "journal:nginx.service", Pattern: "error"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Compile(Spec{Path: "journal", Pattern: "error", Plain: true}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"journal:bad unit", "relative/file.log", "journal:--follow"} {
		if _, err := Compile(Spec{Path: p, Pattern: "x"}); err == nil {
			t.Errorf("%q must be rejected", p)
		}
	}
}

// fakeSource is a LineSource driven by the test.
type fakeSource struct {
	mu     sync.Mutex
	lines  []string
	err    error
	closed bool
}

func (f *fakeSource) push(l ...string) { f.mu.Lock(); f.lines = append(f.lines, l...); f.mu.Unlock() }
func (f *fakeSource) Lines() ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	out := f.lines
	f.lines = nil
	return out, nil
}
func (f *fakeSource) Close() { f.mu.Lock(); f.closed = true; f.mu.Unlock() }

func TestJournalTripwireMatchesLikeAFile(t *testing.T) {
	src := &fakeSource{}
	var units []string
	w := &Watcher{Journal: func(unit string) LineSource { units = append(units, unit); return src }}
	errs := w.Set([]Spec{
		{ID: "a", Path: "journal:nginx.service", Pattern: `error|failed`},
		{ID: "b", Path: "journal:nginx.service", Pattern: `DOWN`, Plain: true},
	})
	if len(errs) != 0 || len(units) != 1 || units[0] != "nginx.service" {
		t.Fatalf("errs %v units %v (one follower per path)", errs, units)
	}
	src.push("all fine", "worker failed: boom\r", "service DOWN")
	got := lines(w.Poll())
	if len(got) != 2 || got[0] != "a:worker failed: boom" || got[1] != "b:service DOWN" {
		t.Fatalf("%v", got)
	}
}

func TestJournalLimitsAndCut(t *testing.T) {
	src := &fakeSource{}
	w := &Watcher{Journal: func(string) LineSource { return src }}
	w.Set([]Spec{{ID: "t", Path: "journal", Pattern: "ERR"}})
	for i := 0; i < MaxMatchesPerPoll+7; i++ {
		src.push(fmt.Sprintf("ERR %d %s", i, strings.Repeat("x", 800)))
	}
	r := w.Poll()
	if len(r.Matches) != MaxMatchesPerPoll || r.Suppressed["t"] != 7 {
		t.Fatalf("matches %d suppressed %v", len(r.Matches), r.Suppressed)
	}
	if n := len([]rune(r.Matches[0].Line)); n != MaxLine {
		t.Fatalf("line cut to %d", n)
	}
}

func TestJournalErrorAndRemovalClose(t *testing.T) {
	src := &fakeSource{err: errors.New(JournalNoAccess)}
	w := &Watcher{Journal: func(string) LineSource { return src }}
	errs := w.Set([]Spec{{ID: "t", Path: "journal:ssh.service", Pattern: "x"}})
	if errs["t"] != JournalNoAccess {
		t.Fatalf("%v", errs)
	}
	if r := w.Poll(); r.Errors["t"] != JournalNoAccess {
		t.Fatalf("%v", r.Errors)
	}
	w.Set(nil)
	if !src.closed {
		t.Fatal("removing the tripwire must stop journalctl")
	}
}

func TestInvalidJournalUnitNeverStartsAProcess(t *testing.T) {
	started := false
	w := &Watcher{Journal: func(string) LineSource { started = true; return &fakeSource{} }}
	errs := w.Set([]Spec{{ID: "t", Path: "journal:x;reboot", Pattern: "x"}})
	if errs["t"] == "" || started {
		t.Fatalf("errs %v started %v", errs, started)
	}
}

// fakeJournalctl puts a shell script named journalctl first in PATH.
func fakeJournalctl(t *testing.T, script string) (argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	body := "#!/bin/sh\necho \"$@\" > " + argsFile + "\n" + script + "\n"
	if err := os.WriteFile(filepath.Join(dir, "journalctl"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	return argsFile
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timeout waiting for " + what)
}

func TestRealSubprocessFollowsJournalctl(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	args := fakeJournalctl(t, `printf 'starting\nERROR first\nfine\nERROR second\n'; sleep 30`)
	w := &Watcher{}
	defer w.Set(nil)
	if errs := w.Set([]Spec{{ID: "j", Path: "journal:nginx.service", Pattern: "ERROR"}}); len(errs) != 0 {
		t.Fatal(errs)
	}
	var got []string
	waitFor(t, "matches", func() bool {
		got = append(got, lines(w.Poll())...)
		return len(got) >= 2
	})
	if got[0] != "j:ERROR first" || got[1] != "j:ERROR second" {
		t.Fatalf("%v", got)
	}
	b, _ := os.ReadFile(args)
	if strings.TrimSpace(string(b)) != "--follow --lines=0 --output=cat --no-pager --unit=nginx.service" {
		t.Fatalf("args %q", b)
	}
}

func TestRealSubprocessAllUnitsHasNoUnitFlag(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	args := fakeJournalctl(t, `sleep 30`)
	w := &Watcher{}
	defer w.Set(nil)
	w.Set([]Spec{{ID: "j", Path: "journal", Pattern: "x"}})
	waitFor(t, "args file", func() bool { b, _ := os.ReadFile(args); return len(b) > 0 })
	b, _ := os.ReadFile(args)
	if strings.Contains(string(b), "--unit") {
		t.Fatalf("args %q", b)
	}
}

func TestRealSubprocessWithoutAccess(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	fakeJournalctl(t, `echo "Hint: You are currently not seeing messages from other users and the system." >&2; sleep 30`)
	w := &Watcher{}
	defer w.Set(nil)
	w.Set([]Spec{{ID: "j", Path: "journal", Pattern: "x"}})
	waitFor(t, "access error", func() bool { return w.Poll().Errors["j"] == JournalNoAccess })
}

func TestRealSubprocessPermissionDenied(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	fakeJournalctl(t, `echo "Failed to open journal: Permission denied" >&2; exit 1`)
	w := &Watcher{}
	defer w.Set(nil)
	w.Set([]Spec{{ID: "j", Path: "journal", Pattern: "x"}})
	waitFor(t, "access error", func() bool { return w.Poll().Errors["j"] == JournalNoAccess })
}

func TestJournalctlMissing(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	w := &Watcher{}
	errs := w.Set([]Spec{{ID: "j", Path: "journal", Pattern: "x"}})
	if !strings.Contains(errs["j"], "journalctl") {
		t.Fatalf("%v", errs)
	}
}

func TestJournalctlRestartsAfterRetryDelay(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	fakeJournalctl(t, `exit 2`)
	now := time.Now()
	j := &journalctl{bin: "journalctl", now: func() time.Time { return now }}
	j.start()
	waitFor(t, "stopped", func() bool { _, err := j.Lines(); return err != nil })
	// within the delay: still the same error, no new process
	st := j.startedAt
	j.Lines()
	if !j.startedAt.Equal(st) {
		t.Fatal("restarted too early")
	}
	now = now.Add(journalRetry + time.Second)
	j.Lines()
	if j.startedAt.Equal(st) {
		t.Fatal("must start again after the retry delay")
	}
	j.Close()
}
