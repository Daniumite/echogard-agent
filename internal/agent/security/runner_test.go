package security

import (
	"context"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

func testRunner(t *testing.T) (*Runner, *fakeSys, *time.Time) {
	t.Helper()
	now := time.Unix(1_800_000_000, 0)
	f := &fakeSys{
		out:   map[string]string{dpkgQuery + " -W": dpkgFixture, aptBin + " list": aptFixture},
		files: map[string]string{osReleasePath: "ID=ubuntu\nVERSION_ID=\"24.04\"\n"},
	}
	c := f.collector(now, dpkgQuery)
	r := &Runner{Collector: c}
	r.Now = func() time.Time { return now }
	c.Now = r.Now
	return r, f, &now
}

func TestRunnerSendsAtStartThenOnlyOnChange(t *testing.T) {
	r, f, now := testRunner(t)
	if r.Take() != nil {
		t.Fatal("nothing collected yet")
	}
	r.Refresh(context.Background())
	s := r.Take()
	if s == nil || len(s.Packages) != 6 || s.PackagesHash == "" || s.TS != now.Unix() {
		t.Fatalf("first report carries the packages: %+v", s)
	}
	if r.Take() != nil {
		t.Fatal("a report is taken once")
	}
	r.Confirm(s, true)
	r.Refresh(context.Background())
	if r.Take() != nil {
		t.Fatal("nothing changed: nothing to send")
	}
	// a new update appears: sent at once, without packages (hash unchanged)
	f.out[aptBin+" list"] = aptFixture + "vim/noble-updates 9.1 amd64 [upgradable from: 9.0]\n"
	*now = now.Add(CheckEvery)
	r.Refresh(context.Background())
	s = r.Take()
	if s == nil || len(s.Packages) != 0 || len(s.Updates) != 5 {
		t.Fatalf("%+v", s)
	}
	r.Confirm(s, true)
	// installing a package changes the hash: packages come along
	f.out[dpkgQuery+" -W"] = dpkgFixture + "zsh\t5.9-6\n"
	r.Refresh(context.Background())
	s = r.Take()
	if s == nil || len(s.Packages) != 7 {
		t.Fatalf("%+v", s)
	}
	r.Confirm(s, true)
	// the reboot flag
	f.files[rebootRequired] = "x"
	r.Collector.Exists = func(p string) bool { return p == dpkgQuery || p == rebootRequired }
	r.Refresh(context.Background())
	if s = r.Take(); s == nil || !s.RebootRequired {
		t.Fatalf("%+v", s)
	}
}

func TestRunnerResendsEverySixHours(t *testing.T) {
	r, _, now := testRunner(t)
	r.Refresh(context.Background())
	r.Confirm(r.Take(), true)
	*now = now.Add(5 * time.Hour)
	if r.Take() != nil {
		t.Fatal("too early")
	}
	*now = now.Add(2 * time.Hour)
	s := r.Take()
	if s == nil || len(s.Packages) != 0 {
		t.Fatalf("a periodic report has no packages: %+v", s)
	}
}

func TestRunnerRetriesAfterFailedSend(t *testing.T) {
	r, _, _ := testRunner(t)
	r.Refresh(context.Background())
	s := r.Take()
	r.Confirm(s, false)
	s2 := r.Take()
	if s2 == nil || len(s2.Packages) != 6 {
		t.Fatalf("a report that did not reach the hub is taken again with its packages: %+v", s2)
	}
}

func TestRunnerNeedPackages(t *testing.T) {
	r, _, now := testRunner(t)
	r.Refresh(context.Background())
	r.Confirm(r.Take(), true)
	*now = now.Add(time.Minute)
	if r.Take() != nil {
		t.Fatal("nothing due")
	}
	r.NeedPackages() // the hub restarted with an empty store
	s := r.Take()
	if s == nil || len(s.Packages) != 6 {
		t.Fatalf("%+v", s)
	}
	r.Confirm(s, true)
	*now = now.Add(time.Minute)
	if r.Take() != nil {
		t.Fatal("the request is answered once")
	}
}

func TestRunnerPollMergesFileAndLoginEvents(t *testing.T) {
	r, _, _ := testRunner(t)
	fs := &fakeFS{files: map[string]FileMeta{"/etc/passwd": meta(1, 1, 0o644, 0)}, sums: map[string]string{"/etc/passwd": "a"}}
	r.Files = &FileWatcher{FS: fs, Paths: []string{"/etc/passwd"}, Dirs: []string{}}
	r.Logins = &LoginWatcher{Source: &fakeLines{lines: []string{jAccepted}}, Now: r.Now}
	r.checkFiles() // baseline
	fs.files["/etc/passwd"] = meta(2, 2, 0o644, 0)
	fs.sums["/etc/passwd"] = "b"
	r.checkFiles()
	ev := r.Poll()
	kinds := map[string]int{}
	for _, e := range ev {
		kinds[e.Kind]++
	}
	if kinds[payload.EventFileChanged] != 1 || kinds[payload.EventLogin] != 1 {
		t.Fatalf("%+v", ev)
	}
	if len(r.Poll()) != 0 {
		t.Fatal("events are delivered once")
	}
}
