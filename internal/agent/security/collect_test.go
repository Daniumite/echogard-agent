package security

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

type fakeSys struct {
	out    map[string]string // key: path + " " + args
	err    map[string]error
	files  map[string]string
	called []string
}

func (f *fakeSys) exec(ctx context.Context, path string, args ...string) ([]byte, error) {
	key := path + " " + strings.Join(args, " ")
	f.called = append(f.called, key)
	for k, e := range f.err {
		if strings.HasPrefix(key, k) {
			return []byte(f.out[k]), e
		}
	}
	for k, o := range f.out {
		if strings.HasPrefix(key, k) {
			return []byte(o), nil
		}
	}
	return nil, errors.New("unexpected command " + key)
}

func (f *fakeSys) collector(now time.Time, exists ...string) *Collector {
	set := map[string]bool{}
	for _, e := range exists {
		set[e] = true
	}
	for p := range f.files {
		set[p] = true
	}
	return &Collector{
		Exec: f.exec,
		ReadFile: func(p string) ([]byte, error) {
			s, ok := f.files[p]
			if !ok {
				return nil, os.ErrNotExist
			}
			return []byte(s), nil
		},
		Exists: func(p string) bool { return set[p] },
		Now:    func() time.Time { return now },
	}
}

func TestCollectUbuntu(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeSys{
		out: map[string]string{
			dpkgQuery + " -W": dpkgFixture,
			aptBin + " list":  aptFixture,
		},
		files: map[string]string{
			osReleasePath:  "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
			rebootRequired: "*** System restart required ***\n",
			rebootPkgs:     "linux-image-6.8.0-49-generic\n",
		},
	}
	c := f.collector(now, dpkgQuery)
	sec, pkgs := c.Collect(context.Background())
	if sec.Ecosystem != "Ubuntu:24.04" || len(pkgs) != 6 || sec.PackagesHash == "" || len(sec.Packages) != 0 {
		t.Fatalf("%+v", sec)
	}
	if len(sec.Updates) != 4 || !sec.Updates[0].Security || sec.UpdatesChecked != now.Unix() {
		t.Fatalf("%+v", sec.Updates)
	}
	if !sec.RebootRequired || sec.RebootReason != "linux-image-6.8.0-49-generic" || sec.Error != "" {
		t.Fatalf("%+v", sec)
	}
	for _, call := range f.called {
		if !strings.HasPrefix(call, "/") {
			t.Fatalf("command not absolute: %s", call)
		}
	}
}

func TestCollectKeepsLastGoodListsOnFailure(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeSys{
		out:   map[string]string{dpkgQuery + " -W": dpkgFixture, aptBin + " list": aptFixture},
		files: map[string]string{osReleasePath: "ID=debian\nVERSION_ID=12\n"},
	}
	c := f.collector(now, dpkgQuery)
	first, _ := c.Collect(context.Background())
	f.err = map[string]error{aptBin: errors.New("could not get lock /var/lib/dpkg/lock-frontend")}
	f.out[aptBin] = ""
	later := now.Add(time.Hour)
	c.Now = func() time.Time { return later }
	sec, pkgs := c.Collect(context.Background())
	if sec.Error != "apt: could not get lock /var/lib/dpkg/lock-frontend" {
		t.Fatalf("%q", sec.Error)
	}
	if len(sec.Updates) != len(first.Updates) || sec.UpdatesChecked != now.Unix() || len(pkgs) != 6 {
		t.Fatalf("last good lists must stay: %+v", sec)
	}
	f.err = map[string]error{dpkgQuery: errors.New(strings.Repeat("x", 500))}
	sec, _ = c.Collect(context.Background())
	if len(sec.Error) > 200 {
		t.Fatalf("error not capped: %d", len(sec.Error))
	}
}

type exitErr int

func (e exitErr) Error() string { return "exit status" }
func (e exitErr) ExitCode() int { return int(e) }

func TestCollectRocky(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeSys{
		out: map[string]string{
			rpmBin + " -qa":                         rpmFixture,
			dnfBin + " -q --cacheonly check-update": dnfCheckFixture,
			dnfBin + " -q --cacheonly updateinfo":   dnfSecFixture,
			rpmBin + " -q kernel-core":              "5.14.0-362.8.1.el9_3.x86_64\n5.14.0-362.13.1.el9_3.x86_64\n",
		},
		err: map[string]error{dnfBin + " -q --cacheonly check-update": exitErr(100)}, // updates available
		files: map[string]string{
			osReleasePath:   "ID=\"rocky\"\nVERSION_ID=\"9.3\"\n",
			runningKernelOS: "5.14.0-362.8.1.el9_3.x86_64\n",
		},
	}
	c := f.collector(now, rpmBin, dnfBin)
	sec, pkgs := c.Collect(context.Background())
	if sec.Ecosystem != "Rocky Linux:9" || len(pkgs) != 5 {
		t.Fatalf("%+v", sec)
	}
	if sec.Error != "" {
		t.Fatalf("exit code 100 means updates, not failure: %q", sec.Error)
	}
	if len(sec.Updates) != 5 || sec.Updates[2].Name != "openssl" || sec.Updates[2].Severity != "critical" {
		t.Fatalf("%+v", sec.Updates)
	}
	if !sec.RebootRequired || !strings.Contains(sec.RebootReason, "5.14.0-362.13.1.el9_3 installed") {
		t.Fatalf("%v %q", sec.RebootRequired, sec.RebootReason)
	}
	// a real failure (exit 1) is reported
	f.err[dnfBin+" -q --cacheonly check-update"] = exitErr(1)
	sec, _ = c.Collect(context.Background())
	if !strings.HasPrefix(sec.Error, "dnf:") {
		t.Fatalf("%q", sec.Error)
	}
}

func TestCollectUnknownOS(t *testing.T) {
	f := &fakeSys{files: map[string]string{osReleasePath: "ID=alpine\n"}}
	sec, pkgs := f.collector(time.Unix(1, 0)).Collect(context.Background())
	if sec.Ecosystem != "" || len(pkgs) != 0 || sec.Error == "" {
		t.Fatalf("%+v", sec)
	}
}

func TestRunCommandRefusesRelativePathAndSetsLangC(t *testing.T) {
	if _, err := RunCommand(context.Background(), "dpkg-query", "-W"); err == nil {
		t.Fatal("a relative path must be refused")
	}
	if _, err := exec.LookPath("/usr/bin/env"); err != nil {
		t.Skip("no /usr/bin/env")
	}
	out, err := RunCommand(context.Background(), "/usr/bin/env")
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, "LANG=C") || strings.Contains(s, "HOME=/root") {
		t.Fatalf("environment must be minimal and LANG=C: %s", s)
	}
}
