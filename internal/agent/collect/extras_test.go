package collect

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

type fakeExtras struct {
	procs    []ProcInfo
	ports    []payload.Port
	svcs     []payload.Service
	watchGot [][]string
	calls    int
	err      error
}

func (f *fakeExtras) Procs() ([]ProcInfo, error)     { f.calls++; return f.procs, f.err }
func (f *fakeExtras) Ports() ([]payload.Port, error) { return f.ports, f.err }
func (f *fakeExtras) Services(w []string) ([]payload.Service, error) {
	f.watchGot = append(f.watchGot, w)
	return f.svcs, f.err
}

func TestExtrasCadence(t *testing.T) {
	fx := &fakeExtras{procs: []ProcInfo{{PID: 1, Name: "a", RSS: 10}}, ports: []payload.Port{{Proto: "tcp", Addr: "0.0.0.0", Port: 22}}}
	clk := &clock{time.Unix(1000, 0)}
	c := New(&fakeSource{}, clk.now)
	c.SetExtras(fx)
	if s := c.Collect(); len(s.Procs) != 1 || len(s.Ports) != 1 {
		t.Fatalf("first sample must carry extras: %+v", s)
	}
	clk.t = clk.t.Add(30 * time.Second)
	if s := c.Collect(); s.Procs != nil || s.Ports != nil || s.Services != nil {
		t.Fatalf("+30s must not carry extras: %+v", s)
	}
	clk.t = clk.t.Add(30 * time.Second)
	if s := c.Collect(); len(s.Procs) != 1 {
		t.Fatalf("+60s must carry extras: %+v", s)
	}
	if fx.calls != 2 {
		t.Fatalf("source read %d times, want 2", fx.calls)
	}
}

func TestNoExtrasWithoutSource(t *testing.T) {
	s := New(&fakeSource{}, nil).Collect()
	if s.Procs != nil || s.Ports != nil || s.Services != nil {
		t.Fatal("unexpected extras")
	}
}

func TestExtrasErrorsAreSkipped(t *testing.T) {
	c := New(&fakeSource{}, nil)
	c.SetExtras(&fakeExtras{err: errors.New("boom")})
	s := c.Collect()
	if s.Procs != nil || s.Ports != nil || s.Services != nil || s.M[payload.KeyCPU] != 42 {
		t.Fatalf("bad sample: %+v", s)
	}
}

func TestProcCPUFromDeltas(t *testing.T) {
	fx := &fakeExtras{procs: []ProcInfo{{PID: 1, Name: "a", CPUSeconds: 100}, {PID: 2, Name: "b", CPUSeconds: 5}}}
	clk := &clock{time.Unix(1000, 0)}
	c := New(&fakeSource{}, clk.now)
	c.SetExtras(fx)
	s := c.Collect()
	for _, p := range s.Procs {
		if p.CPU != 0 {
			t.Fatalf("first collection must report 0 cpu: %+v", p)
		}
	}
	fx.procs = []ProcInfo{{PID: 1, Name: "a", CPUSeconds: 130}, {PID: 2, Name: "b", CPUSeconds: 5}, {PID: 3, Name: "new", CPUSeconds: 50}}
	clk.t = clk.t.Add(60 * time.Second)
	s = c.Collect()
	got := map[int32]float64{}
	for _, p := range s.Procs {
		got[p.PID] = p.CPU
	}
	if got[1] != 50 || got[2] != 0 || got[3] != 0 {
		t.Fatalf("cpu = %v, want pid1=50 pid2=0 pid3=0", got)
	}
	if s.Procs[0].PID != 1 {
		t.Fatalf("highest cpu must come first: %+v", s.Procs)
	}
}

func TestTopProcsSelectionDedupCap(t *testing.T) {
	var all []payload.Proc
	for i := int32(1); i <= 30; i++ {
		all = append(all, payload.Proc{PID: i, Name: "p", CPU: float64(i), RSS: uint64(i)})
	}
	got := TopProcs(all)
	// CPU and memory rankings agree, so the union is just 5 processes.
	if len(got) != 5 || got[0].PID != 30 || got[4].PID != 26 {
		t.Fatalf("got %+v", got)
	}
	// Disjoint rankings: 5 + 5, one shared PID counted once.
	all = nil
	for i := int32(1); i <= 30; i++ {
		all = append(all, payload.Proc{PID: i, CPU: float64(i), RSS: uint64(31 - i)})
	}
	all[29].RSS = 1000 // PID 30 is top in both
	got = TopProcs(all)
	if len(got) != 9 {
		t.Fatalf("want 9 unique, got %d: %+v", len(got), got)
	}
	seen := map[int32]bool{}
	for _, p := range got {
		if seen[p.PID] {
			t.Fatalf("duplicate pid %d", p.PID)
		}
		seen[p.PID] = true
	}
	if TopProcs(nil) != nil {
		t.Fatal("nil in, nil out")
	}
}

func TestNormalizePorts(t *testing.T) {
	in := []payload.Port{
		{Proto: "tcp", Addr: "0.0.0.0", Port: 443},
		{Proto: "tcp", Addr: "0.0.0.0", Port: 22},
		{Proto: "tcp", Addr: "0.0.0.0", Port: 22},
		{Proto: "tcp6", Addr: "::", Port: 22},
		{Proto: "udp", Addr: "0.0.0.0", Port: 53},
	}
	want := []payload.Port{
		{Proto: "tcp", Addr: "0.0.0.0", Port: 22},
		{Proto: "tcp6", Addr: "::", Port: 22},
		{Proto: "udp", Addr: "0.0.0.0", Port: 53},
		{Proto: "tcp", Addr: "0.0.0.0", Port: 443},
	}
	if got := NormalizePorts(in); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	var many []payload.Port
	for i := 1; i <= payload.MaxPorts+50; i++ {
		many = append(many, payload.Port{Proto: "tcp", Addr: "0.0.0.0", Port: uint16(i)})
	}
	got := NormalizePorts(many)
	if len(got) != payload.MaxPorts || got[len(got)-1].Port != payload.MaxPorts {
		t.Fatalf("cap failed: %d", len(got))
	}
}

func TestServicesCapAndWatchPassedToSource(t *testing.T) {
	var svcs []payload.Service
	for i := 0; i < payload.MaxServices+10; i++ {
		svcs = append(svcs, payload.Service{Name: "s", Active: "failed"})
	}
	fx := &fakeExtras{svcs: svcs}
	c := New(&fakeSource{}, nil)
	c.SetExtras(fx)
	c.SetWatch([]string{"nginx"})
	s := c.Collect()
	if len(s.Services) != payload.MaxServices {
		t.Fatalf("services = %d", len(s.Services))
	}
	if !reflect.DeepEqual(fx.watchGot[0], []string{"nginx"}) {
		t.Fatalf("watch = %v", fx.watchGot)
	}
}

const sampleUnits = `  accounts-daemon.service        loaded    active   running Accounts Service
● backup.service                 loaded    failed   failed  Nightly backup
  nginx.service                  loaded    active   running A web server
  postgresql@14-main.service     loaded    inactive dead    PostgreSQL Cluster
* old.service                    loaded    failed   failed  Old thing
  cron.service                   loaded    active   running Regular background program processing daemon
  weird line
  not-a-service.timer            loaded    failed   failed  ignored
`

func TestParseSystemctlUnits(t *testing.T) {
	tests := []struct {
		name  string
		out   string
		watch []string
		want  []payload.Service
	}{
		{"failed only, bullets handled", sampleUnits, nil, []payload.Service{
			{Name: "backup", Active: "failed", Sub: "failed"},
			{Name: "old", Active: "failed", Sub: "failed"},
		}},
		{"watch with and without suffix", sampleUnits, []string{"nginx", "cron.service"}, []payload.Service{
			{Name: "backup", Active: "failed", Sub: "failed"},
			{Name: "old", Active: "failed", Sub: "failed"},
			{Name: "nginx", Active: "active", Sub: "running"},
			{Name: "cron", Active: "active", Sub: "running"},
		}},
		{"watched and failed is listed once", sampleUnits, []string{"backup.service", "backup"}, []payload.Service{
			{Name: "backup", Active: "failed", Sub: "failed"},
			{Name: "old", Active: "failed", Sub: "failed"},
		}},
		{"inactive watched unit with at sign", sampleUnits, []string{"postgresql@14-main"}, []payload.Service{
			{Name: "backup", Active: "failed", Sub: "failed"},
			{Name: "old", Active: "failed", Sub: "failed"},
			{Name: "postgresql@14-main", Active: "inactive", Sub: "dead"},
		}},
		{"unknown watch is ignored", sampleUnits, []string{"nope"}, []payload.Service{
			{Name: "backup", Active: "failed", Sub: "failed"},
			{Name: "old", Active: "failed", Sub: "failed"},
		}},
		{"empty", "", []string{"x"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseSystemctlUnits(tc.out, tc.watch)
			if len(got) == 0 && len(tc.want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

// The real source must only ask for names, CPU time and memory of a process.
func TestSystemExtrasNeverReadsCommandLine(t *testing.T) {
	b, err := os.ReadFile("extras_system.go")
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ToLower(string(b))
	for _, bad := range []string{"cmdline", "environ", "cwd", "openfiles"} {
		if strings.Contains(src, bad) {
			t.Errorf("extras_system.go mentions %q", bad)
		}
	}
}
