package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

const (
	idWeb = "8f3c1a2b4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8"
	idDB  = "1a2b3c4d5e6f70819a2b3c4d5e6f70819a2b3c4d5e6f70819a2b3c4d5e6f7081"
	idOld = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
)

// Recorded from a Docker 27 daemon (trimmed to the fields the agent reads
// plus a few it must ignore).
var listJSON = `[
 {"Id":"` + idWeb + `","Names":["/shop-web"],"Image":"nginx:1.27","ImageID":"sha256:aa","Command":"nginx -g 'daemon off;'","Created":1799990000,"State":"running","Status":"Up 3 hours (healthy)"},
 {"Id":"` + idDB + `","Names":["/shop-db"],"Image":"postgres:16","State":"restarting","Status":"Restarting (1) 5 seconds ago"},
 {"Id":"` + idOld + `","Names":["/old-job"],"Image":"alpine:3","State":"exited","Status":"Exited (0) 2 days ago"},
 {"Id":"not-hex","Names":["/bad"],"Image":"x","State":"running","Status":"Up"}
]`

const inspectWeb = `{"Id":"x","RestartCount":2,"Config":{"Env":["DB_PASSWORD=hunter2-do-not-send","PATH=/usr/bin"],"Image":"nginx:1.27"},
 "State":{"Status":"running","Running":true,"Health":{"Status":"healthy","FailingStreak":0,"Log":[{"Output":"secret output"}]}}}`

const inspectDB = `{"Id":"x","RestartCount":14,"Config":{"Env":["POSTGRES_PASSWORD=also-secret"]},"State":{"Status":"restarting","Running":true}}`

const inspectOld = `{"Id":"x","RestartCount":0,"State":{"Status":"exited","Health":{"Status":"unhealthy"}}}`

// one-shot stats: precpu_stats is all zero. cgroup v2 memory.
func statsJSON(total, system uint64) string {
	return fmt.Sprintf(`{"read":"2026-12-08T10:00:00Z","cpu_stats":{"cpu_usage":{"total_usage":%d,"usage_in_kernelmode":1,"usage_in_usermode":2},"system_cpu_usage":%d,"online_cpus":4},
 "precpu_stats":{"cpu_usage":{"total_usage":0},"system_cpu_usage":0,"online_cpus":0},
 "memory_stats":{"usage":104857600,"limit":2147483648,"stats":{"anon":50000000,"inactive_file":4857600}}}`, total, system)
}

type fake struct {
	mu       sync.Mutex
	paths    []string
	methods  map[string]bool
	inflight atomic.Int32
	peak     atomic.Int32
	delay    time.Duration
	cpuTotal atomic.Uint64
	cpuSys   atomic.Uint64
	failDB   bool
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n := f.inflight.Add(1)
	defer f.inflight.Add(-1)
	for {
		p := f.peak.Load()
		if n <= p || f.peak.CompareAndSwap(p, n) {
			break
		}
	}
	f.mu.Lock()
	f.paths = append(f.paths, r.URL.RequestURI())
	if f.methods == nil {
		f.methods = map[string]bool{}
	}
	f.methods[r.Method] = true
	f.mu.Unlock()
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	switch {
	case r.URL.Path == "/containers/json":
		if r.URL.Query().Get("limit") == "1" {
			w.Write([]byte(`[]`))
			return
		}
		if r.URL.Query().Get("all") != "1" {
			http.Error(w, "all=1 expected", 400)
			return
		}
		w.Write([]byte(listJSON))
	case r.URL.Path == "/containers/"+idWeb+"/json":
		w.Write([]byte(inspectWeb))
	case r.URL.Path == "/containers/"+idDB+"/json":
		if f.failDB {
			http.Error(w, "boom", 500)
			return
		}
		w.Write([]byte(inspectDB))
	case r.URL.Path == "/containers/"+idOld+"/json":
		w.Write([]byte(inspectOld))
	case r.URL.Path == "/containers/"+idWeb+"/stats":
		q := r.URL.Query()
		if q.Get("stream") != "false" || q.Get("one-shot") != "true" {
			http.Error(w, "need stream=false&one-shot=true", 400)
			return
		}
		w.Write([]byte(statsJSON(f.cpuTotal.Load(), f.cpuSys.Load())))
	default:
		http.NotFound(w, r)
	}
}

func newClient(t *testing.T, f *fake) *Client {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c, err := New("tcp://" + strings.TrimPrefix(srv.URL, "http://"))
	if err != nil || c == nil {
		t.Fatal(err)
	}
	return c
}

func TestContainersFromRecordedJSON(t *testing.T) {
	f := &fake{}
	f.cpuTotal.Store(1_000_000_000)
	f.cpuSys.Store(100_000_000_000)
	c := newClient(t, f)
	got, err := c.Containers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("want 3 containers (the non-hex id is skipped), got %+v", got)
	}
	web := got[0]
	want := payload.Container{ID: idWeb[:12], Name: "shop-web", Image: "nginx:1.27", State: "running", Status: "Up 3 hours (healthy)",
		Health: "healthy", Mem: 104857600 - 4857600, MemLimit: 2147483648, Restarts: 2}
	if web != want {
		t.Fatalf("web:\n got %+v\nwant %+v", web, want)
	}
	if got[1].State != "restarting" || got[1].Restarts != 14 || got[1].Health != "" {
		t.Fatalf("db: %+v", got[1])
	}
	if got[2].State != "exited" || got[2].CPU != 0 || got[2].Mem != 0 {
		t.Fatalf("stopped container must not get stats: %+v", got[2])
	}
	// the environment is never decoded, let alone forwarded
	b, _ := json.Marshal(got)
	for _, secret := range []string{"hunter2", "also-secret", "secret output", "DB_PASSWORD"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("container data leaked %q: %s", secret, b)
		}
	}
}

func TestOnlyAllowedReadOnlyCalls(t *testing.T) {
	f := &fake{}
	c := newClient(t, f)
	if _, err := c.Containers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !c.Ping(context.Background()) {
		t.Fatal("ping")
	}
	if len(f.methods) != 1 || !f.methods["GET"] {
		t.Fatalf("only GET is allowed, saw %v", f.methods)
	}
	for _, p := range f.paths {
		ok := strings.HasPrefix(p, "/containers/json") ||
			(strings.HasPrefix(p, "/containers/") && (strings.HasSuffix(p, "/json") || strings.Contains(p, "/stats?stream=false&one-shot=true")))
		if !ok {
			t.Fatalf("unexpected call %s", p)
		}
	}
}

func TestCPUFromTwoCollections(t *testing.T) {
	f := &fake{}
	c := newClient(t, f)
	f.cpuTotal.Store(1_000_000_000)
	f.cpuSys.Store(100_000_000_000)
	first, _ := c.Containers(context.Background())
	if first[0].CPU != 0 {
		t.Fatalf("first collection has nothing to compare with, got %v", first[0].CPU)
	}
	// 0.5 s of container CPU over 10 s of system time on 4 CPUs = 20 % of one core... (0.5/10*4*100)
	f.cpuTotal.Store(1_500_000_000)
	f.cpuSys.Store(110_000_000_000)
	second, _ := c.Containers(context.Background())
	if second[0].CPU != 20 {
		t.Fatalf("cpu %v, want 20", second[0].CPU)
	}
	// a counter that went backwards (container restarted) reads 0, not negative
	f.cpuTotal.Store(10)
	f.cpuSys.Store(120_000_000_000)
	third, _ := c.Containers(context.Background())
	if third[0].CPU != 0 {
		t.Fatalf("cpu after reset %v", third[0].CPU)
	}
}

func TestAtMostFourRequestsInParallel(t *testing.T) {
	f := &fake{delay: 30 * time.Millisecond}
	c := newClient(t, f)
	if _, err := c.Containers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p := f.peak.Load(); p > Parallel || p < 2 {
		t.Fatalf("peak parallel requests %d, want 2..%d", p, Parallel)
	}
}

func TestOneBrokenInspectStillListsContainer(t *testing.T) {
	f := &fake{failDB: true}
	c := newClient(t, f)
	got, err := c.Containers(context.Background())
	if err != nil || len(got) != 3 || got[1].Name != "shop-db" || got[1].Restarts != 0 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestCapsAt100Containers(t *testing.T) {
	var items []string
	for i := 0; i < 130; i++ {
		items = append(items, fmt.Sprintf(`{"Id":"%064x","Names":["/c%d"],"Image":"i","State":"exited","Status":"Exited"}`, i+1, i))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/containers/json" {
			w.Write([]byte("[" + strings.Join(items, ",") + "]"))
			return
		}
		w.Write([]byte(`{"RestartCount":0,"State":{}}`))
	}))
	defer srv.Close()
	c, _ := New("tcp://" + strings.TrimPrefix(srv.URL, "http://"))
	got, err := c.Containers(context.Background())
	if err != nil || len(got) != payload.MaxContainers {
		t.Fatalf("%d %v", len(got), err)
	}
}

func TestProxyDownIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := strings.TrimPrefix(srv.URL, "http://")
	srv.Close()
	c, _ := New("tcp://" + addr)
	if c.Ping(context.Background()) {
		t.Fatal("ping must fail")
	}
	if _, err := c.Containers(context.Background()); err == nil {
		t.Fatal("want error")
	}
}

func TestNewAddresses(t *testing.T) {
	for _, tt := range []struct {
		in      string
		wantNil bool
		wantErr bool
	}{
		{"", true, false},
		{"  ", true, false},
		{"tcp://127.0.0.1:2375", false, false},
		{"/run/docker-proxy.sock", false, false},
		{"unix:///run/docker-proxy.sock", false, false},
		{"tcp://127.0.0.1", false, true},
		{"tcp://", false, true},
		{"http://127.0.0.1:2375", false, true},
		{"tcp://127.0.0.1:2375/containers", false, true},
		{"docker.sock", false, true},
	} {
		c, err := New(tt.in)
		if (err != nil) != tt.wantErr || (c == nil) != (tt.wantNil || tt.wantErr) {
			t.Errorf("%q: client=%v err=%v", tt.in, c, err)
		}
	}
}

func TestUnixSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets")
	}
	dir, err := os.MkdirTemp("", "dk")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "p.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("cannot listen on a unix socket here:", err)
	}
	srv := &http.Server{Handler: &fake{}}
	go srv.Serve(l)
	defer srv.Close()
	c, err := New(sock)
	if err != nil || !c.Ping(context.Background()) {
		t.Fatalf("unix socket ping: %v", err)
	}
}
