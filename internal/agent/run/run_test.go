package run

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/agent/audit"
	"github.com/Daniumite/echogard-agent/internal/agent/buffer"
	"github.com/Daniumite/echogard-agent/internal/agent/collect"
	"github.com/Daniumite/echogard-agent/internal/agent/depth"
	"github.com/Daniumite/echogard-agent/internal/agent/send"
	"github.com/Daniumite/echogard-agent/internal/agent/tripwire"
	"github.com/Daniumite/echogard-agent/internal/payload"
)

type src struct{}

func (src) CPUPercent() (float64, error)             { return 10, nil }
func (src) Mem() (float64, float64, error)           { return 20, 0, nil }
func (src) Load() (float64, float64, float64, error) { return 0, 0, 0, nil }
func (src) Uptime() (uint64, error)                  { return 1, nil }
func (src) NetBytes() (uint64, uint64, error)        { return 0, 0, nil }
func (src) DiskIOBytes() (uint64, uint64, error)     { return 0, 0, nil }
func (src) Disks() ([]payload.Disk, error)           { return nil, nil }
func (src) Host() (payload.Host, error)              { return payload.Host{Hostname: "h"}, nil }

type hub struct {
	mu       sync.Mutex
	down     int // number of requests to fail with 503
	status   int // fixed status when non-zero
	reply    string
	received [][]int64
}

func (h *hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.status != 0 {
		w.WriteHeader(h.status)
		return
	}
	if h.down > 0 {
		h.down--
		w.WriteHeader(503)
		return
	}
	var b payload.Batch
	payload.Decode(r.Body, &b)
	var ts []int64
	for _, s := range b.Samples {
		ts = append(ts, s.TS)
	}
	h.received = append(h.received, ts)
	if h.reply != "" {
		w.Write([]byte(h.reply))
		return
	}
	w.Write([]byte(`{"config_version":1,"accepted":1}`))
}

// harness runs Loop for n iterations with a fake clock advancing 30 s per sleep.
func harness(t *testing.T, h *hub, n int) (error, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	clk := time.Unix(1000, 0)
	now := func() time.Time { return clk }
	logPath := filepath.Join(t.TempDir(), "audit.log")
	al, _ := audit.Open(logPath, 1<<20)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	iter := 0
	o := Options{
		Interval:  30 * time.Second,
		Collector: collect.New(src{}, now),
		Client:    &send.Client{BaseURL: srv.URL, Token: "t"},
		Buffer:    buffer.New(500),
		Audit:     al,
		Backoff:   &send.Backoff{Min: 5 * time.Second, Max: 5 * time.Minute, Rand: func() float64 { return 0.5 }},
		Now:       now,
		Logf:      func(string, ...any) {},
		Sleep: func(ctx context.Context, d time.Duration) error {
			iter++
			clk = clk.Add(d)
			if iter >= n {
				cancel()
				return ctx.Err()
			}
			return nil
		},
	}
	err := Loop(ctx, o)
	b, _ := os.ReadFile(logPath)
	return err, string(b)
}

func TestSendsEachIteration(t *testing.T) {
	h := &hub{}
	err, log := harness(t, h, 3)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	if len(h.received) != 3 {
		t.Fatalf("requests %v", h.received)
	}
	if strings.Count(log, `"kind":"sent"`) != 3 {
		t.Fatalf("audit:\n%s", log)
	}
}

func TestReplaysBufferedInOrder(t *testing.T) {
	h := &hub{down: 1}
	harness(t, h, 3)
	// iteration 1 fails, backoff 5 s < 30 s interval, so iteration 2 sends samples 1 and 2.
	if len(h.received) != 2 {
		t.Fatalf("requests %v", h.received)
	}
	first := h.received[0]
	if len(first) != 2 || first[0] != 1000 || first[1] != 1030 {
		t.Fatalf("first batch %v", first)
	}
}

func TestStopsOnUnauthorized(t *testing.T) {
	err, log := harness(t, &hub{status: 401}, 5)
	if !errors.Is(err, send.ErrUnauthorized) {
		t.Fatalf("want ErrUnauthorized, got %v", err)
	}
	if !strings.Contains(log, `"kind":"stopped"`) {
		t.Fatalf("audit:\n%s", log)
	}
}

func TestFollowsHubInterval(t *testing.T) {
	h := &hub{reply: `{"config_version":1,"accepted":1,"interval_s":300}`}
	harness(t, h, 3)
	// first sample at 1000, then the hub asks for 5 min: 1300, 1600
	if len(h.received) != 3 || h.received[1][0] != 1300 || h.received[2][0] != 1600 {
		t.Fatalf("requests %v", h.received)
	}
}

func TestClampsHubInterval(t *testing.T) {
	h := &hub{reply: `{"config_version":1,"accepted":1,"interval_s":1}`}
	harness(t, h, 2)
	if len(h.received) != 2 || h.received[1][0] != 1000+int64(MinInterval.Seconds()) {
		t.Fatalf("requests %v", h.received)
	}
}

type watchExtras struct {
	mu    sync.Mutex
	watch []string
}

func (*watchExtras) Procs() ([]collect.ProcInfo, error) { return nil, nil }
func (*watchExtras) Ports() ([]payload.Port, error)     { return nil, nil }
func (w *watchExtras) Services(watch []string) ([]payload.Service, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.watch = append([]string(nil), watch...)
	return nil, nil
}

func TestFlushReturnsWatchListAndLoopPassesIt(t *testing.T) {
	h := &hub{reply: `{"config_version":1,"accepted":1,"interval_s":45,"watch_services":["nginx","cron"]}`}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	buf := buffer.New(10)
	buf.Push(payload.Sample{TS: 1})
	o := Options{Client: &send.Client{BaseURL: srv.URL, Token: "t"}, Buffer: buf}
	o.defaults()
	res, err := Flush(context.Background(), o)
	if err != nil || !res.Responded || res.Interval != 45*time.Second || len(res.WatchServices) != 2 || res.WatchServices[0] != "nginx" {
		t.Fatalf("res %+v err %v", res, err)
	}

	// Through Loop: the list from the first reply reaches the collector, so the
	// second extras read (60 s later) sees it.
	ex := &watchExtras{}
	h2 := &hub{reply: `{"config_version":1,"accepted":1,"interval_s":60,"watch_services":["nginx"]}`}
	srv2 := httptest.NewServer(h2)
	t.Cleanup(srv2.Close)
	clk := time.Unix(1000, 0)
	now := func() time.Time { return clk }
	col := collect.New(src{}, now)
	col.SetExtras(ex)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	iter := 0
	Loop(ctx, Options{
		Interval: 60 * time.Second, Collector: col, Buffer: buffer.New(10),
		Client: &send.Client{BaseURL: srv2.URL, Token: "t"}, Now: now, Logf: func(string, ...any) {},
		Sleep: func(ctx context.Context, d time.Duration) error {
			iter++
			clk = clk.Add(d)
			if iter >= 2 {
				cancel()
				return ctx.Err()
			}
			return nil
		},
	})
	ex.mu.Lock()
	defer ex.mu.Unlock()
	if len(ex.watch) != 1 || ex.watch[0] != "nginx" {
		t.Fatalf("collector watch = %v", ex.watch)
	}
}

func TestTripwiresFromHubBecomeEvents(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "app.log")
	os.WriteFile(logPath, []byte("start\n"), 0o644)
	reply := `{"config_version":1,"accepted":1,"tripwires":[{"id":"tw1","path":"` + filepath.ToSlash(logPath) + `","pattern":"ERROR"},{"id":"bad","path":"rel","pattern":"x"}]}`
	var mu sync.Mutex
	var events []payload.Event
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b payload.Batch
		payload.Decode(r.Body, &b)
		mu.Lock()
		events = append(events, b.Events...)
		mu.Unlock()
		w.Write([]byte(reply))
	}))
	t.Cleanup(srv.Close)
	clk := time.Unix(1000, 0)
	al, _ := audit.Open(filepath.Join(t.TempDir(), "audit.log"), 1<<20)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	iter := 0
	Loop(ctx, Options{
		Interval: 30 * time.Second, Collector: collect.New(src{}, func() time.Time { return clk }),
		Client: &send.Client{BaseURL: srv.URL, Token: "t"}, Buffer: buffer.New(10), Audit: al,
		Now: func() time.Time { return clk }, Logf: func(string, ...any) {}, Tripwires: &tripwire.Watcher{},
		Sleep: func(ctx context.Context, d time.Duration) error {
			iter++
			clk = clk.Add(d)
			if iter == 1 { // tripwires were set after the first reply; now the log grows
				f, _ := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
				f.WriteString("ERROR disk failing\nfine\n")
				f.Close()
			}
			if iter >= 3 {
				cancel()
				return ctx.Err()
			}
			return nil
		},
	})
	mu.Lock()
	defer mu.Unlock()
	var kinds []string
	for _, e := range events {
		kinds = append(kinds, e.Kind+":"+e.Subject+":"+e.Detail)
	}
	joined := strings.Join(kinds, "|")
	if !strings.Contains(joined, "tripwire_error:bad:") || strings.Count(joined, "tripwire:tw1:ERROR disk failing") != 1 {
		t.Fatalf("events %v", kinds)
	}
}

func TestEventsQueueBoundAndPutBack(t *testing.T) {
	var q Events
	for i := 0; i < MaxQueuedEvents+10; i++ {
		q.Push(payload.Event{TS: int64(i)})
	}
	if q.Len() != MaxQueuedEvents {
		t.Fatalf("len %d", q.Len())
	}
	got := q.take(3)
	if got[0].TS != 10 {
		t.Fatalf("oldest should be dropped first: %d", got[0].TS)
	}
	q.putBack(got)
	if q.Len() != MaxQueuedEvents || q.take(1)[0].TS != 10 {
		t.Fatal("put back goes to the front")
	}
}

func TestDepthHostsFromHubAndDataInSamples(t *testing.T) {
	var mu sync.Mutex
	var samples []payload.Sample
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b payload.Batch
		payload.Decode(r.Body, &b)
		mu.Lock()
		samples = append(samples, b.Samples...)
		mu.Unlock()
		w.Write([]byte(`{"config_version":1,"accepted":1,"tls_hosts":["example.test:8443","bad host"]}`))
	}))
	t.Cleanup(srv.Close)
	clk := time.Unix(1000, 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dr := &depth.Runner{}
	iter := 0
	Loop(ctx, Options{
		Interval: 30 * time.Second, Collector: collect.New(src{}, func() time.Time { return clk }),
		Client: &send.Client{BaseURL: srv.URL, Token: "t"}, Buffer: buffer.New(10), Depth: dr,
		Now: func() time.Time { return clk }, Logf: func(string, ...any) {},
		Sleep: func(ctx context.Context, d time.Duration) error {
			iter++
			clk = clk.Add(d)
			if iter == 1 {
				dr.RefreshDetected(ctx) // what the background goroutine does
			}
			if iter >= 3 {
				cancel()
				return ctx.Err()
			}
			return nil
		},
	})
	mu.Lock()
	defer mu.Unlock()
	withDetected := 0
	for _, s := range samples {
		if s.Detected != nil {
			withDetected++
		}
	}
	if withDetected != 1 {
		t.Fatalf("detection must ride on exactly one sample, got %d of %d", withDetected, len(samples))
	}
	if got := dr.TLSHosts(); len(got) != 1 || got[0] != "example.test:8443" {
		t.Fatalf("hosts from the hub (invalid ones dropped): %v", got)
	}
}
