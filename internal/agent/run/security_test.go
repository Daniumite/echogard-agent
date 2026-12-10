package run

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/agent/audit"
	"github.com/Daniumite/echogard-agent/internal/agent/buffer"
	"github.com/Daniumite/echogard-agent/internal/agent/security"
	"github.com/Daniumite/echogard-agent/internal/agent/send"
	"github.com/Daniumite/echogard-agent/internal/payload"
)

type secHub struct {
	mu      sync.Mutex
	batches []payload.Batch
	fail    bool
	need    bool
}

func (h *secHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fail {
		w.WriteHeader(503)
		return
	}
	var b payload.Batch
	payload.Decode(r.Body, &b)
	h.batches = append(h.batches, b)
	if h.need {
		w.Write([]byte(`{"config_version":1,"accepted":1,"need_packages":true}`))
		return
	}
	w.Write([]byte(`{"config_version":1,"accepted":1}`))
}

func newSecRunner() *security.Runner {
	c := &security.Collector{
		Exec: func(ctx context.Context, path string, args ...string) ([]byte, error) {
			if path == "/usr/bin/dpkg-query" {
				return []byte("bash\t5.2-1\nopenssh\t1:9.6p1-1\n"), nil
			}
			return []byte("Listing...\n"), nil
		},
		ReadFile: func(p string) ([]byte, error) { return []byte("ID=debian\nVERSION_ID=12\n"), nil },
		Exists:   func(p string) bool { return p == "/usr/bin/dpkg-query" },
	}
	return &security.Runner{Collector: c}
}

func TestFlushAttachesSecurityToFirstBatchOnly(t *testing.T) {
	h := &secHub{}
	srv := httptest.NewServer(h)
	defer srv.Close()
	al, _ := audit.Open(t.TempDir()+"/a.log", 1<<20)
	sr := newSecRunner()
	sr.Refresh(context.Background())
	buf := buffer.New(500)
	for i := 0; i < 25; i++ { // two batches (BatchSize is 20)
		buf.Push(payload.Sample{TS: int64(1000 + i), M: map[string]float64{"cpu": 1}})
	}
	o := Options{Client: &send.Client{BaseURL: srv.URL, Token: "t"}, Buffer: buf, Audit: al, Security: sr, Events: &Events{}, Now: time.Now}
	if _, err := Flush(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if len(h.batches) != 2 || h.batches[0].Security == nil || h.batches[1].Security != nil {
		t.Fatalf("the report rides on the first batch only: %+v", h.batches)
	}
	s := h.batches[0].Security
	if s.Ecosystem != "Debian:12" || len(s.Packages) != 2 {
		t.Fatalf("%+v", s)
	}
	// nothing due now
	buf.Push(payload.Sample{TS: 2000, M: map[string]float64{"cpu": 1}})
	Flush(context.Background(), o)
	if h.batches[2].Security != nil {
		t.Fatal("no new report without a change")
	}
}

func TestFlushKeepsSecurityWhenSendFailsAndHonoursNeedPackages(t *testing.T) {
	h := &secHub{fail: true}
	srv := httptest.NewServer(h)
	defer srv.Close()
	al, _ := audit.Open(t.TempDir()+"/a.log", 1<<20)
	sr := newSecRunner()
	sr.Refresh(context.Background())
	buf := buffer.New(500)
	buf.Push(payload.Sample{TS: 1000, M: map[string]float64{"cpu": 1}})
	o := Options{Client: &send.Client{BaseURL: srv.URL, Token: "t"}, Buffer: buf, Audit: al, Security: sr, Events: &Events{}, Now: time.Now}
	if _, err := Flush(context.Background(), o); err == nil {
		t.Fatal("503 must fail")
	}
	h.fail, h.need = false, true
	Flush(context.Background(), o)
	if len(h.batches) != 1 || h.batches[0].Security == nil || len(h.batches[0].Security.Packages) != 2 {
		t.Fatalf("the report must be retried: %+v", h.batches)
	}
	// the hub asked for packages: the next report has them even without a change
	h.need = false
	buf.Push(payload.Sample{TS: 1030, M: map[string]float64{"cpu": 1}})
	Flush(context.Background(), o)
	if len(h.batches) != 2 || h.batches[1].Security == nil || len(h.batches[1].Security.Packages) != 2 {
		t.Fatalf("%+v", h.batches)
	}
}
