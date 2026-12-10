package run

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/agent/actions"
	"github.com/Daniumite/echogard-agent/internal/agent/audit"
	"github.com/Daniumite/echogard-agent/internal/agent/buffer"
	"github.com/Daniumite/echogard-agent/internal/agent/runbook"
	"github.com/Daniumite/echogard-agent/internal/agent/send"
	"github.com/Daniumite/echogard-agent/internal/payload"
)

type actHub struct {
	mu      sync.Mutex
	batches []payload.Batch
	reply   string
	results chan string
}

func (h *actHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch r.URL.Path {
	case "/v1/ingest":
		var b payload.Batch
		payload.Decode(r.Body, &b)
		h.batches = append(h.batches, b)
		if h.reply != "" {
			w.Write([]byte(h.reply))
			return
		}
		w.Write([]byte(`{"config_version":1,"accepted":1}`))
	default: // /v1/agent/runs/{id}/started|result
		select {
		case h.results <- r.URL.Path:
		default:
		}
		w.WriteHeader(204)
	}
}

func newActOptions(t *testing.T, h *actHub) (Options, *buffer.Buffer) {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	client := &send.Client{BaseURL: srv.URL, Token: "t"}
	nonces, err := runbook.OpenNonces(filepath.Join(t.TempDir(), "n"), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nonces.Close() })
	al, _ := audit.Open(filepath.Join(t.TempDir(), "a.log"), 1<<20)
	svc := &actions.Service{
		Engine: &runbook.Engine{Dir: t.TempDir(), ServerID: "srv_1", Nonces: nonces},
		API:    client, Audit: al, Logf: t.Logf,
	}
	buf := buffer.New(500)
	buf.Push(payload.Sample{TS: 1000, M: map[string]float64{"cpu": 1}})
	return Options{Client: client, Buffer: buf, Audit: al, Actions: svc, Events: &Events{}, Now: time.Now}, buf
}

func TestFlushSendsCatalogOnceAndAgainWhenHubAsks(t *testing.T) {
	h := &actHub{results: make(chan string, 4)}
	o, buf := newActOptions(t, h)
	if _, err := Flush(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if len(h.batches) != 1 || h.batches[0].Actions == nil || h.batches[0].Actions.Enabled || h.batches[0].Actions.Hash == "" {
		t.Fatalf("the first batch carries the catalog (not enabled without the folders): %+v", h.batches)
	}
	buf.Push(payload.Sample{TS: 1030, M: map[string]float64{"cpu": 1}})
	h.reply = `{"config_version":1,"accepted":1,"need_actions":true}`
	Flush(context.Background(), o)
	if len(h.batches) != 2 || h.batches[1].Actions != nil {
		t.Fatalf("an unchanged catalog is not sent again: %+v", h.batches)
	}
	buf.Push(payload.Sample{TS: 1060, M: map[string]float64{"cpu": 1}})
	Flush(context.Background(), o)
	if len(h.batches) != 3 || h.batches[2].Actions == nil {
		t.Fatalf("the hub asked, the catalog is sent again: %+v", h.batches)
	}
}

func TestFlushHandlesRunsFromIngestReply(t *testing.T) {
	h := &actHub{results: make(chan string, 4)}
	h.reply = `{"config_version":1,"accepted":1,"runs":[{"id":"run_x","request":"e30=","signature":"AA=="}]}`
	o, _ := newActOptions(t, h)
	if _, err := Flush(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-h.results:
		if p != "/v1/agent/runs/run_x/result" { // actions are not enabled here: rejected at once
			t.Fatalf("path %s", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the delivered run was not handled")
	}
}
