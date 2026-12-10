package send

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

func TestRunEndpoints(t *testing.T) {
	var gotPath, gotAuth string
	var gotResult payload.RunResult
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.Method+" "+r.URL.Path, r.Header.Get("Authorization")
		if status != http.StatusOK && status != http.StatusNoContent {
			w.WriteHeader(status)
			return
		}
		switch r.URL.Path {
		case "/v1/agent/runs":
			w.Write([]byte(`{"runs":[{"id":"run_1","request":"cg==","signature":"cw=="}]}`))
		case "/v1/agent/runs/run_1/result":
			json.NewDecoder(r.Body).Decode(&gotResult)
			w.WriteHeader(204)
		default:
			w.WriteHeader(204)
		}
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, Token: "tok"}
	ctx := context.Background()
	runs, err := c.PollRuns(ctx)
	if err != nil || len(runs) != 1 || runs[0].ID != "run_1" || gotPath != "GET /v1/agent/runs" || gotAuth != "Bearer tok" {
		t.Fatalf("%v %v %s %s", runs, err, gotPath, gotAuth)
	}
	if err := c.RunStarted(ctx, "run_1"); err != nil || gotPath != "POST /v1/agent/runs/run_1/started" {
		t.Fatalf("%v %s", err, gotPath)
	}
	if err := c.RunResult(ctx, "run_1", payload.RunResult{Status: "ok", Output: "hi"}); err != nil || gotResult.Output != "hi" || gotPath != "POST /v1/agent/runs/run_1/result" {
		t.Fatalf("%v %+v", err, gotResult)
	}
	status = 401
	if _, err := c.PollRuns(ctx); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("%v", err)
	}
	status = 429
	var ra *RetryAfterError
	if _, err := c.PollRuns(ctx); !errors.As(err, &ra) {
		t.Fatalf("%v", err)
	}
	status = 404
	var se *StatusError
	if err := c.RunResult(ctx, "run_1", payload.RunResult{Status: "ok"}); !errors.As(err, &se) || se.Code != 404 {
		t.Fatalf("%v", err)
	}
}
