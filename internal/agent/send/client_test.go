package send

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

func TestIngestSendsGzipWithToken(t *testing.T) {
	var got payload.Batch
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ingest" || r.Header.Get("Authorization") != "Bearer t" || r.Header.Get("Content-Encoding") != "gzip" {
			t.Errorf("bad request: %s %v", r.URL.Path, r.Header)
		}
		if err := payload.Decode(r.Body, &got); err != nil {
			t.Error(err)
		}
		w.Write([]byte(`{"config_version":1,"accepted":1}`))
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL + "/", Token: "t"}
	resp, err := c.Ingest(context.Background(), &payload.Batch{V: 1, Samples: []payload.Sample{{TS: 5}}})
	if err != nil || resp.Accepted != 1 {
		t.Fatalf("resp=%+v err=%v", resp, err)
	}
	if len(got.Samples) != 1 || got.Samples[0].TS != 5 {
		t.Fatalf("server got %+v", got)
	}
}

func statusServer(code int, hdr map[string]string, body string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range hdr {
			w.Header().Set(k, v)
		}
		w.WriteHeader(code)
		w.Write([]byte(body))
	}))
}

func TestIngestErrors(t *testing.T) {
	b := &payload.Batch{V: 1}
	s := statusServer(401, nil, "")
	defer s.Close()
	if _, err := (&Client{BaseURL: s.URL}).Ingest(context.Background(), b); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("want ErrUnauthorized, got %v", err)
	}
	s2 := statusServer(429, map[string]string{"Retry-After": "7"}, "")
	defer s2.Close()
	_, err := (&Client{BaseURL: s2.URL}).Ingest(context.Background(), b)
	var ra *RetryAfterError
	if !errors.As(err, &ra) || ra.After != 7*time.Second {
		t.Fatalf("want retry 7s, got %v", err)
	}
	s3 := statusServer(500, nil, "")
	defer s3.Close()
	if _, err := (&Client{BaseURL: s3.URL}).Ingest(context.Background(), b); err == nil {
		t.Fatal("want error on 500")
	}
}

func TestEnroll(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req payload.EnrollRequest
		json.NewDecoder(r.Body).Decode(&req)
		if req.Code != "ABCD2345" {
			w.WriteHeader(404)
			w.Write([]byte(`{"error":"invalid or expired code"}`))
			return
		}
		w.Write([]byte(`{"server_id":"s1","token":"tok"}`))
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL}
	resp, err := c.Enroll(context.Background(), payload.EnrollRequest{Code: "ABCD2345"})
	if err != nil || resp.ServerID != "s1" || resp.Token != "tok" {
		t.Fatalf("resp=%+v err=%v", resp, err)
	}
	_, err = c.Enroll(context.Background(), payload.EnrollRequest{Code: "NOPE"})
	if err == nil || !strings.Contains(err.Error(), "invalid or expired code") {
		t.Fatalf("want server message, got %v", err)
	}
}

func TestEnrollPlanLimitHasPlainMessage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(402)
		w.Write([]byte(`{"error":"server limit reached for this plan"}`))
	}))
	defer srv.Close()
	_, err := (&Client{BaseURL: srv.URL}).Enroll(context.Background(), payload.EnrollRequest{Code: "F-ABCD2345"})
	if !errors.Is(err, ErrPlanLimit) || err.Error() != "server limit reached for this plan" {
		t.Fatalf("got %v", err)
	}
}
