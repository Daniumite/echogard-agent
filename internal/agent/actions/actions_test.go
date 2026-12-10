package actions

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/agent/audit"
	"github.com/Daniumite/echogard-agent/internal/agent/runbook"
	"github.com/Daniumite/echogard-agent/internal/payload"
)

const server = "srv_agent1"

type fakeAPI struct {
	mu      sync.Mutex
	polls   int
	queue   [][]payload.RunDelivery
	started []string
	results map[string]payload.RunResult
	got     chan string
}

func newAPI() *fakeAPI {
	return &fakeAPI{results: map[string]payload.RunResult{}, got: make(chan string, 10)}
}

func (a *fakeAPI) PollRuns(ctx context.Context) ([]payload.RunDelivery, error) {
	a.mu.Lock()
	a.polls++
	var out []payload.RunDelivery
	if len(a.queue) > 0 {
		out, a.queue = a.queue[0], a.queue[1:]
		a.mu.Unlock()
		return out, nil
	}
	a.mu.Unlock()
	select { // an empty long poll
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(50 * time.Millisecond):
		return nil, nil
	}
}
func (a *fakeAPI) RunStarted(ctx context.Context, id string) error {
	a.mu.Lock()
	a.started = append(a.started, id)
	a.mu.Unlock()
	return nil
}
func (a *fakeAPI) RunResult(ctx context.Context, id string, r payload.RunResult) error {
	a.mu.Lock()
	a.results[id] = r
	a.mu.Unlock()
	a.got <- id
	return nil
}

type env struct {
	t     *testing.T
	dir   string
	key   *ecdsa.PrivateKey
	fp    string
	svc   *Service
	api   *fakeAPI
	audit string
	now   time.Time
	n     int
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	e := &env{t: t, dir: dir, api: newAPI(), now: time.Unix(1_800_000_050, 0)}
	for _, d := range []string{runbook.ActionsDir, runbook.DevicesDir} {
		os.Mkdir(filepath.Join(dir, d), 0o755)
		os.Chmod(filepath.Join(dir, d), 0o755)
	}
	trust := runbook.TrustUID(uint32(os.Getuid()))
	e.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	raw, _ := e.key.PublicKey.Bytes()
	if _, err := runbook.PairDevice(filepath.Join(dir, runbook.DevicesDir), base64.RawURLEncoding.EncodeToString(raw), "phone", e.now, trust); err != nil {
		t.Fatal(err)
	}
	e.fp = runbook.Fingerprint(raw)
	nonces, err := runbook.OpenNonces(filepath.Join(t.TempDir(), "n"), e.now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nonces.Close() })
	e.audit = filepath.Join(t.TempDir(), "audit.log")
	al, err := audit.Open(e.audit, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	e.svc = &Service{
		Engine: &runbook.Engine{Dir: dir, ServerID: server, Trust: trust, Nonces: nonces, Now: func() time.Time { return e.now }, Role: runbook.RoleAgent},
		API:    e.api, Audit: al, Logf: t.Logf, Now: func() time.Time { return e.now },
		IdleWait: 20 * time.Millisecond, PollRetry: 10 * time.Millisecond,
	}
	return e
}

func (e *env) action(name, mode, body string) {
	e.t.Helper()
	cmd := filepath.Join(e.t.TempDir(), name+".sh")
	os.WriteFile(cmd, []byte("#!/bin/sh\n"+body), 0o755)
	os.Chmod(cmd, 0o755)
	y := fmt.Sprintf("name: %s\ntitle: T %s\nmode: %s\ncommand: %s\n", name, name, mode, cmd)
	p := filepath.Join(e.dir, runbook.ActionsDir, name+".yml")
	os.WriteFile(p, []byte(y), 0o644)
	os.Chmod(p, 0o644)
}

func (e *env) delivery(id, action string) payload.RunDelivery {
	e.n++
	req := []byte(fmt.Sprintf(`{"action":"%s","args":{},"expires_at":%d,"issued_at":%d,"key":"%s","nonce":"%032x","server_id":"%s","v":1}`,
		action, e.now.Unix()+100, e.now.Unix()-10, e.fp, e.n, server))
	h := sha256.Sum256(req)
	sig, _ := ecdsa.SignASN1(rand.Reader, e.key, h[:])
	return payload.RunDelivery{ID: id, Request: base64.StdEncoding.EncodeToString(req), Signature: base64.StdEncoding.EncodeToString(sig)}
}

func (e *env) wait(id string) payload.RunResult {
	e.t.Helper()
	select {
	case got := <-e.api.got:
		if got != id {
			e.t.Fatalf("result for %s, want %s", got, id)
		}
	case <-time.After(10 * time.Second):
		e.t.Fatal("no result posted")
	}
	e.api.mu.Lock()
	defer e.api.mu.Unlock()
	return e.api.results[id]
}

func TestCatalogSentAtStartAndOnChangeOnly(t *testing.T) {
	e := newEnv(t)
	e.action("look", "read", "echo hi\n")
	c := e.svc.Take()
	if c == nil || !c.Enabled || len(c.Actions) != 1 || len(c.Devices) != 1 {
		t.Fatalf("%+v", c)
	}
	if again := e.svc.Take(); again == nil {
		t.Fatal("until the hub confirms, the catalog is offered again")
	}
	e.svc.Confirm(c, false)
	if e.svc.Take() == nil {
		t.Fatal("a failed send must be retried")
	}
	e.svc.Confirm(c, true)
	if e.svc.Take() != nil {
		t.Fatal("unchanged catalog sent again")
	}
	// an edit in place is noticed after the refresh interval, not before
	p := filepath.Join(e.dir, runbook.ActionsDir, "look.yml")
	y, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(y), "title: T look", "title: T edited", 1)), 0o644)
	e.now = e.now.Add(time.Minute)
	if e.svc.Take() != nil {
		t.Fatal("files were re-read too early")
	}
	e.now = e.now.Add(5 * time.Minute)
	c2 := e.svc.Take()
	if c2 == nil || c2.Actions[0].Title != "T edited" {
		t.Fatalf("%+v", c2)
	}
	e.svc.Confirm(c2, true)
	// a new file (an action or a pairing) is noticed at once
	e.action("second", "read", "echo 2\n")
	c3 := e.svc.Take()
	if c3 == nil || len(c3.Actions) != 2 {
		t.Fatalf("new action not noticed: %+v", c3)
	}
	e.svc.Confirm(c3, true)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	raw, _ := key.PublicKey.Bytes()
	if _, err := runbook.PairDevice(filepath.Join(e.dir, runbook.DevicesDir), base64.RawURLEncoding.EncodeToString(raw), "ipad", e.now, runbook.TrustUID(uint32(os.Getuid()))); err != nil {
		t.Fatal(err)
	}
	c4 := e.svc.Take()
	if c4 == nil || len(c4.Devices) != 2 {
		t.Fatalf("new pairing not noticed: %+v", c4)
	}
	e.svc.Confirm(c4, true)
	// the hub asks
	e.svc.NeedCatalog()
	if e.svc.Take() == nil {
		t.Fatal("hub request ignored")
	}
}

func TestCatalogDisabledWithoutFolders(t *testing.T) {
	e := newEnv(t)
	os.RemoveAll(filepath.Join(e.dir, runbook.DevicesDir))
	c := e.svc.Take()
	if c == nil || c.Enabled || len(c.Actions) != 0 {
		t.Fatalf("%+v", c)
	}
	if e.svc.HasActions() {
		t.Fatal("no actions expected")
	}
}

func TestHandleRunsReadActionAndReports(t *testing.T) {
	e := newEnv(t)
	e.action("look", "read", "echo secret-output\nexit 0\n")
	e.svc.Handle(context.Background(), []payload.RunDelivery{e.delivery("run_1", "look")})
	r := e.wait("run_1")
	if r.Status != "ok" || r.Output != "secret-output\n" {
		t.Fatalf("%+v", r)
	}
	e.api.mu.Lock()
	started := append([]string(nil), e.api.started...)
	e.api.mu.Unlock()
	if len(started) != 1 || started[0] != "run_1" {
		t.Fatalf("started %v", started)
	}
	b, _ := os.ReadFile(e.audit)
	line := string(b)
	for _, want := range []string{`"kind":"run"`, `"action":"look"`, `"device":"` + e.fp + `"`, `"status":"ok"`, `"nonce"`, `"duration_ms"`, `"exit_code":0`} {
		if !strings.Contains(line, want) {
			t.Errorf("audit lacks %s: %s", want, line)
		}
	}
	if strings.Contains(line, "secret-output") {
		t.Fatal("output must never be written to the audit log")
	}
}

func TestHandleRejectionsAreAuditedAndReported(t *testing.T) {
	e := newEnv(t)
	e.action("look", "read", "echo hi\n")
	d := e.delivery("run_bad", "look")
	d.Signature = base64.StdEncoding.EncodeToString([]byte("garbage"))
	e.svc.Handle(context.Background(), []payload.RunDelivery{d, {ID: "run_b64", Request: "!!", Signature: "!!"}})
	got := map[string]payload.RunResult{}
	for i := 0; i < 2; i++ {
		select {
		case id := <-e.api.got:
			e.api.mu.Lock()
			got[id] = e.api.results[id]
			e.api.mu.Unlock()
		case <-time.After(10 * time.Second):
			t.Fatal("timeout")
		}
	}
	for _, id := range []string{"run_bad", "run_b64"} {
		if got[id].Status != "rejected" || got[id].Reason != "bad signature" {
			t.Errorf("%s: %+v", id, got[id])
		}
	}
	if len(e.api.started) != 0 {
		t.Fatalf("a rejected run must not be reported as started: %v", e.api.started)
	}
	b, _ := os.ReadFile(e.audit)
	if strings.Count(string(b), `"kind":"run"`) != 2 || !strings.Contains(string(b), `"reason":"bad signature"`) {
		t.Fatalf("audit: %s", b)
	}
}

func TestHandleSkipsDuplicateDelivery(t *testing.T) {
	e := newEnv(t)
	e.action("look", "read", "sleep 1\necho hi\n")
	d := e.delivery("run_dup", "look")
	e.svc.Handle(context.Background(), []payload.RunDelivery{d})
	e.svc.Handle(context.Background(), []payload.RunDelivery{d})
	e.wait("run_dup")
	time.Sleep(200 * time.Millisecond)
	select {
	case <-e.api.got:
		t.Fatal("the same run was reported twice")
	default:
	}
	e.svc.Handle(context.Background(), []payload.RunDelivery{d}) // finished, still remembered
	time.Sleep(200 * time.Millisecond)
	select {
	case <-e.api.got:
		t.Fatal("a finished run was run again")
	default:
	}
}

func TestPollOnlyWhenActionsExistAndHandlesRuns(t *testing.T) {
	e := newEnv(t)
	e.svc.Now, e.svc.Refresh = time.Now, 10*time.Millisecond // the service re-reads files quickly; the engine keeps its fixed clock
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.svc.Poll(ctx) }()
	time.Sleep(300 * time.Millisecond)
	e.api.mu.Lock()
	n := e.api.polls
	e.api.mu.Unlock()
	if n != 0 {
		t.Fatalf("polled %d times with no actions", n)
	}
	e.action("look", "read", "echo polled\n")
	time.Sleep(100 * time.Millisecond) // the poller notices the new file
	e.api.mu.Lock()
	e.api.queue = [][]payload.RunDelivery{{e.delivery("run_poll", "look")}}
	e.api.mu.Unlock()
	r := e.wait("run_poll")
	if r.Status != "ok" || r.Output != "polled\n" {
		t.Fatalf("%+v", r)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected the context error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("poller did not stop")
	}
}
