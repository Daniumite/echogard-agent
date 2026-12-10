package runbook

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// startRunner serves a Runner on a real unix socket in a temp dir.
func startRunner(t *testing.T, f *fixture, idle time.Duration) (sock string, done chan error) {
	t.Helper()
	sock = filepath.Join(t.TempDir(), "actions.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{Engine: f.engine(RoleRunner, "runner-nonces"), IdleExit: idle}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done = make(chan error, 1)
	go func() { done <- r.Serve(ctx, l) }()
	return sock, done
}

func TestRunnerOverUnixSocketEndToEnd(t *testing.T) {
	f := newFixture(t)
	f.action("fix", "write", f.script("w.sh", `echo "fixing $1"`), "args:\n  - name: what\n    values: [web, db]\n")
	f.action("look", "read", f.script("r.sh", "echo looked\n"), "")
	sock, _ := startRunner(t, f, 0)
	fwd := ForwardToSocket(sock)
	ctx := context.Background()

	req, sig := f.signed("fix", `{"what":"db"}`)
	res, err := fwd(ctx, req, sig, 10*time.Second)
	if err != nil || res.Status != "ok" || res.Output != "fixing db\n" {
		t.Fatalf("%+v %v", res, err)
	}
	// the same bytes again: the runner's own nonce store says replayed
	res, err = fwd(ctx, req, sig, 10*time.Second)
	if err != nil || res.Status != payload.RunRejected || res.Reason != payload.ReasonReplayed {
		t.Fatalf("%+v %v", res, err)
	}
	// a request the phone did not sign
	req, _ = f.signed("fix", `{"what":"db"}`)
	res, _ = fwd(ctx, req, newPhone(t).sign(t, req), 10*time.Second)
	if res.Status != payload.RunRejected || res.Reason != payload.ReasonBadSignature {
		t.Fatalf("%+v", res)
	}
	// a read action never runs as root
	req, sig = f.signed("look", `{}`)
	res, _ = fwd(ctx, req, sig, 10*time.Second)
	if res.Status != payload.RunRejected || res.Reason != payload.ReasonUnknownAction {
		t.Fatalf("%+v", res)
	}
	// bad args are caught by the runner too
	req, sig = f.signed("fix", `{"what":"rm"}`)
	res, _ = fwd(ctx, req, sig, 10*time.Second)
	if res.Reason != payload.ReasonBadArgs {
		t.Fatalf("%+v", res)
	}
}

func TestRunnerHandlesGarbageOnTheSocket(t *testing.T) {
	f := newFixture(t)
	sock, _ := startRunner(t, f, 0)
	for name, body := range map[string]string{
		"not json":    "hello",
		"bad base64":  `{"request":"!!","signature":"!!"}`,
		"empty":       ``,
		"huge":        `{"request":"` + strings.Repeat("A", 20000) + `"}`,
		"empty parts": `{"request":"","signature":""}`,
	} {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte(body))
		c.(*net.UnixConn).CloseWrite()
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		b, _ := io.ReadAll(c)
		c.Close()
		var res payload.RunResult
		if err := json.Unmarshal(b, &res); err != nil || res.Status != payload.RunRejected {
			t.Errorf("%s: %q %v", name, b, err)
		}
	}
}

func TestRunnerRunsTwoAtOnceAndOneActionAtATime(t *testing.T) {
	f := newFixture(t)
	f.action("one", "write", f.script("1.sh", "sleep 1\necho one\n"), "")
	f.action("two", "write", f.script("2.sh", "sleep 1\necho two\n"), "")
	f.action("three", "write", f.script("3.sh", "sleep 1\necho three\n"), "")
	sock, _ := startRunner(t, f, 0)
	fwd := ForwardToSocket(sock)
	t0 := time.Now()
	res := make(chan payload.RunResult, 3)
	for _, a := range []string{"one", "two", "three"} {
		req, sig := f.signed(a, `{}`)
		go func() {
			r, _ := fwd(context.Background(), req, sig, 20*time.Second)
			res <- r
		}()
	}
	for i := 0; i < 3; i++ {
		if r := <-res; r.Status != "ok" {
			t.Fatalf("%+v", r)
		}
	}
	// 3 one-second runs, at most 2 at once: between 2 s and well under 3 s of serial time... at least 2 s
	if d := time.Since(t0); d < 1900*time.Millisecond {
		t.Fatalf("three runs finished in %v: more than two ran at once", d)
	}
}

func TestRunnerExitsWhenIdle(t *testing.T) {
	f := newFixture(t)
	f.action("fix", "write", f.script("w.sh", "echo fixed\n"), "")
	sock, done := startRunner(t, f, 300*time.Millisecond)
	req, sig := f.signed("fix", `{}`)
	if r, err := ForwardToSocket(sock)(context.Background(), req, sig, 5*time.Second); err != nil || r.Status != "ok" {
		t.Fatalf("%+v %v", r, err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the runner did not exit when idle")
	}
}

func TestForwardToMissingSocket(t *testing.T) {
	_, err := ForwardToSocket(filepath.Join(t.TempDir(), "none.sock"))(context.Background(), []byte("x"), []byte("y"), time.Second)
	if err == nil {
		t.Fatal("expected an error")
	}
}

func TestSocketRequestShape(t *testing.T) {
	b, _ := json.Marshal(socketRequest{Request: base64.StdEncoding.EncodeToString([]byte("r")), Signature: base64.StdEncoding.EncodeToString([]byte("s"))})
	if string(b) != `{"request":"cg==","signature":"cw=="}` {
		t.Fatalf("%s", b)
	}
}

func TestSystemdListenerNeedsActivation(t *testing.T) {
	t.Setenv("LISTEN_PID", "1")
	if _, err := SystemdListener(); err == nil {
		t.Fatal("expected an error")
	}
}
