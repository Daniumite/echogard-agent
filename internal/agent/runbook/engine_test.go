package runbook

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

func (f *fixture) simple() {
	f.action("restart-nginx", "read", f.script("r.sh", `echo "args: $*"`), `args:
  - name: service
    values: [nginx, php8.3-fpm]
`)
}

func TestEngineHappyPathWithExactAppBytes(t *testing.T) {
	f := newFixture(t)
	f.simple()
	e := f.engine(RoleAgent, "nonces")
	// Exactly what JSONSerialization(.sortedKeys, .withoutEscapingSlashes)
	// produces: sorted keys, no spaces, slashes as they are.
	req := []byte(`{"action":"restart-nginx","args":{"service":"nginx"},"expires_at":1800000165,"issued_at":1800000045,"key":"` + f.phone.fp + `","nonce":"9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c","server_id":"srv_test1","v":1}`)
	out := e.Run(context.Background(), req, f.phone.sign(t, req))
	if out.Result.Status != "ok" || out.Result.Output != "args: nginx\n" || out.Result.ExitCode != 0 {
		t.Fatalf("%+v", out.Result)
	}
	if out.Req.Action != "restart-nginx" || out.Req.Key != f.phone.fp || out.Req.Nonce != "9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c" {
		t.Fatalf("%+v", out.Req)
	}
}

func rejected(t *testing.T, out Outcome, reason string) {
	t.Helper()
	if out.Result.Status != payload.RunRejected || out.Result.Reason != reason {
		t.Fatalf("want rejected/%q, got %+v", reason, out.Result)
	}
}

func TestEngineRejections(t *testing.T) {
	f := newFixture(t)
	f.simple()
	ctx := context.Background()
	e := f.engine(RoleAgent, "nonces")
	argsOK := `{"service":"nginx"}`

	t.Run("tampered bytes", func(t *testing.T) {
		req, sig := f.signed("restart-nginx", argsOK)
		tampered := []byte(strings.Replace(string(req), `"service":"nginx"`, `"service":"php8.3-fpm"`, 1))
		rejected(t, e.Run(ctx, tampered, sig), payload.ReasonBadSignature)
		// a re-serialised copy (extra space) has different bytes too
		spaced := []byte(strings.Replace(string(req), `"v":1}`, `"v": 1}`, 1))
		rejected(t, e.Run(ctx, spaced, sig), payload.ReasonBadSignature)
	})
	t.Run("signature from another key", func(t *testing.T) {
		req, _ := f.signed("restart-nginx", argsOK)
		rejected(t, e.Run(ctx, req, newPhone(t).sign(t, req)), payload.ReasonBadSignature)
	})
	t.Run("garbage signature", func(t *testing.T) {
		req, _ := f.signed("restart-nginx", argsOK)
		rejected(t, e.Run(ctx, req, []byte("not der")), payload.ReasonBadSignature)
		rejected(t, e.Run(ctx, req, nil), payload.ReasonBadSignature)
		rejected(t, e.Run(ctx, req, make([]byte, 300)), payload.ReasonBadSignature)
	})
	t.Run("unknown device", func(t *testing.T) {
		stranger := newPhone(t)
		req := requestBytes(testServer, "restart-nginx", argsOK, nextNonce(), testNow-5, testNow+100, stranger.fp)
		rejected(t, e.Run(ctx, req, stranger.sign(t, req)), payload.ReasonUnknownDevice)
		req = requestBytes(testServer, "restart-nginx", argsOK, nextNonce(), testNow-5, testNow+100, "../../etc/passwd")
		rejected(t, e.Run(ctx, req, stranger.sign(t, req)), payload.ReasonUnknownDevice)
	})
	t.Run("not json", func(t *testing.T) {
		b := []byte("hello")
		rejected(t, e.Run(ctx, b, f.phone.sign(t, b)), payload.ReasonBadSignature)
	})
	t.Run("too large", func(t *testing.T) {
		b := []byte(`{"key":"` + f.phone.fp + `","pad":"` + strings.Repeat("a", 2100) + `"}`)
		rejected(t, e.Run(ctx, b, f.phone.sign(t, b)), payload.ReasonBadSignature)
	})
	t.Run("wrong version", func(t *testing.T) {
		req := []byte(strings.Replace(string(requestBytes(testServer, "restart-nginx", argsOK, nextNonce(), testNow-5, testNow+100, f.phone.fp)), `"v":1`, `"v":2`, 1))
		rejected(t, e.Run(ctx, req, f.phone.sign(t, req)), payload.ReasonBadSignature)
	})
	t.Run("wrong server", func(t *testing.T) {
		req := requestBytes("srv_other", "restart-nginx", argsOK, nextNonce(), testNow-5, testNow+100, f.phone.fp)
		rejected(t, e.Run(ctx, req, f.phone.sign(t, req)), payload.ReasonWrongServer)
	})
	t.Run("expired and not yet valid", func(t *testing.T) {
		old := requestBytes(testServer, "restart-nginx", argsOK, nextNonce(), testNow-300, testNow-181, f.phone.fp)
		rejected(t, e.Run(ctx, old, f.phone.sign(t, old)), payload.ReasonExpired)
		future := requestBytes(testServer, "restart-nginx", argsOK, nextNonce(), testNow+31, testNow+100, f.phone.fp)
		rejected(t, e.Run(ctx, future, f.phone.sign(t, future)), payload.ReasonExpired)
		longLived := requestBytes(testServer, "restart-nginx", argsOK, nextNonce(), testNow-5, testNow+200, f.phone.fp)
		rejected(t, e.Run(ctx, longLived, f.phone.sign(t, longLived)), payload.ReasonExpired)
		backwards := requestBytes(testServer, "restart-nginx", argsOK, nextNonce(), testNow+10, testNow-10, f.phone.fp)
		rejected(t, e.Run(ctx, backwards, f.phone.sign(t, backwards)), payload.ReasonExpired)
	})
	t.Run("clock slack of 30 seconds", func(t *testing.T) {
		edgeLate := requestBytes(testServer, "restart-nginx", argsOK, nextNonce(), testNow-150, testNow-30, f.phone.fp)
		if out := e.Run(ctx, edgeLate, f.phone.sign(t, edgeLate)); out.Result.Status != "ok" {
			t.Fatalf("%+v", out.Result)
		}
		edgeEarly := requestBytes(testServer, "restart-nginx", argsOK, nextNonce(), testNow+30, testNow+100, f.phone.fp)
		if out := e.Run(ctx, edgeEarly, f.phone.sign(t, edgeEarly)); out.Result.Status != "ok" {
			t.Fatalf("%+v", out.Result)
		}
	})
	t.Run("replayed", func(t *testing.T) {
		req, sig := f.signed("restart-nginx", argsOK)
		if out := e.Run(ctx, req, sig); out.Result.Status != "ok" {
			t.Fatalf("%+v", out.Result)
		}
		rejected(t, e.Run(ctx, req, sig), payload.ReasonReplayed)
	})
	t.Run("unknown action", func(t *testing.T) {
		req, sig := f.signed("format-disk", `{}`)
		rejected(t, e.Run(ctx, req, sig), payload.ReasonUnknownAction)
	})
	t.Run("bad args", func(t *testing.T) {
		for _, args := range []string{`{}`, `{"service":"apache2"}`, `{"service":"nginx","extra":"x"}`, `{"other":"nginx"}`, `{"service":"nginx; rm -rf /"}`, `{"service":"NGINX"}`} {
			req, sig := f.signed("restart-nginx", args)
			rejected(t, e.Run(ctx, req, sig), payload.ReasonBadArgs)
		}
		// args that are not strings do not parse after the signature: bad args is not claimed, the request is malformed
		req, sig := f.signed("restart-nginx", `{"service":1}`)
		rejected(t, e.Run(ctx, req, sig), payload.ReasonBadSignature)
	})
	t.Run("a rejected request still burns its nonce", func(t *testing.T) {
		req, sig := f.signed("restart-nginx", `{"service":"apache2"}`)
		rejected(t, e.Run(ctx, req, sig), payload.ReasonBadArgs)
		rejected(t, e.Run(ctx, req, sig), payload.ReasonReplayed)
	})
}

func TestEngineActionsDisabledWithoutFolders(t *testing.T) {
	f := newFixture(t)
	f.simple()
	e := f.engine(RoleAgent, "nonces")
	req, sig := f.signed("restart-nginx", `{"service":"nginx"}`)
	os.RemoveAll(filepath.Join(f.dir, DevicesDir))
	rejected(t, e.Run(context.Background(), req, sig), payload.ReasonActionsDisabled)
}

func TestEngineWriteActionNeedsRunnerAndRunnerRefusesRead(t *testing.T) {
	f := newFixture(t)
	f.action("fix", "write", f.script("w.sh", "echo fixed\n"), "")
	f.action("look", "read", f.script("r.sh", "echo looked\n"), "")

	agent := f.engine(RoleAgent, "agent-nonces")
	req, sig := f.signed("fix", `{}`)
	rejected(t, agent.Run(context.Background(), req, sig), payload.ReasonActionsDisabled) // no runner configured

	runner := f.engine(RoleRunner, "runner-nonces")
	req, sig = f.signed("look", `{}`)
	rejected(t, runner.Run(context.Background(), req, sig), payload.ReasonUnknownAction) // root never runs read actions
	req, sig = f.signed("fix", `{}`)
	if out := runner.Run(context.Background(), req, sig); out.Result.Status != "ok" || out.Result.Output != "fixed\n" {
		t.Fatalf("%+v", out.Result)
	}

	// the agent never runs a write action itself: it forwards
	var forwarded int
	agent.Forward = func(ctx context.Context, r, s []byte, d time.Duration) (payload.RunResult, error) {
		forwarded++
		return payload.RunResult{Status: "ok", Output: "from runner"}, nil
	}
	req, sig = f.signed("fix", `{}`)
	if out := agent.Run(context.Background(), req, sig); out.Result.Output != "from runner" || forwarded != 1 {
		t.Fatalf("%+v %d", out.Result, forwarded)
	}
	// a runner that cannot be reached is a failure, not a local run
	agent.Forward = func(context.Context, []byte, []byte, time.Duration) (payload.RunResult, error) {
		return payload.RunResult{}, os.ErrNotExist
	}
	req, sig = f.signed("fix", `{}`)
	if out := agent.Run(context.Background(), req, sig); out.Result.Status != "failed" || !strings.Contains(out.Result.Reason, "root runner") {
		t.Fatalf("%+v", out.Result)
	}
}

func TestEngineOnStartAndSerialPerAction(t *testing.T) {
	f := newFixture(t)
	f.action("slow", "read", f.script("s.sh", "sleep 1\necho done\n"), "")
	e := f.engine(RoleAgent, "nonces")
	started := make(chan string, 4)
	e.OnStart = func(r Request) { started <- r.Nonce }
	done := make(chan Outcome, 2)
	for i := 0; i < 2; i++ {
		req, sig := f.signed("slow", `{}`)
		go func() { done <- e.Run(context.Background(), req, sig) }()
	}
	t0 := time.Now()
	<-started
	select {
	case <-started:
		t.Fatal("the second run of the same action started while the first was running")
	case <-time.After(400 * time.Millisecond):
	}
	<-done
	<-done
	if time.Since(t0) < 1900*time.Millisecond {
		t.Fatalf("runs overlapped: %v", time.Since(t0))
	}
}

func TestLimiterAtMostTwoAtOnce(t *testing.T) {
	l := NewLimiter(2)
	ctx := context.Background()
	r1, _ := l.Acquire(ctx, "a")
	r2, _ := l.Acquire(ctx, "b")
	c, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if _, err := l.Acquire(c, "c"); err == nil {
		t.Fatal("third concurrent run was allowed")
	}
	r1()
	r3, err := l.Acquire(ctx, "c")
	if err != nil {
		t.Fatal(err)
	}
	r2()
	r3()
	// the cancelled attempt did not leak the per-action slot
	r4, err := l.Acquire(ctx, "c")
	if err != nil {
		t.Fatal(err)
	}
	r4()
}

func TestNonceStorePersistsAndExpires(t *testing.T) {
	path := filepath.Join(t.TempDir(), "n", "nonces")
	s, err := OpenNonces(path, 1000)
	if err != nil {
		t.Fatal(err)
	}
	n := "0123456789abcdef0123456789abcdef"
	if ok, err := s.Use(n, 1100, 1000); !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	if ok, _ := s.Use(n, 1100, 1001); ok {
		t.Fatal("replay accepted")
	}
	s.Close()
	s, err = OpenNonces(path, 1050) // after a restart
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if ok, _ := s.Use(n, 1100, 1050); ok {
		t.Fatal("replay accepted after restart")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	s.Close()
	s, _ = OpenNonces(path, 1200) // expired entries are forgotten
	defer s.Close()
	if s.Len() != 0 {
		t.Fatalf("len %d", s.Len())
	}
	if ok, _ := s.Use(n, 1300, 1200); !ok {
		t.Fatal("an expired nonce may be recorded again")
	}
}

func TestAgentAndRunnerKeepSeparateNonceStores(t *testing.T) {
	f := newFixture(t)
	f.action("fix", "write", f.script("w.sh", "echo fixed\n"), "")
	agent := f.engine(RoleAgent, "agent")
	runner := f.engine(RoleRunner, "runner")
	req, sig := f.signed("fix", `{}`)
	agent.Forward = func(ctx context.Context, r, s []byte, d time.Duration) (payload.RunResult, error) {
		return runner.Run(ctx, r, s).Result, nil
	}
	if out := agent.Run(context.Background(), req, sig); out.Result.Status != "ok" {
		t.Fatalf("%+v", out.Result)
	}
	// a compromised agent forwarding the same bytes again: the runner's own store refuses it
	rejected(t, runner.Run(context.Background(), req, sig), payload.ReasonReplayed)
	// and the agent refuses it first
	rejected(t, agent.Run(context.Background(), req, sig), payload.ReasonReplayed)
}
