package runbook

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// installBytes builds a version-2 request the way the app does: keys sorted
// (Go sorts map keys), no spaces.
func (f *fixture) installBytes(spec payload.InstallSpec, server string) []byte {
	f.t.Helper()
	var specMap map[string]any
	b, _ := json.Marshal(spec)
	json.Unmarshal(b, &specMap)
	req := map[string]any{"v": 2, "op": "install", "server_id": server, "nonce": nextNonce(),
		"issued_at": testNow - 5, "expires_at": testNow + 115, "key": f.phone.fp, "install": specMap}
	out, err := json.Marshal(req)
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

func queueSpec() payload.InstallSpec {
	return payload.InstallSpec{Name: "queue-size", Title: "Queue size", Description: "Jobs waiting.", Mode: payload.ModeRead,
		Timeout: 30, Args: []payload.ActionArg{{Name: "queue", Values: []string{"default", "ocr"}}},
		Script: "#!/bin/sh\necho \"queue $1 has 3 jobs\"\n"}
}

// runnerPair is an agent engine that forwards to a runner engine in process.
func (f *fixture) runnerPair(scripts string) (agent, runner *Engine) {
	runner = f.engine(RoleRunner, "runner")
	runner.ScriptsDir = scripts
	agent = f.engine(RoleAgent, "agent")
	agent.ScriptsDir = scripts
	agent.Forward = func(ctx context.Context, req, sig []byte, _ time.Duration) (payload.RunResult, error) {
		return runner.Run(ctx, req, sig).Result, nil
	}
	return agent, runner
}

func TestInstallThroughRunnerThenRun(t *testing.T) {
	if !InstallSupported() {
		t.Skip("install is Linux only")
	}
	f := newFixture(t)
	scripts := filepath.Join(t.TempDir(), "echogard")
	agent, _ := f.runnerPair(scripts)

	req := f.installBytes(queueSpec(), testServer)
	out := agent.Run(context.Background(), req, f.phone.sign(t, req))
	if out.Result.Status != payload.RunOK || !strings.Contains(out.Result.Output, "Installed queue-size") {
		t.Fatalf("%+v", out.Result)
	}
	if out.Req.Action != "install:queue-size" || out.Req.Key != f.phone.fp {
		t.Fatalf("audit fields: %+v", out.Req)
	}
	la := LoadActions(filepath.Join(f.dir, ActionsDir), f.trust)
	a, ok := la.Find("queue-size")
	if !ok || len(la.Errors) > 0 {
		t.Fatalf("installed action not loaded: %+v", la)
	}
	if a.Command != filepath.Join(scripts, "queue-size") || a.Timeout != 30 || len(a.Args) != 1 {
		t.Fatalf("%+v", a)
	}
	if fi, _ := os.Stat(a.Command); fi.Mode().Perm() != 0o755 {
		t.Fatalf("script mode %v", fi.Mode())
	}
	if cat := BuildCatalog(f.dir, f.trust); !cat.Install || len(cat.Actions) != 1 {
		t.Fatalf("catalog: %+v", cat)
	}
	// and it runs like any other action
	r, sig := f.signed("queue-size", `{"queue":"ocr"}`)
	run := agent.Run(context.Background(), r, sig)
	if run.Result.Status != payload.RunOK || run.Result.Output != "queue ocr has 3 jobs\n" {
		t.Fatalf("%+v", run.Result)
	}
}

func TestInstallRefusesExistingUnlessReplace(t *testing.T) {
	if !InstallSupported() {
		t.Skip("install is Linux only")
	}
	f := newFixture(t)
	agent, _ := f.runnerPair(filepath.Join(t.TempDir(), "s"))
	spec := queueSpec()
	req := f.installBytes(spec, testServer)
	if out := agent.Run(context.Background(), req, f.phone.sign(t, req)); out.Result.Status != payload.RunOK {
		t.Fatalf("%+v", out.Result)
	}
	spec.Script = "#!/bin/sh\necho v2\n"
	req = f.installBytes(spec, testServer)
	if out := agent.Run(context.Background(), req, f.phone.sign(t, req)); out.Result.Reason != payload.ReasonExists {
		t.Fatalf("want exists, got %+v", out.Result)
	}
	spec.Replace = true
	req = f.installBytes(spec, testServer)
	if out := agent.Run(context.Background(), req, f.phone.sign(t, req)); out.Result.Status != payload.RunOK {
		t.Fatalf("%+v", out.Result)
	}
	a, _ := LoadActions(filepath.Join(f.dir, ActionsDir), f.trust).Find("queue-size")
	if b, _ := os.ReadFile(a.Command); string(b) != "#!/bin/sh\necho v2\n" {
		t.Fatalf("script not replaced: %q", b)
	}
}

func TestInstallRejections(t *testing.T) {
	f := newFixture(t)
	agent, _ := f.runnerPair(filepath.Join(t.TempDir(), "s"))
	ctx := context.Background()
	want := func(name string, req, sig []byte, reason string) {
		t.Helper()
		out := agent.Run(ctx, req, sig)
		if out.Result.Status != payload.RunRejected || !strings.HasPrefix(out.Result.Reason, reason) {
			t.Fatalf("%s: want %q, got %+v", name, reason, out.Result)
		}
	}
	if !InstallSupported() {
		req := f.installBytes(queueSpec(), testServer)
		want("windows", req, f.phone.sign(t, req), payload.ReasonNoInstall)
		return
	}
	bad := queueSpec()
	bad.Script = "echo no shebang"
	req := f.installBytes(bad, testServer)
	want("no shebang", req, f.phone.sign(t, req), payload.ReasonBadAction)

	bad = queueSpec()
	bad.Name = "Bad Name"
	req = f.installBytes(bad, testServer)
	want("bad name", req, f.phone.sign(t, req), payload.ReasonBadAction)

	bad = queueSpec()
	bad.Mode = "root"
	req = f.installBytes(bad, testServer)
	want("bad mode", req, f.phone.sign(t, req), payload.ReasonBadAction)

	req = f.installBytes(queueSpec(), "srv_other")
	want("wrong server", req, f.phone.sign(t, req), payload.ReasonWrongServer)

	req = f.installBytes(queueSpec(), testServer)
	sig := f.phone.sign(t, req)
	tampered := []byte(strings.Replace(string(req), "3 jobs", "9 jobs", 1))
	want("tampered", tampered, sig, payload.ReasonBadSignature)

	other := newPhone(t)
	want("unknown device", req, other.sign(t, req), payload.ReasonBadSignature)

	if out := agent.Run(ctx, req, sig); out.Result.Status != payload.RunOK {
		t.Fatalf("the untampered request still works: %+v", out.Result)
	}
	want("replayed", req, sig, payload.ReasonReplayed)

	// a version-1 request may not grow past 2 KB
	big, bsig := f.signed("x", `{"pad":"`+strings.Repeat("a", 2100)+`"}`)
	want("v1 too big", big, bsig, payload.ReasonBadSignature)

	// without a runner the agent refuses
	lone := f.engine(RoleAgent, "lone")
	req = f.installBytes(queueSpec(), testServer)
	if out := lone.Run(ctx, req, f.phone.sign(t, req)); out.Result.Reason != payload.ReasonActionsDisabled {
		t.Fatalf("%+v", out.Result)
	}
	if _, err := os.Stat(filepath.Join(f.dir, ActionsDir, "x.yml")); err == nil {
		t.Fatal("nothing else may be written")
	}
}

func TestInstallFilesValidateLikeActionFiles(t *testing.T) {
	yml, a, err := InstallFiles(queueSpec(), "/usr/local/sbin/echogard")
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseAction("queue-size.yml", yml)
	if err != nil || again.Command != "/usr/local/sbin/echogard/queue-size" || again.Title != a.Title {
		t.Fatalf("%v %+v\n%s", err, again, yml)
	}
	long := queueSpec()
	long.Script = "#!/bin/sh\n" + strings.Repeat("#", payload.MaxInstallScript)
	if _, _, err := InstallFiles(long, "/x"); err == nil {
		t.Fatal("script over 16 KB accepted")
	}
	nul := queueSpec()
	nul.Script = "#!/bin/sh\x00"
	if _, _, err := InstallFiles(nul, "/x"); err == nil {
		t.Fatal("NUL accepted")
	}
}

func TestCheckInstallForWindowsServers(t *testing.T) {
	spec := payload.InstallSpec{Name: "flush-cache", Title: "Flush cache", Mode: payload.ModeWrite, Timeout: 30,
		Script: "$ErrorActionPreference = 'Stop'\r\nClear-DnsClientCache\r\n"}
	if err := CheckInstall(spec, true); err != nil {
		t.Fatalf("a PowerShell script is fine for Windows: %v", err)
	}
	if err := CheckInstall(spec, false); err == nil {
		t.Fatal("Linux needs #!")
	}
	_, a, err := installFiles(spec, DefaultScriptsDir, true)
	if err != nil || !strings.HasSuffix(a.Command, "flush-cache.ps1") {
		t.Fatalf("%v %q", err, a.Command)
	}
	spec.Script = "Write-Output 1\x00"
	if CheckInstall(spec, true) == nil {
		t.Fatal("NUL must be refused")
	}
}
