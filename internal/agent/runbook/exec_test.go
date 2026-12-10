package runbook

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

func execAction(t *testing.T, body string, timeout int) Action {
	t.Helper()
	p := filepath.Join(t.TempDir(), "a.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, 0o755)
	return Action{Name: "a", Mode: "read", Command: p, Timeout: timeout}
}

func TestExecuteOutputAndExitCodes(t *testing.T) {
	ctx := context.Background()
	r := Execute(ctx, execAction(t, "echo out; echo err >&2\n", 10), nil)
	if r.Status != payload.RunOK || r.ExitCode != 0 || !strings.Contains(r.Output, "out\n") || !strings.Contains(r.Output, "err\n") || r.Truncated {
		t.Fatalf("%+v", r)
	}
	r = Execute(ctx, execAction(t, "echo no; exit 3\n", 10), nil)
	if r.Status != payload.RunFailed || r.ExitCode != 3 || r.Output != "no\n" {
		t.Fatalf("%+v", r)
	}
	r = Execute(ctx, Action{Command: "/nonexistent/x", Timeout: 5}, nil)
	if r.Status != payload.RunFailed || !strings.Contains(r.Reason, "could not start") {
		t.Fatalf("%+v", r)
	}
}

func TestExecuteEnvironmentCwdStdinAndArgs(t *testing.T) {
	ctx := context.Background()
	// no shell: the arguments reach the script as separate parameters
	r := Execute(ctx, execAction(t, `printf '[%s]' "$@"`+"\n", 10), []string{"a b", "$(id)", ";ls"})
	if r.Output != "[a b][$(id)][;ls]" {
		t.Fatalf("%q", r.Output)
	}
	// cleared environment: only PATH and LANG (plus what the shell itself adds)
	r = Execute(ctx, Action{Command: "/usr/bin/env", Timeout: 5}, nil)
	if r.Output != "PATH=/usr/sbin:/usr/bin:/sbin:/bin\nLANG=C\n" {
		t.Fatalf("%q", r.Output)
	}
	t.Setenv("SECRET_TOKEN", "hunter2")
	r = Execute(ctx, Action{Command: "/usr/bin/env", Timeout: 5}, nil)
	if strings.Contains(r.Output, "hunter2") {
		t.Fatal("environment leaked")
	}
	r = Execute(ctx, Action{Command: "/bin/pwd", Timeout: 5}, nil)
	if r.Output != "/\n" {
		t.Fatalf("cwd %q", r.Output)
	}
	// stdin is /dev/null: cat returns at once
	r = Execute(ctx, Action{Command: "/bin/cat", Timeout: 5}, nil)
	if r.Status != payload.RunOK || r.Output != "" {
		t.Fatalf("%+v", r)
	}
}

func TestExecuteOutputCap(t *testing.T) {
	r := Execute(context.Background(), execAction(t, "head -c 20000 /dev/zero | tr '\\0' 'a'\n", 10), nil)
	if r.Status != payload.RunOK || len(r.Output) != 4096 || !r.Truncated {
		t.Fatalf("status %s len %d truncated %v", r.Status, len(r.Output), r.Truncated)
	}
	// exactly at the cap is not truncated
	r = Execute(context.Background(), execAction(t, "head -c 4096 /dev/zero | tr '\\0' 'a'\n", 10), nil)
	if len(r.Output) != 4096 || r.Truncated {
		t.Fatalf("len %d truncated %v", len(r.Output), r.Truncated)
	}
}

func TestExecuteInvalidUTF8AndSplitCharacter(t *testing.T) {
	r := Execute(context.Background(), execAction(t, `printf 'ok \377\376 end'`+"\n", 10), nil)
	if !utf8.ValidString(r.Output) || !strings.Contains(r.Output, "ok ") || !strings.Contains(r.Output, "\uFFFD") || !strings.HasSuffix(r.Output, " end") {
		t.Fatalf("%q", r.Output)
	}
	// 4095 ASCII bytes then a 2-byte character that the cap cuts in half
	r = Execute(context.Background(), execAction(t, "head -c 4095 /dev/zero | tr '\\0' 'a'; printf '\\303\\251more'\n", 10), nil)
	if !utf8.ValidString(r.Output) || len(r.Output) > 4096 || !r.Truncated {
		t.Fatalf("len %d valid %v truncated %v", len(r.Output), utf8.ValidString(r.Output), r.Truncated)
	}
	// a flood of invalid bytes collapses to replacement characters within the cap
	r = Execute(context.Background(), execAction(t, "head -c 4096 /dev/zero | tr '\\0' '\\377'\n", 10), nil)
	if !utf8.ValidString(r.Output) || len(r.Output) > 4096 {
		t.Fatalf("len %d", len(r.Output))
	}
}

func TestExecuteTimeoutKillsProcessGroup(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	a := execAction(t, "sleep 300 &\necho $! > "+pidFile+"\nwait\n", 1)
	t0 := time.Now()
	r := Execute(context.Background(), a, nil)
	if r.Status != payload.RunTimeout || r.ExitCode != -1 || !strings.Contains(r.Reason, "1 s") {
		t.Fatalf("%+v", r)
	}
	if d := time.Since(t0); d > 6*time.Second {
		t.Fatalf("took %v", d)
	}
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid := strings.TrimSpace(string(b))
	// the background child must be gone too (a zombie of a reaped-by-init process counts as gone)
	deadline := time.Now().Add(3 * time.Second)
	for {
		st, err := os.ReadFile("/proc/" + pid + "/stat")
		if err != nil || strings.Contains(string(st), ") Z ") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("child %s survived the timeout: %s", pid, st)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestExecuteBackgroundDaemonHoldingPipeDoesNotHang(t *testing.T) {
	// a script that leaves a daemon behind which keeps stdout open
	a := execAction(t, "(sleep 6; true) &\necho started\n", 30)
	t0 := time.Now()
	r := Execute(context.Background(), a, nil)
	if r.Status != payload.RunOK || !strings.Contains(r.Output, "started") {
		t.Fatalf("%+v", r)
	}
	if time.Since(t0) > 5*time.Second {
		t.Fatalf("waited %v for a daemon", time.Since(t0))
	}
}

func TestCleanResultKeepsStatusKnown(t *testing.T) {
	r := CleanResult(payload.RunResult{Status: "weird", Output: "x\xff"})
	if r.Status != payload.RunFailed || r.Output != "x\uFFFD" {
		t.Fatalf("%+v", r)
	}
	r = CleanResult(payload.RunResult{Status: "ok", Output: strings.Repeat("é", 5000)})
	if len(r.Output) > 4096 || !r.Truncated || !utf8.ValidString(r.Output) {
		t.Fatalf("len %d", len(r.Output))
	}
}
