//go:build windows

package runbook

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// These run on a real Windows machine as an ordinary user: build them with
// GOOS=windows go test -c and run the .exe with -test.run Windows.

func currentUser(t *testing.T) *windows.SID {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid, err := u.User.Sid.Copy()
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

func icacls(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("icacls.exe", args...).CombinedOutput(); err != nil {
		t.Fatalf("icacls %v: %v %s", args, err, out)
	}
}

func TestWindowsTrust(t *testing.T) {
	me := currentUser(t)
	trust := TrustSIDs(me)
	dir := t.TempDir()
	p := filepath.Join(dir, "a.yml")
	os.WriteFile(p, []byte("x"), 0o644)
	if err := trust(p, nil); err != nil {
		t.Fatalf("own file: %v", err)
	}
	if err := RootOwned(p, nil); err == nil || !strings.Contains(err.Error(), "not owned by Administrators") {
		t.Fatalf("RootOwned on a user file: %v", err)
	}
	icacls(t, p, "/grant", "*S-1-1-0:(W)") // Everyone may write
	if err := trust(p, nil); err == nil || !strings.Contains(err.Error(), "writable by") {
		t.Fatalf("Everyone-writable file: %v", err)
	}
	// A read-only grant is fine.
	q := filepath.Join(dir, "b.yml")
	os.WriteFile(q, []byte("x"), 0o644)
	icacls(t, q, "/grant", "*S-1-1-0:(R)")
	if err := trust(q, nil); err != nil {
		t.Fatalf("Everyone-readable file: %v", err)
	}
	// Delete rights count as write.
	r := filepath.Join(dir, "c.yml")
	os.WriteFile(r, []byte("x"), 0o644)
	icacls(t, r, "/grant", "*S-1-5-32-545:(D)")
	if err := trust(r, nil); err == nil {
		t.Fatal("Users-deletable file was trusted")
	}
}

func TestWindowsCommandPath(t *testing.T) {
	good := []string{`C:\Scripts\fix.ps1`, `D:\tools\restart.exe`, `C:\Program Files\EchoGard\actions\update-defender.ps1`}
	for _, c := range good {
		if err := checkCommandPath(c); err != nil {
			t.Errorf("%s: %v", c, err)
		}
	}
	bad := []string{``, `fix.ps1`, `C:fix.ps1`, `\\server\share\fix.ps1`, `\\?\C:\fix.ps1`, `C:\Scripts\fix.bat`,
		`C:\Scripts\fix.cmd`, `C:\Scripts\fix.vbs`, `C:\Scripts\..\fix.ps1`, `C:\Scripts\fix.ps1:stream`, `C:/Scripts/fix.ps1`,
		`C:\Scripts\`, `C:\Scripts\a"b.ps1`}
	for _, c := range bad {
		if err := checkCommandPath(c); err == nil {
			t.Errorf("%q was accepted", c)
		}
	}
}

func writeScript(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "action.ps1")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestWindowsExecutePowerShell(t *testing.T) {
	p := writeScript(t, "Write-Output (\"args=\" + ($args -join \",\"))\nWrite-Output (\"path=\" + $env:PATH)\nexit 3\n")
	res := Execute(context.Background(), Action{Command: p, Timeout: 60}, []string{"web01", "a:b"})
	if res.Status != payload.RunFailed || res.ExitCode != 3 {
		t.Fatalf("result: %+v", res)
	}
	if !strings.Contains(res.Output, "args=web01,a:b") || !strings.Contains(res.Output, `System32`) {
		t.Fatalf("output: %q", res.Output)
	}
}

func TestWindowsTimeoutKillsChildren(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	p := writeScript(t, "$c = Start-Process -FilePath \"$env:SystemRoot\\System32\\PING.EXE\" -ArgumentList '-n','120','127.0.0.1' -WindowStyle Hidden -PassThru\n"+
		"Set-Content -Path '"+pidFile+"' -Value $c.Id\nStart-Sleep -Seconds 120\n")
	start := time.Now()
	res := Execute(context.Background(), Action{Command: p, Timeout: 4}, nil)
	if res.Status != payload.RunTimeout {
		t.Fatalf("result: %+v", res)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("took %v", d)
	}
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("child never started: %v", err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	deadline := time.Now().Add(5 * time.Second)
	for {
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
		if err != nil {
			return // gone
		}
		var code uint32
		windows.GetExitCodeProcess(h, &code)
		windows.CloseHandle(h)
		if code != 259 { // STILL_ACTIVE
			return
		}
		if time.Now().After(deadline) {
			exec.Command("taskkill.exe", "/F", "/PID", strconv.Itoa(pid)).Run()
			t.Fatalf("child %d still running after the timeout", pid)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// winFixture is newFixture with Windows permissions.
func winFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{t: t, dir: dir, trust: TrustSIDs(currentUser(t)), phone: newPhone(t)}
	for _, d := range []string{ActionsDir, DevicesDir} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := PairDevice(filepath.Join(dir, DevicesDir), f.phone.keyArg(), "Test iPhone", time.Unix(testNow, 0), f.trust); err != nil {
		t.Fatal(err)
	}
	return f
}

func testPipeName(t *testing.T) string {
	return `\\.\pipe\monagent-test-` + strconv.FormatInt(time.Now().UnixNano(), 36)
}

func TestWindowsRunnerOverPipeEndToEnd(t *testing.T) {
	f := winFixture(t)
	script := writeScript(t, "Write-Output (\"fixed \" + $args[0])\n")
	f.action("restart-web", "write", script, "args:\n  - name: service\n    values: [w3svc, nginx]\n")

	me := currentUser(t).String()
	name := testPipeName(t)
	l, err := ListenPipe(name, "D:P(A;;GA;;;"+me+")")
	if err != nil {
		t.Fatal(err)
	}
	// Nobody else may take the same name while the runner holds it.
	if l2, err := ListenPipe(name, "D:P(A;;GA;;;"+me+")"); err == nil {
		l2.Close()
		t.Fatal("a second listener got the same pipe name")
	}
	runner := &Runner{Engine: f.engine(RoleRunner, "runner-nonces")}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runner.Serve(ctx, l) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	}()

	old := pipeOwnerOK
	pipeOwnerOK = func(pid uint32) error {
		if pid != uint32(os.Getpid()) {
			t.Errorf("pipe server pid %d, want %d", pid, os.Getpid())
		}
		return nil
	}
	defer func() { pipeOwnerOK = old }()

	agent := f.engine(RoleAgent, "agent-nonces")
	agent.Forward = ForwardToPipe(name)
	req, sig := f.signed("restart-web", `{"service":"nginx"}`)
	out := agent.Run(context.Background(), req, sig)
	if out.Result.Status != payload.RunOK || !strings.Contains(out.Result.Output, "fixed nginx") {
		t.Fatalf("result: %+v", out.Result)
	}
	// The same signed request again: the runner's own nonce store refuses it.
	out = agent.Run(context.Background(), req, sig)
	if out.Result.Status != payload.RunRejected {
		t.Fatalf("replay: %+v", out.Result)
	}
	// Garbage on the pipe is refused, and the runner keeps serving.
	c, err := DialPipe(context.Background(), name, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("not json\n"))
	b := make([]byte, 4096)
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, _ := c.Read(b)
	c.Close()
	if !strings.Contains(string(b[:n]), "rejected") {
		t.Fatalf("garbage answer: %q", b[:n])
	}
	req, sig = f.signed("restart-web", `{"service":"w3svc"}`)
	if out = agent.Run(context.Background(), req, sig); out.Result.Status != payload.RunOK {
		t.Fatalf("after garbage: %+v", out.Result)
	}
}

func TestWindowsForwardRefusesUnknownPipeOwner(t *testing.T) {
	me := currentUser(t).String()
	name := testPipeName(t)
	l, err := ListenPipe(name, "D:P(A;;GA;;;"+me+")")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			c.Close()
		}
	}()
	// No monagent-actions service runs here, so the real check refuses.
	_, err = ForwardToPipe(name)(context.Background(), []byte("{}"), []byte("x"), 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "monagent-actions") {
		t.Fatalf("err: %v", err)
	}
}

func TestWindowsPipeSDDL(t *testing.T) {
	sd, err := windows.SecurityDescriptorFromString(PipeSDDL("S-1-5-80-1-2-3-4-5"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sd.String(), "S-1-5-80-1-2-3-4-5") {
		t.Fatalf("sddl: %s", sd)
	}
}
