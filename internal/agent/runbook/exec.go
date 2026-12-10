package runbook

import (
	"context"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// capWriter keeps the first max bytes and throws the rest away, but keeps
// accepting writes so the command never blocks on a full pipe.
type capWriter struct {
	mu        sync.Mutex
	max       int
	buf       []byte
	truncated bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if room := w.max - len(w.buf); room > 0 {
		n := min(room, len(p))
		w.buf = append(w.buf, p[:n]...)
		if n < len(p) {
			w.truncated = true
		}
	} else if len(p) > 0 {
		w.truncated = true
	}
	return len(p), nil
}

// CleanOutput makes output safe to send: invalid UTF-8 replaced, at most
// payload.MaxRunOutput bytes, cut on a character boundary.
func CleanOutput(b []byte, truncated bool) (string, bool) {
	if truncated && len(b) > 0 && !utf8.FullRune(lastRune(b)) {
		b = b[:len(b)-len(lastRune(b))] // a character cut in half by the cap
	}
	s := strings.ToValidUTF8(string(b), "�")
	if len(s) > payload.MaxRunOutput {
		s = s[:payload.MaxRunOutput]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
		truncated = true
	}
	return s, truncated
}

// lastRune returns the bytes of the final (possibly incomplete) character.
func lastRune(b []byte) []byte {
	for i := 1; i <= 4 && i <= len(b); i++ {
		if utf8.RuneStart(b[len(b)-i]) {
			return b[len(b)-i:]
		}
	}
	return b[len(b)-1:]
}

// CleanResult re-applies the output rules to a result that came from
// another process, and keeps status within the known values.
func CleanResult(r payload.RunResult) payload.RunResult {
	r.Output, r.Truncated = CleanOutput([]byte(r.Output), r.Truncated)
	switch r.Status {
	case payload.RunOK, payload.RunFailed, payload.RunTimeout, payload.RunRejected:
	default:
		r.Status, r.Reason = payload.RunFailed, "unknown status from the runner"
	}
	r.Reason = truncRunes(strings.ToValidUTF8(r.Reason, "?"), 200)
	return r
}

// Execute runs the action's command with the given positional arguments:
// no shell, a minimal environment (execEnv), a fixed working directory,
// stdin /dev/null, its own process group or job (killed on timeout),
// combined output capped at 4096 bytes. On Windows a .ps1 command runs
// through powershell.exe -File.
func Execute(ctx context.Context, a Action, args []string) payload.RunResult {
	tctx, cancel := context.WithTimeout(ctx, time.Duration(a.Timeout)*time.Second)
	defer cancel()
	name, argv := commandLine(a.Command, args)
	cmd := exec.CommandContext(tctx, name, argv...)
	cmd.Env = execEnv()
	cmd.Dir = execDir()
	cmd.Stdin = nil // /dev/null
	out := &capWriter{max: payload.MaxRunOutput}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.WaitDelay = 3 * time.Second // a grandchild holding the pipe cannot hang us
	attach := prepare(cmd)

	start := time.Now()
	err := cmd.Start()
	var res payload.RunResult
	if err == nil {
		release := attach()
		err = cmd.Wait()
		release()
	}
	res.DurationMs = time.Since(start).Milliseconds()
	out.mu.Lock()
	res.Output, res.Truncated = CleanOutput(out.buf, out.truncated)
	out.mu.Unlock()

	var ee *exec.ExitError
	switch {
	case err == nil || errors.Is(err, exec.ErrWaitDelay):
		res.Status = payload.RunOK
	case errors.Is(tctx.Err(), context.DeadlineExceeded):
		res.Status, res.ExitCode, res.Reason = payload.RunTimeout, -1, "killed after "+strconv.Itoa(a.Timeout)+" s"
	case ctx.Err() != nil:
		res.Status, res.ExitCode, res.Reason = payload.RunFailed, -1, "canceled"
	case errors.As(err, &ee):
		res.Status, res.ExitCode = payload.RunFailed, ee.ExitCode()
	default:
		res.Status, res.ExitCode, res.Reason = payload.RunFailed, -1, "could not start: "+shortErr(err)
	}
	return res
}
