package runbook

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// SocketPath is where monagent-actions.socket listens.
const SocketPath = "/run/monagent/actions.sock"

// socketRequest is what the agent sends to the runner: the same two values
// the hub delivers, so the runner verifies the bytes the iPhone signed.
type socketRequest struct {
	Request   string `json:"request"`   // base64 (std)
	Signature string `json:"signature"` // base64 (std) DER
}

// maxSocketBytes bounds what the runner reads from one connection.
const maxSocketBytes = 64 << 10 // an install request (40 KB) in base64

// ForwardToSocket returns a Forwarder that sends a request to the root
// runner on the unix socket at path and waits for its result.
func ForwardToSocket(path string) Forwarder {
	return func(ctx context.Context, request, sig []byte, timeout time.Duration) (payload.RunResult, error) {
		var res payload.RunResult
		d := net.Dialer{Timeout: 5 * time.Second}
		c, err := d.DialContext(ctx, "unix", path)
		if err != nil {
			return res, err
		}
		defer c.Close()
		return exchange(ctx, c, request, sig, timeout, func() {
			if uc, ok := c.(*net.UnixConn); ok {
				uc.CloseWrite()
			}
		})
	}
}

// exchange sends one request on c and reads the runner's answer, which
// ends when the runner closes its side.
func exchange(ctx context.Context, c net.Conn, request, sig []byte, timeout time.Duration, sent func()) (payload.RunResult, error) {
	var res payload.RunResult
	c.SetDeadline(time.Now().Add(timeout))
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	body, _ := json.Marshal(socketRequest{
		Request:   base64.StdEncoding.EncodeToString(request),
		Signature: base64.StdEncoding.EncodeToString(sig),
	})
	if _, err := c.Write(append(body, 0x0a)); err != nil {
		return res, err
	}
	if sent != nil {
		sent()
	}
	b, err := io.ReadAll(io.LimitReader(c, 64<<10))
	if err != nil && len(b) == 0 {
		return res, err
	}
	if err := json.Unmarshal(b, &res); err != nil {
		return res, errors.New("unreadable answer")
	}
	return res, nil
}

// Runner is the root service behind monagent-actions.socket: one request per
// connection, each verified again from scratch by its own Engine.
type Runner struct {
	Engine *Engine
	// IdleExit makes Serve return after this long with no connection and
	// nothing running (systemd starts the service again on the next
	// connection). Zero means never.
	IdleExit time.Duration
	Logf     func(format string, args ...any)
	// Audit, when set, is called for every request (never with the output).
	Audit func(Outcome)
}

// Serve accepts connections on l until ctx ends or the idle time passes.
func (r *Runner) Serve(ctx context.Context, l net.Listener) error {
	r.Engine.Role = RoleRunner
	r.Engine.Forward = nil
	var active atomic.Int64
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var wg sync.WaitGroup

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { <-ctx.Done(); l.Close() }()
	if r.IdleExit > 0 {
		go func() {
			t := time.NewTicker(max(r.IdleExit/10, 10*time.Millisecond))
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if active.Load() == 0 && time.Since(time.Unix(0, last.Load())) >= r.IdleExit {
						cancel()
						return
					}
				}
			}
		}()
	}
	for {
		c, err := l.Accept()
		if err != nil {
			wg.Wait()
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		active.Add(1)
		last.Store(time.Now().UnixNano())
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer active.Add(-1)
			defer func() { last.Store(time.Now().UnixNano()) }()
			r.handle(ctx, c)
		}()
	}
}

func (r *Runner) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	// One JSON value, so a client that cannot half-close (a Windows pipe)
	// works the same as one that does.
	var res payload.RunResult
	var out Outcome
	var sr socketRequest
	var req, sig []byte
	switch err := json.NewDecoder(io.LimitReader(c, maxSocketBytes)).Decode(&sr); {
	case err != nil:
		res = reject(payload.ReasonBadSignature)
	default:
		req, err = base64.StdEncoding.DecodeString(sr.Request)
		if err == nil {
			sig, err = base64.StdEncoding.DecodeString(sr.Signature)
		}
		if err != nil {
			res = reject(payload.ReasonBadSignature)
		} else {
			out = r.Engine.Run(ctx, req, sig)
			res = out.Result
		}
	}
	if r.Audit != nil {
		out.Result = res
		r.Audit(out)
	}
	if r.Logf != nil {
		r.Logf("run action=%q device=%s nonce=%s status=%s reason=%q exit=%d ms=%d", out.Req.Action, out.Req.Key, out.Req.Nonce, res.Status, res.Reason, res.ExitCode, res.DurationMs)
	}
	c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	json.NewEncoder(c).Encode(res)
}

// SystemdListener returns the socket systemd passed in (LISTEN_FDS), or an
// error when the process was not socket-activated.
func SystemdListener() (net.Listener, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		return nil, errors.New("not started by a systemd socket (LISTEN_PID does not match)")
	}
	if n, _ := strconv.Atoi(os.Getenv("LISTEN_FDS")); n < 1 {
		return nil, errors.New("not started by a systemd socket (no LISTEN_FDS)")
	}
	f := os.NewFile(3, "actions.sock")
	if f == nil {
		return nil, errors.New("file descriptor 3 is not open")
	}
	defer f.Close()
	l, err := net.FileListener(f)
	if err != nil {
		return nil, fmt.Errorf("file descriptor 3 is not a socket: %w", err)
	}
	return l, nil
}
