// Package actions is the agent side of Runbooks (milestone 5): it reports
// the action catalog, receives queued runs from the hub (long poll and
// ingest replies), has each one verified and run by the runbook engine, and
// posts started and the result. Contract: docs/m5-runbooks-api.md.
package actions

import (
	"context"
	"encoding/base64"
	"errors"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Daniumite/echogard-agent/internal/agent/audit"
	"github.com/Daniumite/echogard-agent/internal/agent/runbook"
	"github.com/Daniumite/echogard-agent/internal/agent/send"
	"github.com/Daniumite/echogard-agent/internal/payload"
)

// RefreshEvery is how often action and device files are read again.
const RefreshEvery = 5 * time.Minute

// API is what the service needs from the hub client.
type API interface {
	PollRuns(ctx context.Context) ([]payload.RunDelivery, error)
	RunStarted(ctx context.Context, id string) error
	RunResult(ctx context.Context, id string, res payload.RunResult) error
}

// Service reports the catalog and handles runs.
type Service struct {
	Engine *runbook.Engine
	API    API
	Audit  *audit.Log
	Logf   func(format string, args ...any)
	Now    func() time.Time
	// Refresh is how often files are read again (default RefreshEvery).
	Refresh time.Duration
	// PollRetry is the first wait after a failed poll (default 5 s).
	PollRetry time.Duration
	// IdleWait is how long the poller waits while there are no actions
	// (default 15 s).
	IdleWait time.Duration

	mu       sync.Mutex
	cat      payload.ActionCatalog
	readAt   time.Time
	stamp    string
	sentHash string
	sentOnce bool
	force    bool
	inflight map[string]time.Time
}

func (s *Service) defaults() {
	if s.Now == nil {
		s.Now = time.Now
	}
	if s.Logf == nil {
		s.Logf = log.Printf
	}
	if s.Refresh == 0 {
		s.Refresh = RefreshEvery
	}
	if s.PollRetry == 0 {
		s.PollRetry = 5 * time.Second
	}
	if s.IdleWait == 0 {
		s.IdleWait = 15 * time.Second
	}
	if s.inflight == nil {
		s.inflight = map[string]time.Time{}
	}
}

// reload reads the files when they are older than Refresh, when a file was
// added to or removed from actions.d or devices.d (so a pairing shows in the
// app at the next report, not 5 minutes later), or when forced.
// Caller holds s.mu.
func (s *Service) reload(force bool) {
	s.defaults()
	now := s.Now()
	stamp := dirStamp(s.Engine.Dir)
	if !force && !s.readAt.IsZero() && now.Sub(s.readAt) < s.Refresh && stamp == s.stamp {
		return
	}
	s.cat = runbook.BuildCatalog(s.Engine.Dir, s.trust())
	s.readAt, s.stamp = now, stamp
}

// dirStamp is the modification times of the config folder and its two
// subfolders: it changes when a file is created, removed or renamed in them.
func dirStamp(dir string) string {
	var b []byte
	for _, d := range []string{dir, filepath.Join(dir, runbook.ActionsDir), filepath.Join(dir, runbook.DevicesDir)} {
		if fi, err := os.Stat(d); err == nil {
			b = fi.ModTime().AppendFormat(b, time.RFC3339Nano)
		}
		b = append(b, '|')
	}
	return string(b)
}

func (s *Service) trust() runbook.Trust {
	if s.Engine.Trust != nil {
		return s.Engine.Trust
	}
	return runbook.RootOwned
}

// Take returns the catalog to send with the next batch, or nil when the hub
// already has it: sent at start, again when it changed (checked every 5
// minutes), and after the hub asked for it.
func (s *Service) Take() *payload.ActionCatalog {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reload(s.force)
	if s.sentOnce && !s.force && s.cat.Hash == s.sentHash {
		return nil
	}
	c := s.cat
	return &c
}

// Confirm records whether a catalog from Take reached the hub.
func (s *Service) Confirm(c *payload.ActionCatalog, ok bool) {
	if c == nil || !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sentHash, s.sentOnce, s.force = c.Hash, true, false
}

// NeedCatalog makes the next Take read the files and return the catalog.
func (s *Service) NeedCatalog() {
	s.mu.Lock()
	s.force = true
	s.mu.Unlock()
}

// HasActions reports whether at least one valid action exists.
func (s *Service) HasActions() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reload(false)
	return len(s.cat.Actions) > 0
}

func (s *Service) claim(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.defaults()
	now := s.Now()
	for k, t := range s.inflight { // forget finished runs after a while
		if !t.IsZero() && now.Sub(t) > 10*time.Minute {
			delete(s.inflight, k)
		}
	}
	if _, dup := s.inflight[id]; dup {
		return false
	}
	s.inflight[id] = time.Time{}
	return true
}

func (s *Service) release(id string) {
	s.mu.Lock()
	s.inflight[id] = s.Now() // remembered for 10 minutes so a re-delivery is not run twice
	s.mu.Unlock()
}

// Handle starts every delivered run in the background. A run that is
// already being handled is skipped.
func (s *Service) Handle(ctx context.Context, runs []payload.RunDelivery) {
	for _, d := range runs {
		if !s.claim(d.ID) {
			continue
		}
		go func() {
			defer s.release(d.ID)
			s.process(ctx, d)
		}()
	}
}

// process verifies and runs one delivery, then reports it.
func (s *Service) process(ctx context.Context, d payload.RunDelivery) {
	req, err1 := base64.StdEncoding.DecodeString(d.Request)
	sig, err2 := base64.StdEncoding.DecodeString(d.Signature)
	var out runbook.Outcome
	if err1 != nil || err2 != nil {
		out.Result = payload.RunResult{Status: payload.RunRejected, Reason: payload.ReasonBadSignature}
	} else {
		out = s.Engine.RunWith(ctx, req, sig, func(runbook.Request) {
			c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			if err := s.API.RunStarted(c, d.ID); err != nil {
				s.Logf("run %s: started: %v", d.ID, err)
			}
		})
	}
	res := out.Result
	fields := map[string]any{
		"run_id": d.ID, "action": out.Req.Action, "args": out.Req.Args, "device": out.Req.Key, "nonce": out.Req.Nonce,
		"status": res.Status, "reason": res.Reason, "exit_code": res.ExitCode, "duration_ms": res.DurationMs,
	}
	s.Audit.Write("run", fields) // never the output
	s.postResult(ctx, d.ID, res)
}

// postResult sends the result, retrying a few times: losing it would leave
// the app waiting for a run that already finished.
func (s *Service) postResult(ctx context.Context, id string, res payload.RunResult) {
	delays := []time.Duration{0, 2 * time.Second, 5 * time.Second, 15 * time.Second}
	for i, d := range delays {
		if d > 0 {
			time.Sleep(d)
		}
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		err := s.API.RunResult(c, id, res)
		cancel()
		var se *send.StatusError
		if err == nil || (errors.As(err, &se) && se.Code >= 400 && se.Code < 500 && se.Code != 429) {
			if err != nil {
				s.Logf("run %s: result not accepted: %v", id, err)
			}
			return
		}
		s.Logf("run %s: result (attempt %d): %v", id, i+1, err)
	}
}

// Poll long-polls the hub for runs while at least one action exists. It
// returns send.ErrUnauthorized when the token is revoked, or ctx.Err().
func (s *Service) Poll(ctx context.Context) error {
	s.mu.Lock()
	s.defaults()
	s.mu.Unlock()
	wait := s.PollRetry
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !s.HasActions() {
			if err := sleep(ctx, s.IdleWait); err != nil {
				return err
			}
			continue
		}
		runs, err := s.API.PollRuns(ctx)
		var ra *send.RetryAfterError
		switch {
		case err == nil:
			wait = s.PollRetry
			s.Handle(ctx, runs)
		case errors.Is(err, send.ErrUnauthorized):
			return err
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.As(err, &ra):
			if err := sleep(ctx, ra.After); err != nil {
				return err
			}
		default:
			s.Logf("runs: poll failed, retry in %v: %v", wait, err)
			if err := sleep(ctx, wait); err != nil {
				return err
			}
			wait = min(wait*2, time.Minute)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
