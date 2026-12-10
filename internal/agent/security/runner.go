package security

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// Intervals.
const (
	// CheckEvery is how often the package and update state is re-read, so a
	// change reaches the hub within minutes.
	CheckEvery = 10 * time.Minute
	// ResendEvery is how often the report is sent even when nothing changed.
	ResendEvery = 6 * time.Hour
)

// Runner runs the collectors in the background and hands the main loop a
// report when one is due (at start, every 6 hours, on change) plus the events
// that happened (logins, file changes).
type Runner struct {
	Collector *Collector
	Logins    *LoginWatcher // nil: no login events
	Files     *FileWatcher  // nil: no file watching
	Logf      func(format string, args ...any)
	Now       func() time.Time

	mu       sync.Mutex
	last     *payload.Security
	lastPkgs []payload.Package
	sig      string
	dirty    bool
	lastSent time.Time
	sentHash string // package hash the hub is known to have
	needPkgs bool
	events   []payload.Event
	inflight bool // a report was taken and not confirmed yet
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) logf(format string, args ...any) {
	if r.Logf != nil {
		r.Logf(format, args...)
	}
}

// signature is what makes a new report worth sending at once.
func signature(s payload.Security) string {
	b, _ := json.Marshal(struct {
		E, H, R, Err string
		U            []payload.Update
		B            bool
	}{s.Ecosystem, s.PackagesHash, s.RebootReason, s.Error, s.Updates, s.RebootRequired})
	return string(b)
}

// Refresh reads the machine once and remembers whether anything changed.
func (r *Runner) Refresh(ctx context.Context) {
	sec, pkgs := r.Collector.Collect(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	sig := signature(sec)
	if r.last == nil || sig != r.sig {
		r.dirty = true
	}
	r.last, r.lastPkgs, r.sig = &sec, pkgs, sig
}

// Start runs the collectors until ctx ends. It returns immediately.
func (r *Runner) Start(ctx context.Context) {
	go func() {
		r.Refresh(ctx)
		t := time.NewTicker(CheckEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				r.Refresh(ctx)
			}
		}
	}()
	if r.Files != nil {
		go func() {
			r.checkFiles() // baseline
			t := time.NewTicker(FileCheckEvery)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					r.checkFiles()
				}
			}
		}()
	}
}

func (r *Runner) checkFiles() {
	ev := r.Files.Check()
	if len(ev) == 0 {
		return
	}
	r.mu.Lock()
	r.events = append(r.events, ev...)
	r.mu.Unlock()
}

// Poll returns the events that happened since the last call: file changes
// and, when the journal is readable, SSH logins and failed-login sums.
func (r *Runner) Poll() []payload.Event {
	r.mu.Lock()
	ev := r.events
	r.events = nil
	r.mu.Unlock()
	if r.Logins != nil {
		ev = append(ev, r.Logins.Poll()...)
	}
	return ev
}

// Take returns the report to send now, or nil. The packages are included
// only when the hub asked for them or their hash changed since the last
// confirmed send. Call Confirm with the outcome.
func (r *Runner) Take() *payload.Security {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last == nil || r.inflight {
		return nil
	}
	now := r.now()
	if !(r.dirty || r.needPkgs || r.lastSent.IsZero() || now.Sub(r.lastSent) >= ResendEvery) {
		return nil
	}
	s := *r.last
	s.TS = now.Unix()
	if r.needPkgs || s.PackagesHash != r.sentHash {
		s.Packages = r.lastPkgs
	}
	r.dirty, r.inflight = false, true
	return &s
}

// Confirm reports whether the batch that carried s reached the hub.
func (r *Runner) Confirm(s *payload.Security, ok bool) {
	if s == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.inflight = false
	if !ok {
		r.dirty = true
		return
	}
	r.lastSent = r.now()
	if len(s.Packages) > 0 {
		r.sentHash, r.needPkgs = s.PackagesHash, false
	}
}

// NeedPackages is called when the hub asks for the full package list; the
// next report carries it.
func (r *Runner) NeedPackages() {
	r.mu.Lock()
	r.needPkgs = true
	r.mu.Unlock()
}

// Close stops the login follower.
func (r *Runner) Close() {
	if r.Logins != nil {
		r.Logins.Close()
	}
}
