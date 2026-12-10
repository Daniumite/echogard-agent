// Package run is the agent's main loop: collect → buffer → send.
package run

import (
	"context"
	"errors"
	"log"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/Daniumite/echogard-agent/internal/agent/actions"
	"github.com/Daniumite/echogard-agent/internal/agent/audit"
	"github.com/Daniumite/echogard-agent/internal/agent/buffer"
	"github.com/Daniumite/echogard-agent/internal/agent/collect"
	"github.com/Daniumite/echogard-agent/internal/agent/depth"
	"github.com/Daniumite/echogard-agent/internal/agent/guard"
	"github.com/Daniumite/echogard-agent/internal/agent/security"
	"github.com/Daniumite/echogard-agent/internal/agent/send"
	"github.com/Daniumite/echogard-agent/internal/agent/tripwire"
	"github.com/Daniumite/echogard-agent/internal/payload"
)

// BatchSize is the most samples sent in one request.
const BatchSize = 20

// Options wires the loop. Now and Sleep are replaceable for tests.
type Options struct {
	Interval  time.Duration
	Collector *collect.Collector
	Client    *send.Client
	Buffer    *buffer.Buffer
	Audit     *audit.Log
	Host      payload.Host
	Backoff   *send.Backoff
	Now       func() time.Time
	Sleep     func(context.Context, time.Duration) error
	Logf      func(format string, args ...any)
	// Tripwires follows log files when the hub sends tripwires (optional).
	Tripwires *tripwire.Watcher
	// Guard runs Website Guard for the folders the hub lists (optional).
	Guard *guard.Watcher
	// Depth adds containers, certificates and detections to samples (optional).
	Depth *depth.Runner
	// Security reports updates, packages, logins and file changes (optional).
	Security *security.Runner
	// Actions reports the Runbooks catalog and handles queued runs (optional).
	Actions *actions.Service
	// Events queues events until they are sent (created when nil).
	Events *Events
	// OnResponded runs after every batch the hub accepted (optional): the
	// agent records that it reports and starts its updater when asked.
	OnResponded func(payload.IngestResponse)
}

// MaxQueuedEvents is how many unsent events are kept; the oldest go first.
const MaxQueuedEvents = 500

// Events is a bounded queue of events waiting to be sent.
type Events struct {
	mu   sync.Mutex
	list []payload.Event
}

// Push adds events, dropping the oldest beyond MaxQueuedEvents.
func (q *Events) Push(ev ...payload.Event) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.list = append(q.list, ev...)
	if over := len(q.list) - MaxQueuedEvents; over > 0 {
		q.list = q.list[over:]
	}
}

// take removes up to n events from the front.
func (q *Events) take(n int) []payload.Event {
	q.mu.Lock()
	defer q.mu.Unlock()
	n = min(n, len(q.list))
	out := append([]payload.Event(nil), q.list[:n]...)
	q.list = q.list[n:]
	return out
}

// putBack returns events that could not be sent to the front.
func (q *Events) putBack(ev []payload.Event) {
	if len(ev) == 0 {
		return
	}
	q.mu.Lock()
	q.list = append(append([]payload.Event(nil), ev...), q.list...)
	q.mu.Unlock()
	q.Push() // re-apply the bound
}

// Len returns how many events wait.
func (q *Events) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.list)
}

func (o *Options) defaults() {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Sleep == nil {
		o.Sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	if o.Backoff == nil {
		o.Backoff = send.DefaultBackoff()
	}
	if o.Logf == nil {
		o.Logf = log.Printf
	}
	if o.Events == nil {
		o.Events = &Events{}
	}
}

// Interval bounds for what the hub may ask for.
const (
	MinInterval = 10 * time.Second
	MaxInterval = time.Hour
)

// Loop collects every Interval and sends. The hub may change the interval in
// its reply (Free servers that are not the live one report every 5 min). It
// returns send.ErrUnauthorized when the token is revoked, or ctx.Err() when
// cancelled.
func Loop(ctx context.Context, o Options) error {
	o.defaults()
	interval := o.Interval
	var nextSend time.Time
	tripErrs := map[string]string{} // last error reported per tripwire
	var applied []payload.Tripwire  // tripwires in use; the hub repeats them in every reply
	var appliedGuard []payload.GuardSite
	for {
		sample := o.Collector.Collect()
		if o.Depth != nil {
			o.Depth.Attach(&sample)
		}
		o.Buffer.Push(sample)
		if o.Tripwires != nil {
			o.Events.Push(tripwireEvents(o.Tripwires.Poll(), o.Now().Unix(), tripErrs)...)
		}
		if o.Security != nil {
			o.Events.Push(o.Security.Poll()...)
		}
		if !o.Now().Before(nextSend) {
			res, err := Flush(ctx, o)
			want := res.Interval
			if res.Responded {
				o.Collector.SetWatch(res.WatchServices)
			}
			if res.Tripwires != nil && o.Tripwires != nil && !slices.Equal(*res.Tripwires, applied) {
				applied = slices.Clone(*res.Tripwires)
				specs := make([]tripwire.Spec, 0, len(*res.Tripwires))
				for _, t := range *res.Tripwires {
					specs = append(specs, tripwire.Spec{ID: t.ID, Path: t.Path, Pattern: t.Pattern, Plain: t.Plain})
				}
				clear(tripErrs)
				for id, msg := range o.Tripwires.Set(specs) {
					tripErrs[id] = msg
					o.Events.Push(payload.Event{TS: o.Now().Unix(), Kind: payload.EventTripwireError, Subject: id, Detail: msg})
				}
				o.Audit.Write("tripwires", map[string]any{"count": len(specs)})
			}
			if res.TLSHosts != nil && o.Depth != nil {
				if o.Depth.SetTLSHosts(*res.TLSHosts) {
					o.Audit.Write("tls_hosts", map[string]any{"count": len(*res.TLSHosts)})
				}
			}
			if res.GuardSites != nil && o.Guard != nil && !slices.EqualFunc(*res.GuardSites, appliedGuard, guardSiteEqual) {
				appliedGuard = slices.Clone(*res.GuardSites)
				o.Guard.Set(appliedGuard)
				o.Audit.Write("guard_sites", map[string]any{"count": len(appliedGuard)})
			}
			var ra *send.RetryAfterError
			switch {
			case err == nil:
				o.Backoff.Reset()
				nextSend = time.Time{}
				if want > 0 {
					next := min(max(want, MinInterval), MaxInterval)
					if next != interval {
						o.Logf("hub asked for a sample every %v", next)
						o.Audit.Write("interval", map[string]any{"seconds": int(next.Seconds())})
						interval = next
					}
				}
			case errors.Is(err, send.ErrUnauthorized):
				o.Audit.Write("stopped", map[string]any{"reason": "token revoked"})
				return err
			case errors.As(err, &ra):
				nextSend = o.Now().Add(ra.After)
			default:
				wait := o.Backoff.Next()
				nextSend = o.Now().Add(wait)
				o.Logf("send failed (%d buffered), retry in %v: %v", o.Buffer.Len(), wait.Round(time.Second), err)
			}
		}
		if o.Guard != nil {
			o.Guard.Tick(ctx) // starts due scans in the background; never blocks sampling
		}
		if err := o.Sleep(ctx, interval); err != nil {
			return err
		}
	}
}

// FlushResult is what the hub said in its replies to a Flush.
type FlushResult struct {
	// Interval is the sample interval the hub last asked for (0 if it did not say).
	Interval time.Duration
	// WatchServices is the latest watch list; only meaningful when Responded.
	WatchServices []string
	// Responded is true when at least one batch was acknowledged.
	Responded bool
	// Tripwires is the latest tripwire list the hub sent (nil = unchanged).
	Tripwires *[]payload.Tripwire
	// GuardSites is the latest Website Guard folder list (nil = unchanged).
	GuardSites *[]payload.GuardSite
	// TLSHosts is the latest list of hosts whose certificates to check (nil = unchanged).
	TLSHosts *[]string
}

func guardSiteEqual(a, b payload.GuardSite) bool {
	return a.SiteID == b.SiteID && a.Root == b.Root && a.DeltaEverySec == b.DeltaEverySec &&
		a.FullEverySec == b.FullEverySec && slices.Equal(a.Exclude, b.Exclude) && slices.Equal(a.MediaExt, b.MediaExt)
}

// tripwireEvents turns a poll result into events. An error is reported
// once until it changes or clears, not on every poll.
func tripwireEvents(r tripwire.Result, now int64, lastErr map[string]string) []payload.Event {
	var out []payload.Event
	for _, m := range r.Matches {
		out = append(out, payload.Event{TS: m.TS, Kind: payload.EventTripwire, Subject: m.ID, Detail: m.Line})
	}
	for id, n := range r.Suppressed {
		out = append(out, payload.Event{TS: now, Kind: payload.EventTripwireSuppressed, Subject: id, Detail: strconv.Itoa(n)})
	}
	for id, msg := range r.Errors {
		if lastErr[id] != msg {
			lastErr[id] = msg
			out = append(out, payload.Event{TS: now, Kind: payload.EventTripwireError, Subject: id, Detail: msg})
		}
	}
	for id := range lastErr {
		if _, still := r.Errors[id]; !still && lastErr[id] != "" {
			lastErr[id] = "" // recovered; a new error will be reported again
		}
	}
	return out
}

// Flush sends buffered samples, oldest first, in batches of BatchSize. It
// returns what the hub last asked for (interval and watched services).
func Flush(ctx context.Context, o Options) (FlushResult, error) {
	var res FlushResult
	var sec *payload.Security // the security report rides on the first batch
	if o.Security != nil {
		sec = o.Security.Take()
		defer func() {
			if sec != nil { // nothing was sent
				o.Security.Confirm(sec, false)
			}
		}()
	}
	var cat *payload.ActionCatalog // the action catalog rides on the first batch
	if o.Actions != nil {
		cat = o.Actions.Take()
	}
	for o.Buffer.Len() > 0 {
		samples := o.Buffer.Peek(BatchSize)
		events := o.Events.take(payload.MaxEventsPerBatch)
		b := &payload.Batch{V: payload.Version, AgentVersion: o.Client.AgentVersion, Host: o.Host, Samples: samples, Events: events, Security: sec, Actions: cat}
		resp, err := o.Client.Ingest(ctx, b)
		if err != nil {
			o.Events.putBack(events)
			return res, err
		}
		res.Responded, res.WatchServices = true, resp.WatchServices
		if o.OnResponded != nil {
			o.OnResponded(resp)
		}
		if sec != nil {
			o.Security.Confirm(sec, true)
			sec = nil
		}
		if o.Actions != nil {
			if cat != nil {
				o.Actions.Confirm(cat, true)
				cat = nil
			}
			if resp.NeedActions {
				o.Actions.NeedCatalog()
			}
			if len(resp.Runs) > 0 {
				o.Actions.Handle(ctx, resp.Runs)
			}
		}
		if resp.NeedPackages && o.Security != nil {
			o.Security.NeedPackages()
		}
		if resp.Tripwires != nil {
			res.Tripwires = resp.Tripwires
		}
		if resp.TLSHosts != nil {
			res.TLSHosts = resp.TLSHosts
		}
		if resp.GuardSites != nil {
			res.GuardSites = resp.GuardSites
		}
		if resp.IntervalSec > 0 {
			res.Interval = time.Duration(resp.IntervalSec) * time.Second
		}
		o.Buffer.Drop(len(samples))
		o.Audit.Write("sent", map[string]any{
			"samples": len(samples), "events": len(events), "accepted": resp.Accepted,
			"first_ts": samples[0].TS, "last_ts": samples[len(samples)-1].TS,
		})
	}
	return res, nil
}
