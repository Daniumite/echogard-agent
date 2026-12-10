package guard

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// Reporter sends one report to the hub (send.Client implements it). Errors
// that carry an HTTP status implement HTTPStatus() int.
type Reporter interface {
	GuardReport(ctx context.Context, r *payload.GuardReport) (payload.GuardResponse, error)
}

const (
	defaultDeltaEvery = 600 * time.Second
	defaultFullEvery  = 86400 * time.Second
	minDeltaEvery     = 60 * time.Second // the hub answers 429 below 50 s
)

// Watcher keeps the Website Guard folders the hub asked for and reports them.
type Watcher struct {
	Dir     string   // agent state dir; manifests live in <Dir>/guard/. Empty = not persisted
	Send    Reporter // required
	Version string   // agent version, sent as reporter "monagent/<Version>"
	Now     func() time.Time
	Logf    func(format string, args ...any)

	mu    sync.Mutex
	sites map[string]*site
}

type site struct {
	cfg       payload.GuardSite
	confirmed map[string]string // manifest the hub has applied
	stateHash string
	have      bool // confirmed is valid
	needFull  bool
	lastFull  time.Time // last confirmed full report
	lastTry   time.Time // last attempt of any kind
	waitUntil time.Time // after 409/429
	busy      bool
}

// Job is one report that is due.
type Job struct {
	SiteID string
	Full   bool
}

func (w *Watcher) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *Watcher) logf(f string, a ...any) {
	if w.Logf != nil {
		w.Logf(f, a...)
	}
}

// Set replaces the watched folders. It touches no network. Sites that are
// gone are forgotten (their stored manifest is deleted); known sites keep
// their confirmed manifest unless the root changed.
func (w *Watcher) Set(sites []payload.GuardSite) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.sites == nil {
		w.sites = map[string]*site{}
	}
	keep := map[string]bool{}
	for _, c := range sites {
		if c.SiteID == "" || c.Root == "" {
			continue
		}
		keep[c.SiteID] = true
		s := w.sites[c.SiteID]
		if s == nil {
			s = &site{}
			w.sites[c.SiteID] = s
			w.load(c.SiteID, c.Root, s)
		} else if s.cfg.Root != c.Root {
			s.confirmed, s.stateHash, s.have, s.needFull = nil, "", false, false
		}
		s.cfg = c
	}
	for id := range w.sites {
		if !keep[id] {
			w.forgetLocked(id)
		}
	}
}

func (w *Watcher) forgetLocked(id string) {
	delete(w.sites, id)
	if p := w.path(id); p != "" {
		os.Remove(p)
	}
}

// Due returns the reports that should be sent now and marks their sites busy;
// each returned job must be passed to Run, which releases the site.
func (w *Watcher) Due(now time.Time) []Job {
	w.mu.Lock()
	defer w.mu.Unlock()
	var jobs []Job
	for id, s := range w.sites {
		if s.busy || now.Before(s.waitUntil) {
			continue
		}
		full := !s.have || s.needFull || now.Sub(s.lastFull) >= every(s.cfg.FullEverySec, defaultFullEvery, 0)
		if !full && now.Sub(s.lastTry) < every(s.cfg.DeltaEverySec, defaultDeltaEvery, minDeltaEvery) {
			continue
		}
		if full && s.have && !s.needFull && now.Sub(s.lastTry) < every(s.cfg.DeltaEverySec, defaultDeltaEvery, minDeltaEvery) {
			continue // a full report that failed is retried next turn, not at once
		}
		s.busy = true
		jobs = append(jobs, Job{SiteID: id, Full: full})
	}
	sort.Slice(jobs, func(i, j int) bool { return jobs[i].SiteID < jobs[j].SiteID })
	return jobs
}

func every(sec int, def, min time.Duration) time.Duration {
	d := time.Duration(sec) * time.Second
	if sec <= 0 {
		d = def
	}
	if d < min {
		d = min
	}
	return d
}

// Tick starts every due report in its own goroutine (one at a time per site)
// and returns at once, so a long scan never delays metric sampling.
func (w *Watcher) Tick(ctx context.Context) {
	for _, j := range w.Due(w.now()) {
		go w.Run(ctx, j)
	}
}

// Run scans and reports one job. It blocks until done.
func (w *Watcher) Run(ctx context.Context, j Job) {
	defer func() {
		w.mu.Lock()
		if s := w.sites[j.SiteID]; s != nil {
			s.busy = false
		}
		w.mu.Unlock()
	}()
	for round := 0; round < 2; round++ {
		again := w.runOnce(ctx, j)
		if !again {
			return
		}
		j.Full = true // the hub asked for a full report: send it right away
	}
}

// runOnce returns true when a full report should follow at once.
func (w *Watcher) runOnce(ctx context.Context, j Job) (needFull bool) {
	w.mu.Lock()
	s := w.sites[j.SiteID]
	if s == nil {
		w.mu.Unlock()
		return false
	}
	cfg, base, baseHash, have := s.cfg, s.confirmed, s.stateHash, s.have
	s.lastTry = w.now()
	w.mu.Unlock()

	if !have {
		j.Full = true
	}
	files, errs, err := Scan(cfg.Root, cfg.Exclude, cfg.MediaExt, base, j.Full)
	if err != nil {
		w.logf("website guard %s: scan failed: %v", cfg.SiteID, err)
		return false
	}
	rep := &payload.GuardReport{
		V: payload.Version, SiteID: cfg.SiteID, TS: w.now().Unix(),
		Reporter: "monagent/" + w.Version, Errors: errs,
	}
	if j.Full {
		rep.Kind, rep.Files = payload.GuardFull, files
	} else {
		rep.Kind, rep.Base = payload.GuardDelta, baseHash
		rep.Files = map[string]string{}
		for p, v := range files {
			if base[p] != v {
				rep.Files[p] = v
			}
		}
		for p := range base {
			if _, ok := files[p]; !ok {
				rep.Removed = append(rep.Removed, p)
			}
		}
		sort.Strings(rep.Removed)
	}
	resp, err := w.Send.GuardReport(ctx, rep)
	if err != nil {
		w.handleErr(cfg.SiteID, err)
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	s = w.sites[j.SiteID]
	if s == nil {
		return false
	}
	if resp.NeedFull {
		s.needFull = true // the delta was not applied
		return !j.Full
	}
	if !resp.OK {
		return false
	}
	next := files
	if !j.Full {
		next = apply(base, rep.Files, rep.Removed)
	}
	s.confirmed, s.stateHash, s.have = next, resp.StateHash, true
	if j.Full {
		s.lastFull = w.now()
	}
	s.needFull = payload.GuardHash(next) != resp.StateHash
	if s.needFull {
		w.logf("website guard %s: hub hash differs from ours, a full report will follow", cfg.SiteID)
	}
	w.save(cfg.SiteID, s)
	return false
}

func (w *Watcher) handleErr(id string, err error) {
	var sc interface{ HTTPStatus() int }
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.sites[id]
	if s == nil {
		return
	}
	if errors.As(err, &sc) {
		switch sc.HTTPStatus() {
		case http.StatusNotFound:
			w.logf("website guard %s: site deleted on the hub, stopped", id)
			w.forgetLocked(id)
			return
		case http.StatusConflict, http.StatusTooManyRequests:
			s.waitUntil = w.now().Add(every(s.cfg.DeltaEverySec, defaultDeltaEvery, minDeltaEvery))
			return
		}
	}
	w.logf("website guard %s: report failed, will retry: %v", id, err)
}

// apply returns base with changed merged in and removed deleted.
func apply(base, changed map[string]string, removed []string) map[string]string {
	out := make(map[string]string, len(base)+len(changed))
	for k, v := range base {
		out[k] = v
	}
	for _, p := range removed {
		delete(out, p)
	}
	for k, v := range changed {
		out[k] = v
	}
	return out
}

// Persistence.

type stored struct {
	Root      string            `json:"root"`
	StateHash string            `json:"state_hash"`
	LastFull  int64             `json:"last_full"`
	Files     map[string]string `json:"files"`
}

func (w *Watcher) path(id string) string {
	if w.Dir == "" || id == "" || strings.ContainsAny(id, `/\:`) || strings.Contains(id, "..") {
		return ""
	}
	return filepath.Join(w.Dir, "guard", id+".json.gz")
}

func (w *Watcher) save(id string, s *site) {
	p := w.path(id)
	if p == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		w.logf("website guard: %v", err)
		return
	}
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		w.logf("website guard: %v", err)
		return
	}
	zw := gzip.NewWriter(f)
	err = json.NewEncoder(zw).Encode(stored{Root: s.cfg.Root, StateHash: s.stateHash, LastFull: s.lastFull.Unix(), Files: s.confirmed})
	if cerr := zw.Close(); err == nil {
		err = cerr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, p)
	}
	if err != nil {
		os.Remove(tmp)
		w.logf("website guard: saving manifest: %v", err)
	}
}

// load restores a stored manifest; anything odd means "no baseline" (a full report).
func (w *Watcher) load(id, root string, s *site) {
	p := w.path(id)
	if p == "" {
		return
	}
	f, err := os.Open(p)
	if err != nil {
		return
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return
	}
	var st stored
	if json.NewDecoder(zr).Decode(&st) != nil || st.Root != root || st.Files == nil || payload.GuardHash(st.Files) != st.StateHash {
		return
	}
	s.confirmed, s.stateHash, s.have = st.Files, st.StateHash, true
	s.lastFull = time.Unix(st.LastFull, 0)
}
