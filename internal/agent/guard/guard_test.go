package guard

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/agent/send"
	"github.com/Daniumite/echogard-agent/internal/payload"
)

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func write(t *testing.T, root, rel, content string, mtime int64) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, time.Unix(mtime, 0), time.Unix(mtime, 0)); err != nil {
		t.Fatal(err)
	}
}

func TestScan(t *testing.T) {
	tests := []struct {
		name    string
		files   map[string]string
		exclude []string
		media   []string
		want    map[string]string
	}{
		{
			name:  "values use size and mtime",
			files: map[string]string{"index.php": "<?php", "wp-admin/a.php": "x"},
			want: map[string]string{
				"index.php":      payload.GuardFileValue(sha("<?php"), 5, 1700000000),
				"wp-admin/a.php": payload.GuardFileValue(sha("x"), 1, 1700000000),
			},
		},
		{
			name:    "exclude prefixes",
			files:   map[string]string{"a.php": "1", "wp-content/cache/x.php": "2", ".git/config": "3", "wp-content/cachefile.php": "4"},
			exclude: []string{"wp-content/cache/", ".git/"},
			want: map[string]string{
				"a.php":                    payload.GuardFileValue(sha("1"), 1, 1700000000),
				"wp-content/cachefile.php": payload.GuardFileValue(sha("4"), 1, 1700000000),
			},
		},
		{
			name:  "media extension has no hash, case-insensitive, last dot",
			files: map[string]string{"a.JPG": "img", "b.php.png": "x", "c.php": "y", "jpg": "z"},
			media: []string{"jpg", "png"},
			want: map[string]string{
				"a.JPG":     payload.GuardFileValue("", 3, 1700000000),
				"b.php.png": payload.GuardFileValue("", 1, 1700000000),
				"c.php":     payload.GuardFileValue(sha("y"), 1, 1700000000),
				"jpg":       payload.GuardFileValue(sha("z"), 1, 1700000000),
			},
		},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			for p, content := range c.files {
				write(t, root, p, content, 1700000000)
			}
			got, errs, err := Scan(root, c.exclude, c.media, nil, true)
			if err != nil || len(errs) != 0 {
				t.Fatalf("err=%v errs=%v", err, errs)
			}
			if payload.GuardHash(got) != payload.GuardHash(c.want) || len(got) != len(c.want) {
				t.Fatalf("got %v\nwant %v", got, c.want)
			}
		})
	}
}

func TestScanSymlinkNotFollowed(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	write(t, outside, "secret.php", "s", 1)
	write(t, root, "ok.php", "ok", 1)
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.php"), filepath.Join(root, "l.php")); err != nil {
		t.Skip(err)
	}
	got, _, err := Scan(root, nil, nil, nil, true)
	if err != nil || len(got) != 1 || got["ok.php"] == "" {
		t.Fatalf("got %v err %v", got, err)
	}
}

func TestScanDeltaReusesHash(t *testing.T) {
	root := t.TempDir()
	write(t, root, "same.php", "AAAA", 100)
	write(t, root, "edited.php", "BBBB", 100)
	prev := map[string]string{
		"same.php":   payload.GuardFileValue("fake-hash", 4, 100), // size+mtime match: reused as is
		"edited.php": payload.GuardFileValue("old", 4, 99),        // mtime differs: rehashed
	}
	got, _, err := Scan(root, nil, nil, prev, false)
	if err != nil {
		t.Fatal(err)
	}
	if got["same.php"] != prev["same.php"] {
		t.Errorf("hash not reused: %s", got["same.php"])
	}
	if got["edited.php"] != payload.GuardFileValue(sha("BBBB"), 4, 100) {
		t.Errorf("changed file not rehashed: %s", got["edited.php"])
	}
	all, _, _ := Scan(root, nil, nil, prev, true)
	if all["same.php"] != payload.GuardFileValue(sha("AAAA"), 4, 100) {
		t.Errorf("hashAll must rehash: %s", all["same.php"])
	}
}

func TestScanUnreadableAndCap(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a non-root unix user")
	}
	root := t.TempDir()
	write(t, root, "ok.php", "ok", 5)
	write(t, root, "locked.php", "no", 5)
	os.Chmod(filepath.Join(root, "locked.php"), 0)
	got, errs, err := Scan(root, nil, nil, nil, true)
	if err != nil || len(errs) != 1 || !strings.HasPrefix(errs[0], "read locked.php") {
		t.Fatalf("err=%v errs=%v", err, errs)
	}
	if got["locked.php"] != payload.GuardFileValue("", 2, 5) {
		t.Errorf("locked = %q", got["locked.php"])
	}
}

func TestScanBadRoot(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a.php", "x", 1)
	_, errs, err := Scan(root, nil, nil, nil, true)
	if err != nil || len(errs) != 0 {
		t.Fatal(err, errs)
	}
	if _, _, err := Scan(filepath.Join(root, "nope"), nil, nil, nil, true); err == nil {
		t.Error("missing root must fail")
	}
	if _, _, err := Scan(filepath.Join(root, "a.php"), nil, nil, nil, true); err == nil {
		t.Error("file root must fail")
	}
}

// fakeHub applies reports like the real hub (without alerts).
type fakeHub struct {
	mu       sync.Mutex
	files    map[string]string
	have     bool
	reports  []payload.GuardReport
	status   int // when non-zero, answer this status once
	forceBad bool
	ts       *httptest.Server
}

func newHub(t *testing.T) *fakeHub {
	h := &fakeHub{}
	h.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if r.URL.Path != "/v1/guard/report" || r.Header.Get("Authorization") != "Bearer tok" || r.Header.Get("Content-Encoding") != "gzip" {
			t.Errorf("bad request %s %v", r.URL.Path, r.Header)
		}
		var rep payload.GuardReport
		if err := decodeGz(r, &rep); err != nil {
			t.Errorf("decode: %v", err)
			w.WriteHeader(400)
			return
		}
		h.reports = append(h.reports, rep)
		if h.status != 0 {
			w.WriteHeader(h.status)
			h.status = 0
			return
		}
		resp := payload.GuardResponse{OK: true}
		switch {
		case rep.Kind == payload.GuardFull:
			h.files, h.have = rep.Files, true
		case !h.have || rep.Base != payload.GuardHash(h.files):
			resp.OK, resp.NeedFull = false, true
		default:
			next := map[string]string{}
			for k, v := range h.files {
				next[k] = v
			}
			for _, p := range rep.Removed {
				delete(next, p)
			}
			for k, v := range rep.Files {
				next[k] = v
			}
			h.files = next
		}
		resp.StateHash = payload.GuardHash(h.files)
		if h.forceBad {
			resp.StateHash = "bad"
		}
		json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(h.ts.Close)
	return h
}

func (h *fakeHub) kinds() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var k []string
	for _, r := range h.reports {
		k = append(k, r.Kind)
	}
	return k
}

func newWatcher(t *testing.T, h *fakeHub, dir string, now *time.Time) *Watcher {
	c := &send.Client{BaseURL: h.ts.URL, Token: "tok", AgentVersion: "9.9"}
	return &Watcher{Dir: dir, Send: c, Version: "9.9", Now: func() time.Time { return *now }, Logf: t.Logf}
}

func gs(root string) payload.GuardSite {
	return payload.GuardSite{SiteID: "s1", Root: root, DeltaEverySec: 600, FullEverySec: 86400, MediaExt: []string{"jpg"}}
}

// turn runs everything that is due at *now, synchronously.
func turn(w *Watcher, now time.Time) []Job {
	jobs := w.Due(now)
	for _, j := range jobs {
		w.Run(context.Background(), j)
	}
	return jobs
}

func TestWatcherFullThenDeltaThenRemoved(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	write(t, root, "a.php", "A", 10)
	write(t, root, "b.php", "B", 10)
	write(t, root, "pic.jpg", "img", 10)
	hub := newHub(t)
	now := time.Unix(1_000_000, 0)
	w := newWatcher(t, hub, dir, &now)
	w.Set([]payload.GuardSite{gs(root)})

	if jobs := turn(w, now); len(jobs) != 1 || !jobs[0].Full {
		t.Fatalf("first job must be full: %+v", jobs)
	}
	if len(hub.files) != 3 || hub.files["pic.jpg"] != payload.GuardFileValue("", 3, 10) {
		t.Fatalf("hub files %v", hub.files)
	}
	if hub.reports[0].Reporter != "monagent/9.9" || hub.reports[0].SiteID != "s1" {
		t.Errorf("report meta %+v", hub.reports[0])
	}
	if jobs := turn(w, now.Add(5*time.Minute)); len(jobs) != 0 {
		t.Fatalf("nothing due after 5 min: %+v", jobs)
	}

	// Change one file, add one, remove one.
	write(t, root, "a.php", "AA", 20)
	write(t, root, "new.php", "N", 20)
	os.Remove(filepath.Join(root, "b.php"))
	now = now.Add(10 * time.Minute)
	if jobs := turn(w, now); len(jobs) != 1 || jobs[0].Full {
		t.Fatalf("expected a delta: %+v", jobs)
	}
	d := hub.reports[len(hub.reports)-1]
	if d.Kind != payload.GuardDelta || len(d.Files) != 2 || len(d.Removed) != 1 || d.Removed[0] != "b.php" {
		t.Fatalf("delta %+v", d)
	}
	if d.Base == "" || d.Files["new.php"] != payload.GuardFileValue(sha("N"), 1, 20) {
		t.Fatalf("delta %+v", d)
	}
	want, _, _ := Scan(root, nil, []string{"jpg"}, nil, true)
	if payload.GuardHash(hub.files) != payload.GuardHash(want) {
		t.Fatalf("hub %v want %v", hub.files, want)
	}

	// Quiet delta is empty.
	now = now.Add(10 * time.Minute)
	turn(w, now)
	q := hub.reports[len(hub.reports)-1]
	if q.Kind != payload.GuardDelta || len(q.Files) != 0 || len(q.Removed) != 0 {
		t.Fatalf("quiet delta %+v", q)
	}
	if raw, _ := json.Marshal(q); !strings.Contains(string(raw), `"files":{}`) {
		t.Errorf("files must encode as {}: %s", raw)
	}

	// Nightly full.
	now = now.Add(24 * time.Hour)
	if jobs := turn(w, now); len(jobs) != 1 || !jobs[0].Full {
		t.Fatalf("expected nightly full: %+v", jobs)
	}
}

func TestWatcherPersistence(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	write(t, root, "a.php", "A", 10)
	hub := newHub(t)
	now := time.Unix(1_000_000, 0)
	w := newWatcher(t, hub, dir, &now)
	w.Set([]payload.GuardSite{gs(root)})
	turn(w, now)

	p := filepath.Join(dir, "guard", "s1.json.gz")
	if st, err := os.Stat(p); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode().Perm())
	}

	now = now.Add(10 * time.Minute)
	w2 := newWatcher(t, hub, dir, &now)
	w2.Set([]payload.GuardSite{gs(root)})
	if jobs := turn(w2, now); len(jobs) != 1 || jobs[0].Full {
		t.Fatalf("restart must send a delta, got %+v", jobs)
	}
	if k := hub.kinds(); len(k) != 2 || k[1] != payload.GuardDelta {
		t.Fatalf("kinds %v", k)
	}

	// A different root invalidates the stored manifest; corrupt files too.
	w3 := newWatcher(t, hub, dir, &now)
	w3.Set([]payload.GuardSite{gs(t.TempDir())})
	if jobs := w3.Due(now.Add(time.Hour)); len(jobs) != 1 || !jobs[0].Full {
		t.Fatalf("new root must be full: %+v", jobs)
	}
	os.WriteFile(p, []byte("garbage"), 0o600)
	w4 := newWatcher(t, hub, dir, &now)
	w4.Set([]payload.GuardSite{gs(root)})
	if jobs := w4.Due(now.Add(time.Hour)); len(jobs) != 1 || !jobs[0].Full {
		t.Fatalf("corrupt file must be full: %+v", jobs)
	}
}

func TestWatcherNeedFull(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	write(t, root, "a.php", "A", 10)
	hub := newHub(t)
	now := time.Unix(1_000_000, 0)
	w := newWatcher(t, hub, dir, &now)
	w.Set([]payload.GuardSite{gs(root)})
	turn(w, now)

	// The hub loses its baseline: the next delta gets need_full and a full follows at once.
	hub.mu.Lock()
	hub.have = false
	hub.mu.Unlock()
	now = now.Add(10 * time.Minute)
	turn(w, now)
	if k := hub.kinds(); strings.Join(k, ",") != "full,delta,full" {
		t.Fatalf("kinds %v", k)
	}
	if !hub.have || len(hub.files) != 1 {
		t.Fatalf("hub did not get the full: %v", hub.files)
	}
}

func TestWatcherHashMismatchMarksNeedFull(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	write(t, root, "a.php", "A", 10)
	hub := newHub(t)
	hub.forceBad = true
	now := time.Unix(1_000_000, 0)
	w := newWatcher(t, hub, dir, &now)
	w.Set([]payload.GuardSite{gs(root)})
	turn(w, now)
	hub.forceBad = false
	if jobs := w.Due(now.Add(10 * time.Minute)); len(jobs) != 1 || !jobs[0].Full {
		t.Fatalf("mismatch must lead to a full: %+v", jobs)
	}
}

func TestWatcherStatuses(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		wantForget bool
		wantWait   bool
	}{
		{"404 forgets the site", 404, true, false},
		{"409 waits", 409, false, true},
		{"429 waits", 429, false, true},
		{"500 retries next turn", 500, false, false},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			root, dir := t.TempDir(), t.TempDir()
			write(t, root, "a.php", "A", 10)
			hub := newHub(t)
			now := time.Unix(1_000_000, 0)
			w := newWatcher(t, hub, dir, &now)
			w.Set([]payload.GuardSite{gs(root)})
			hub.status = c.status
			turn(w, now)

			w.mu.Lock()
			s := w.sites["s1"]
			w.mu.Unlock()
			if c.wantForget {
				if s != nil {
					t.Fatal("site must be forgotten")
				}
				if jobs := w.Due(now.Add(time.Hour)); len(jobs) != 0 {
					t.Fatalf("forgotten site is due: %+v", jobs)
				}
				return
			}
			if s == nil || s.have {
				t.Fatalf("site state %+v", s)
			}
			if c.wantWait && w.Due(now.Add(time.Minute)) != nil {
				t.Fatal("must wait after 409/429")
			}
			if jobs := turn(w, now.Add(11*time.Minute)); len(jobs) != 1 || !jobs[0].Full {
				t.Fatalf("next turn must send a full: %+v", jobs)
			}
			if !hub.have {
				t.Fatal("full not delivered")
			}
		})
	}
}

func TestWatcherNetworkErrorKeepsManifest(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	write(t, root, "a.php", "A", 10)
	hub := newHub(t)
	now := time.Unix(1_000_000, 0)
	w := newWatcher(t, hub, dir, &now)
	w.Set([]payload.GuardSite{gs(root)})
	turn(w, now)

	hub.ts.Close() // network down
	write(t, root, "a.php", "AA", 20)
	now = now.Add(10 * time.Minute)
	turn(w, now)
	w.mu.Lock()
	s := w.sites["s1"]
	if !s.have || s.confirmed["a.php"] != payload.GuardFileValue(sha("A"), 1, 10) {
		t.Errorf("confirmed manifest changed: %v", s.confirmed)
	}
	w.mu.Unlock()
	if jobs := w.Due(now.Add(10 * time.Minute)); len(jobs) != 1 || jobs[0].Full {
		t.Fatalf("must retry a delta: %+v", jobs)
	}
}

func TestSetForgetsRemovedSites(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	write(t, root, "a.php", "A", 10)
	hub := newHub(t)
	now := time.Unix(1_000_000, 0)
	w := newWatcher(t, hub, dir, &now)
	w.Set([]payload.GuardSite{gs(root)})
	turn(w, now)
	w.Set([]payload.GuardSite{})
	if _, err := os.Stat(filepath.Join(dir, "guard", "s1.json.gz")); err == nil {
		t.Error("stored manifest should be deleted")
	}
	if jobs := w.Due(now.Add(time.Hour)); len(jobs) != 0 {
		t.Errorf("due: %+v", jobs)
	}
}

func TestSiteBusyOneAtATime(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a.php", "A", 10)
	hub := newHub(t)
	now := time.Unix(1_000_000, 0)
	w := newWatcher(t, hub, "", &now)
	w.Set([]payload.GuardSite{gs(root)})
	if len(w.Due(now)) != 1 || len(w.Due(now)) != 0 {
		t.Fatal("a site with a running job must not be due again")
	}
}

func decodeGz(r *http.Request, v any) error {
	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		return err
	}
	return json.NewDecoder(zr).Decode(v)
}
