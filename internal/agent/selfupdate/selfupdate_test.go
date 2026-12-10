package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/release"
)

type fakeHub struct {
	mu       sync.Mutex
	offer    string            // version offered; "" = 204
	files    map[string][]byte // served under /download/
	results  []map[string]any
	gotToken string
}

func (h *fakeHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case r.URL.Path == "/v1/agent/update":
		h.gotToken = r.Header.Get("Authorization")
		if h.offer == "" {
			w.WriteHeader(204)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"version": h.offer})
	case r.URL.Path == "/v1/agent/update/result":
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		h.results = append(h.results, m)
		w.WriteHeader(204)
	case strings.HasPrefix(r.URL.Path, "/download/"):
		b, ok := h.files[strings.TrimPrefix(r.URL.Path, "/download/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	default:
		http.NotFound(w, r)
	}
}

type rig struct {
	t        *testing.T
	hub      *fakeHub
	u        *Updater
	priv     ed25519.PrivateKey
	restarts int
	// reportAs is what the "agent" writes to last-ok after a restart ("" = nothing).
	reportAs func(installed []byte) string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	hub := &fakeHub{files: map[string][]byte{}}
	srv := httptest.NewServer(hub)
	t.Cleanup(srv.Close)
	bin := filepath.Join(dir, "bin", "monagent")
	os.MkdirAll(filepath.Dir(bin), 0o755)
	os.WriteFile(bin, []byte("BINARY 0.1.0"), 0o755)
	r := &rig{t: t, hub: hub, priv: priv}
	now := time.Unix(1_800_000_000, 0)
	r.u = &Updater{
		HubURL: srv.URL, Token: "agent-token", Version: "0.1.0", OS: "linux", Arch: "amd64", Key: pub,
		Bin: bin, StateDir: filepath.Join(dir, "state"), LastOK: filepath.Join(dir, "last-ok"),
		Now:   func() time.Time { return now },
		Sleep: func(ctx context.Context, d time.Duration) error { now = now.Add(d); return nil },
		RunVersion: func(ctx context.Context, b string) (string, error) {
			data, _ := os.ReadFile(b)
			return "monagent " + strings.TrimPrefix(string(data), "BINARY "), nil
		},
	}
	r.u.Restart = func(ctx context.Context) error {
		r.restarts++
		installed, _ := os.ReadFile(bin)
		if r.reportAs != nil {
			if v := r.reportAs(installed); v != "" {
				WriteLastOK(r.u.LastOK, v, now)
			}
		}
		return nil
	}
	return r
}

// publish serves a signed release with one binary whose content is body.
func (r *rig) publish(version string, body []byte, signWith ed25519.PrivateKey) {
	sum := sha256.Sum256(body)
	m := release.Manifest{Version: version, PublishedAt: 1, Files: map[string]release.File{
		"monagent-linux-amd64": {SHA256: hex.EncodeToString(sum[:]), Size: int64(len(body))},
	}}
	b, _ := json.Marshal(m)
	r.hub.files["release.json"] = b
	r.hub.files["release.json.sig"] = release.Sign(signWith, b)
	r.hub.files["monagent-linux-amd64"] = body
	r.hub.offer = version
}

func TestNothingOffered(t *testing.T) {
	r := newRig(t)
	res, err := r.u.Run(context.Background())
	if err != nil || res.Updated || r.restarts != 0 {
		t.Fatalf("res %+v err %v restarts %d", res, err, r.restarts)
	}
	if r.hub.gotToken != "Bearer agent-token" {
		t.Fatalf("token %q", r.hub.gotToken)
	}
}

func TestUpdateSucceeds(t *testing.T) {
	r := newRig(t)
	r.publish("0.2.0", []byte("BINARY 0.2.0"), r.priv)
	r.reportAs = func(installed []byte) string { return strings.TrimPrefix(string(installed), "BINARY ") }
	res, err := r.u.Run(context.Background())
	if err != nil || !res.Updated || res.RolledBack {
		t.Fatalf("res %+v err %v", res, err)
	}
	if b, _ := os.ReadFile(r.u.Bin); string(b) != "BINARY 0.2.0" {
		t.Fatalf("installed %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(r.u.StateDir, "monagent.prev")); string(b) != "BINARY 0.1.0" {
		t.Fatalf("previous kept %q", b)
	}
	if len(r.hub.results) != 1 || r.hub.results[0]["ok"] != true {
		t.Fatalf("results %v", r.hub.results)
	}
}

func TestRollbackWhenNewAgentIsSilent(t *testing.T) {
	r := newRig(t)
	r.publish("0.2.0", []byte("BINARY 0.2.0"), r.priv)
	// the new agent never reports; the old one does once restored
	r.reportAs = func(installed []byte) string {
		if string(installed) == "BINARY 0.1.0" {
			return "0.1.0"
		}
		return ""
	}
	res, err := r.u.Run(context.Background())
	if err == nil || !res.RolledBack || res.Updated {
		t.Fatalf("res %+v err %v", res, err)
	}
	if b, _ := os.ReadFile(r.u.Bin); string(b) != "BINARY 0.1.0" {
		t.Fatalf("not rolled back: %q", b)
	}
	if r.restarts != 2 {
		t.Fatalf("restarts %d", r.restarts)
	}
	if len(r.hub.results) != 1 || r.hub.results[0]["ok"] != false || !strings.Contains(r.hub.results[0]["error"].(string), "rolled back") {
		t.Fatalf("results %v", r.hub.results)
	}
}

func TestRefusesWhatDoesNotVerify(t *testing.T) {
	_, other, _ := ed25519.GenerateKey(nil)
	cases := map[string]func(r *rig){
		"wrong key": func(r *rig) { r.publish("0.2.0", []byte("BINARY 0.2.0"), other) },
		"tampered binary": func(r *rig) {
			r.publish("0.2.0", []byte("BINARY 0.2.0"), r.priv)
			r.hub.files["monagent-linux-amd64"] = []byte("BINARY 0.2.X")
		},
		"hub offers another version": func(r *rig) {
			r.publish("0.2.0", []byte("BINARY 0.2.0"), r.priv)
			r.hub.offer = "0.3.0"
		},
		"downgrade": func(r *rig) {
			r.u.Version = "0.3.0"
			r.publish("0.2.0", []byte("BINARY 0.2.0"), r.priv)
		},
		"binary reports another version": func(r *rig) { r.publish("0.2.0", []byte("BINARY 0.9.9"), r.priv) },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			setup(r)
			res, err := r.u.Run(context.Background())
			if err == nil || res.Updated || r.restarts != 0 {
				t.Fatalf("res %+v err %v restarts %d", res, err, r.restarts)
			}
			b, _ := os.ReadFile(r.u.Bin)
			if !strings.HasPrefix(string(b), "BINARY 0.1.0") {
				t.Fatalf("binary changed to %q", b)
			}
			if _, err := os.Stat(r.u.Bin + ".new"); !os.IsNotExist(err) {
				t.Fatal("staged file left behind")
			}
		})
	}
}

func TestNoKeyOrDevBuildNeverUpdates(t *testing.T) {
	r := newRig(t)
	r.publish("0.2.0", []byte("BINARY 0.2.0"), r.priv)
	r.u.Key = nil
	if _, err := r.u.Run(context.Background()); err != ErrNoKey {
		t.Fatalf("no key: %v", err)
	}
	r = newRig(t)
	r.publish("0.2.0", []byte("BINARY 0.2.0"), r.priv)
	r.u.Version = "dev"
	if _, err := r.u.Run(context.Background()); err == nil {
		t.Fatal("dev build updated")
	}
}

func TestDownloadSizeLimit(t *testing.T) {
	r := newRig(t)
	r.publish("0.2.0", []byte("BINARY 0.2.0"), r.priv)
	r.hub.files["monagent-linux-amd64"] = append([]byte("BINARY 0.2.0"), make([]byte, 1<<16)...)
	if _, err := r.u.Run(context.Background()); err == nil {
		t.Fatal("oversized binary accepted")
	}
}
