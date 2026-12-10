package tripwire

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func appendTo(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(s)
	f.Close()
}

func lines(r Result) []string {
	var out []string
	for _, m := range r.Matches {
		out = append(out, m.ID+":"+m.Line)
	}
	return out
}

func TestStartsAtEndThenMatches(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app.log")
	appendTo(t, p, "old ERROR must not be sent\n")
	var w Watcher
	if errs := w.Set([]Spec{{ID: "t1", Path: p, Pattern: `ERROR|panic`}}); len(errs) != 0 {
		t.Fatal(errs)
	}
	if r := w.Poll(); len(r.Matches) != 0 {
		t.Fatalf("history sent: %v", lines(r))
	}
	appendTo(t, p, "ok line\nERROR db down\npartial ERR")
	r := w.Poll()
	if got := lines(r); len(got) != 1 || got[0] != "t1:ERROR db down" {
		t.Fatalf("got %v", got)
	}
	appendTo(t, p, "OR finished\n")
	if got := lines(w.Poll()); len(got) != 1 || got[0] != "t1:partial ERROR finished" {
		t.Fatalf("partial line: %v", got)
	}
}

func TestPlainPatternIsLiteral(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	appendTo(t, p, "")
	var w Watcher
	w.Set([]Spec{{ID: "t", Path: p, Pattern: "a.b(", Plain: true}})
	w.Poll()
	appendTo(t, p, "axb(\na.b( here\n")
	if got := lines(w.Poll()); len(got) != 1 || got[0] != "t:a.b( here" {
		t.Fatalf("got %v", got)
	}
}

func TestRotationAndTruncation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.log")
	appendTo(t, p, "x\n")
	var w Watcher
	w.Set([]Spec{{ID: "t", Path: p, Pattern: "boom"}})
	w.Poll()
	// rotation: rename away, new file
	os.Rename(p, p+".1")
	appendTo(t, p, "boom 1\n")
	if got := lines(w.Poll()); len(got) != 1 || got[0] != "t:boom 1" {
		t.Fatalf("after rotation %v", got)
	}
	// truncation
	os.WriteFile(p, []byte("boom\n"), 0o644) // copytruncate: the file restarts smaller
	if got := lines(w.Poll()); len(got) != 1 || got[0] != "t:boom" {
		t.Fatalf("after truncation %v", got)
	}
}

func TestCapsAndCuts(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	appendTo(t, p, "")
	var w Watcher
	w.Set([]Spec{{ID: "t", Path: p, Pattern: "E"}})
	w.Poll()
	var b strings.Builder
	for i := 0; i < MaxMatchesPerPoll+5; i++ {
		b.WriteString("E " + strings.Repeat("x", 2000) + "\n")
	}
	appendTo(t, p, b.String())
	r := w.Poll()
	if len(r.Matches) != MaxMatchesPerPoll || r.Suppressed["t"] != 5 {
		t.Fatalf("matches %d suppressed %v", len(r.Matches), r.Suppressed)
	}
	if len(r.Matches[0].Line) != MaxLine {
		t.Fatalf("line not cut: %d", len(r.Matches[0].Line))
	}
}

func TestInvalidSpecs(t *testing.T) {
	var w Watcher
	errs := w.Set([]Spec{
		{ID: "rel", Path: "relative.log", Pattern: "x"},
		{ID: "re", Path: "/var/log/x", Pattern: "("},
		{ID: "empty", Path: "/var/log/x", Pattern: ""},
	})
	if len(errs) != 3 {
		t.Fatalf("errs %v", errs)
	}
}

func TestMissingFileReportsError(t *testing.T) {
	var w Watcher
	w.Set([]Spec{{ID: "t", Path: filepath.Join(t.TempDir(), "nope.log"), Pattern: "x"}})
	if r := w.Poll(); r.Errors["t"] == "" {
		t.Fatal("want an error for a missing file")
	}
}
