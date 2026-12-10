package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func lines(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func TestWriteAppendsJSONLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(p, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	l.Write("sent", map[string]any{"samples": 3})
	l.Write("sent", map[string]any{"samples": 1})
	got := lines(t, p)
	if len(got) != 2 || got[0]["kind"] != "sent" || got[0]["samples"].(float64) != 3 || got[0]["ts"] == nil {
		t.Fatalf("got %+v", got)
	}
}

func TestRotates(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	l, _ := Open(p, 100)
	for i := 0; i < 5; i++ {
		l.Write("sent", map[string]any{"pad": "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"})
	}
	if _, err := os.Stat(p + ".1"); err != nil {
		t.Fatal("expected rotated file")
	}
	if fi, _ := os.Stat(p); fi.Size() > 100 {
		t.Fatalf("current file too big: %d", fi.Size())
	}
}
