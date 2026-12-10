package state

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSaveLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "monagent")
	cfg := Config{URL: "https://api.example.com", ServerID: "s1"}
	if err := Save(dir, cfg, "secret"); err != nil {
		t.Fatal(err)
	}
	got, tok, err := Load(dir)
	if err != nil || got != cfg || tok != "secret" {
		t.Fatalf("got %+v %q %v", got, tok, err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(filepath.Join(dir, "token"))
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("token mode %v", fi.Mode().Perm())
		}
	}
}

func TestLoadMissing(t *testing.T) {
	_, _, err := Load(filepath.Join(t.TempDir(), "nope"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("want ErrNotExist, got %v", err)
	}
}
