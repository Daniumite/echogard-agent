package security

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

type fakeFS struct {
	files map[string]FileMeta
	sums  map[string]string
	dirs  map[string][]string
	deny  map[string]bool // paths that cannot be read (stat works)
}

func (f *fakeFS) Stat(p string) (FileMeta, error) { return f.files[p], nil }
func (f *fakeFS) List(d string) ([]string, error) {
	if l, ok := f.dirs[d]; ok {
		return l, nil
	}
	return nil, os.ErrPermission
}
func (f *fakeFS) Hash(p string) (string, error) {
	if f.deny[p] {
		return "", os.ErrPermission
	}
	return f.sums[p], nil
}

func meta(mtime, size int64, mode, uid uint32) FileMeta {
	return FileMeta{Exists: true, MTime: mtime, Size: size, Mode: mode, UID: uid}
}

func subjects(ev []payload.Event) []string {
	var s []string
	for _, e := range ev {
		s = append(s, e.Subject+":"+e.Detail)
	}
	sort.Strings(s)
	return s
}

func TestFileWatcherDetectsEachKindOfChange(t *testing.T) {
	fs := &fakeFS{
		files: map[string]FileMeta{
			"/etc/passwd":          meta(1, 100, 0o644, 0),
			"/etc/group":           meta(1, 50, 0o644, 0),
			"/etc/shadow":          meta(1, 80, 0o640, 0),
			"/etc/sudoers":         meta(1, 70, 0o440, 0),
			"/etc/ssh/sshd_config": meta(1, 900, 0o644, 0),
		},
		sums: map[string]string{"/etc/passwd": "p1", "/etc/group": "g1", "/etc/sudoers": "s1", "/etc/ssh/sshd_config": "c1"},
		deny: map[string]bool{"/etc/shadow": true},
	}
	w := &FileWatcher{FS: fs, Now: func() time.Time { return time.Unix(1_800_000_000, 0) },
		Paths: []string{"/etc/ssh/sshd_config", "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/sudoers"}, Dirs: []string{}}
	if ev := w.Check(); len(ev) != 0 {
		t.Fatalf("the first check is the baseline: %+v", ev)
	}
	if ev := w.Check(); len(ev) != 0 {
		t.Fatalf("no change: %+v", ev)
	}
	// touch only: mtime moves, content stays -> nothing
	fs.files["/etc/passwd"] = meta(2, 100, 0o644, 0)
	// content change
	fs.files["/etc/group"] = meta(2, 55, 0o644, 0)
	fs.sums["/etc/group"] = "g2"
	// unreadable file: stat change alone counts
	fs.files["/etc/shadow"] = meta(2, 81, 0o640, 0)
	// mode and owner
	fs.files["/etc/sudoers"] = meta(1, 70, 0o666, 0)
	fs.files["/etc/ssh/sshd_config"] = meta(1, 900, 0o644, 1000)
	ev := w.Check()
	want := []string{"/etc/group:modified", "/etc/shadow:modified", "/etc/ssh/sshd_config:owner", "/etc/sudoers:mode"}
	if got := subjects(ev); !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
	for _, e := range ev {
		if e.Kind != payload.EventFileChanged || e.TS != 1_800_000_000 {
			t.Fatalf("%+v", e)
		}
	}
	if ev := w.Check(); len(ev) != 0 {
		t.Fatalf("a change is reported once: %+v", ev)
	}
	// delete and create
	fs.files["/etc/group"] = FileMeta{}
	if got := subjects(w.Check()); !reflect.DeepEqual(got, []string{"/etc/group:deleted"}) {
		t.Fatalf("%v", got)
	}
	fs.files["/etc/group"] = meta(3, 10, 0o644, 0)
	fs.sums["/etc/group"] = "g3"
	if got := subjects(w.Check()); !reflect.DeepEqual(got, []string{"/etc/group:created"}) {
		t.Fatalf("%v", got)
	}
}

func TestFileWatcherDirectories(t *testing.T) {
	fs := &fakeFS{
		files: map[string]FileMeta{
			"/etc/sudoers.d":                            {Exists: true, Dir: true, MTime: 1, Mode: 0o755},
			"/etc/sudoers.d/90-cloud":                   meta(1, 30, 0o440, 0),
			"/etc/ssh/sshd_config.d/50-cloud-init.conf": meta(1, 20, 0o644, 0),
		},
		sums: map[string]string{"/etc/sudoers.d/90-cloud": "a", "/etc/ssh/sshd_config.d/50-cloud-init.conf": "b"},
		dirs: map[string][]string{"/etc/sudoers.d": {"90-cloud"}, "/etc/ssh/sshd_config.d": {"50-cloud-init.conf"}},
	}
	w := &FileWatcher{FS: fs, Paths: []string{}, Dirs: []string{"/etc/ssh/sshd_config.d", "/etc/sudoers.d"}}
	w.Check()
	// a file is added to sudoers.d: the directory's mtime moves and the file is new
	fs.files["/etc/sudoers.d"] = FileMeta{Exists: true, Dir: true, MTime: 2, Mode: 0o755}
	fs.files["/etc/sudoers.d/evil"] = meta(2, 20, 0o440, 0)
	fs.sums["/etc/sudoers.d/evil"] = "e"
	fs.dirs["/etc/sudoers.d"] = []string{"90-cloud", "evil"}
	if got := subjects(w.Check()); !reflect.DeepEqual(got, []string{"/etc/sudoers.d/evil:created", "/etc/sudoers.d:modified"}) {
		t.Fatalf("%v", got)
	}
	// a drop-in is removed
	fs.files["/etc/ssh/sshd_config.d/50-cloud-init.conf"] = FileMeta{}
	fs.dirs["/etc/ssh/sshd_config.d"] = nil
	if got := subjects(w.Check()); !reflect.DeepEqual(got, []string{"/etc/ssh/sshd_config.d/50-cloud-init.conf:deleted"}) {
		t.Fatalf("%v", got)
	}
}

func TestFileWatcherUnreadableDirectoryIsNotADeletion(t *testing.T) {
	fs := &fakeFS{
		files: map[string]FileMeta{"/etc/sudoers.d": {Exists: true, Dir: true, MTime: 1}, "/etc/sudoers.d/a": meta(1, 1, 0o440, 0)},
		dirs:  map[string][]string{"/etc/sudoers.d": {"a"}},
	}
	w := &FileWatcher{FS: fs, Paths: []string{}, Dirs: []string{"/etc/sudoers.d"}}
	w.Check()
	delete(fs.dirs, "/etc/sudoers.d") // listing now fails (permission)
	if ev := w.Check(); len(ev) != 0 {
		t.Fatalf("a listing that fails is not a deletion: %+v", ev)
	}
}

func TestOSFSOnRealFiles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	var fs OSFS
	m, err := fs.Stat(p)
	if err != nil || !m.Exists || m.Dir || m.Size != 3 {
		t.Fatalf("%+v %v", m, err)
	}
	if m, _ := fs.Stat(filepath.Join(dir, "none")); m.Exists {
		t.Fatal("missing file must not exist")
	}
	h, err := fs.Hash(p)
	if err != nil || h != "7692c3ad3540bb803c020b3aee66cd8887123234ea0c6e7143c0add73ff431ed" {
		t.Fatalf("%s %v", h, err)
	}
	names, err := fs.List(dir)
	if err != nil || len(names) != 1 || names[0] != "f" {
		t.Fatalf("%v %v", names, err)
	}
	w := &FileWatcher{FS: fs, Paths: []string{p}, Dirs: []string{}}
	w.Check()
	os.WriteFile(p, []byte("two!"), 0o644)
	if got := subjects(w.Check()); !reflect.DeepEqual(got, []string{p + ":modified"}) {
		t.Fatalf("%v", got)
	}
}
