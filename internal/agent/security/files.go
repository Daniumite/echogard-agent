package security

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// Critical files (spec: milestone 3). Checked with stat only, so a file the
// agent cannot read (shadow, sudoers) still works; readable files also get a
// SHA-256 so a touch without a change is not reported.
var (
	criticalFiles = []string{"/etc/ssh/sshd_config", "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/sudoers"}
	// criticalDirs are watched as a directory (its mtime changes when a file
	// is added or removed) and file by file when they can be listed.
	criticalDirs = []string{"/etc/ssh/sshd_config.d", "/etc/sudoers.d"}
	// dirIsEntry marks the directories that are an entry themselves.
	dirIsEntry = map[string]bool{"/etc/sudoers.d": true}
)

// FileCheckEvery is how often critical files are checked.
const FileCheckEvery = 60 * time.Second

// maxHashBytes is the largest file that is hashed.
const maxHashBytes = 4 << 20

// maxFileEvents bounds the events of one check.
const maxFileEvents = 50

// FileMeta is what stat tells about a path.
type FileMeta struct {
	Exists bool
	Dir    bool
	MTime  int64 // unix nanoseconds
	Size   int64
	Mode   uint32
	UID    uint32
	GID    uint32
}

// FS is the part of the file system the watcher uses.
type FS interface {
	Stat(path string) (FileMeta, error)
	// List returns the names (not paths) in a directory.
	List(dir string) ([]string, error)
	// Hash returns the SHA-256 hex of the file, or an error when it cannot
	// be read (permissions, too large).
	Hash(path string) (string, error)
}

// OSFS is the real file system.
type OSFS struct{}

// Stat implements FS.
func (OSFS) Stat(path string) (FileMeta, error) {
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return FileMeta{}, nil
	}
	if err != nil {
		return FileMeta{}, err
	}
	m := FileMeta{Exists: true, Dir: fi.IsDir(), MTime: fi.ModTime().UnixNano(), Size: fi.Size(), Mode: uint32(fi.Mode())}
	m.UID, m.GID = owner(fi)
	return m, nil
}

// List implements FS.
func (OSFS) List(dir string) ([]string, error) {
	es, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(es))
	for _, e := range es {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, nil
}

// Hash implements FS.
func (OSFS) Hash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHashBytes)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type fileState struct {
	meta FileMeta
	sum  string // "" when unreadable
}

// FileWatcher reports changes to the critical files. The first check only
// records the baseline.
type FileWatcher struct {
	FS    FS
	Now   func() time.Time
	Paths []string // overrides the built-in list (tests)
	Dirs  []string

	prev map[string]fileState
}

// NewFileWatcher watches the built-in list on the real file system.
func NewFileWatcher() *FileWatcher {
	w := &FileWatcher{FS: OSFS{}}
	if runtime.GOOS == "windows" {
		w.Paths, w.Dirs = WindowsCriticalFiles()
	}
	return w
}

// WindowsCriticalFiles are the hosts file and the all-users Startup folder
// (a program dropped there runs at every sign-in).
func WindowsCriticalFiles() (files, dirs []string) {
	data := os.Getenv("ProgramData")
	if data == "" {
		data = `C:\ProgramData`
	}
	return []string{filepath.Join(systemRoot(), "System32", "drivers", "etc", "hosts")},
		[]string{filepath.Join(data, "Microsoft", "Windows", "Start Menu", "Programs", "StartUp")}
}

func (w *FileWatcher) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *FileWatcher) targets() (files, dirs []string) {
	files, dirs = w.Paths, w.Dirs
	if files == nil && dirs == nil {
		files, dirs = criticalFiles, criticalDirs
	}
	return
}

// snapshot reads the current state of everything watched.
func (w *FileWatcher) snapshot() (cur map[string]fileState, failed map[string]bool) {
	cur, failed = map[string]fileState{}, map[string]bool{}
	files, dirs := w.targets()
	read := func(p string) {
		m, err := w.FS.Stat(p)
		if err != nil {
			failed[p] = true // cannot tell: keep the old state (see Check)
			return
		}
		st := fileState{meta: m}
		if m.Exists && !m.Dir && m.Size <= maxHashBytes {
			if sum, err := w.FS.Hash(p); err == nil {
				st.sum = sum
			}
		}
		cur[p] = st
	}
	for _, p := range files {
		read(p)
	}
	for _, d := range dirs {
		if dirIsEntry[d] {
			read(d)
		}
		names, err := w.FS.List(d)
		if err != nil { // cannot list (permissions): keep what we knew, it is not a deletion
			for p, st := range w.prev {
				if strings.HasPrefix(p, d+"/") {
					cur[p] = st
				}
			}
			continue
		}
		for _, n := range names {
			if strings.ContainsAny(n, "\x00/\n") || n == "." || n == ".." {
				continue
			}
			read(filepath.Join(d, n))
		}
	}
	return cur, failed
}

// Check compares with the previous check and returns file_changed events.
func (w *FileWatcher) Check() []payload.Event {
	cur, failed := w.snapshot()
	if w.prev == nil {
		w.prev = cur
		return nil
	}
	var events []payload.Event
	now := w.now().Unix()
	paths := map[string]bool{}
	for p := range cur {
		paths[p] = true
	}
	for p := range w.prev {
		paths[p] = true
	}
	sorted := make([]string, 0, len(paths))
	for p := range paths {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)
	for _, p := range sorted {
		old, hadOld := w.prev[p]
		now2, hasNew := cur[p]
		if !hasNew {
			if failed[p] { // stat failed this time: keep what we knew
				cur[p] = old
				continue
			}
			now2 = fileState{} // no longer listed: gone
		}
		if !hadOld {
			old = fileState{}
		}
		if kind := DiffFile(old, now2); kind != "" && len(events) < maxFileEvents {
			events = append(events, payload.Event{TS: now, Kind: payload.EventFileChanged, Subject: p, Detail: kind})
		}
	}
	w.prev = cur
	return events
}

// DiffFile names what changed between two states: "created", "deleted",
// "modified", "mode", "owner", or "" when nothing the owner cares about
// (a touch that left the content alone is nothing).
func DiffFile(old, cur fileState) string {
	switch {
	case !old.meta.Exists && !cur.meta.Exists:
		return ""
	case !old.meta.Exists:
		return "created"
	case !cur.meta.Exists:
		return "deleted"
	}
	if cur.meta.Dir || old.meta.Dir {
		if cur.meta.MTime != old.meta.MTime {
			return "modified"
		}
	} else if cur.meta.MTime != old.meta.MTime || cur.meta.Size != old.meta.Size {
		if old.sum != "" && cur.sum != "" {
			if old.sum != cur.sum {
				return "modified"
			}
		} else {
			return "modified"
		}
	}
	if cur.meta.Mode != old.meta.Mode {
		return "mode"
	}
	if cur.meta.UID != old.meta.UID || cur.meta.GID != old.meta.GID {
		return "owner"
	}
	return ""
}
