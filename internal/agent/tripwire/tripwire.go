// Package tripwire follows log files and reports lines that match an
// owner-defined pattern (spec section 4, "Tripwires"). Only matching lines
// leave the server, cut to MaxLine characters; the rest of the log never does.
package tripwire

import (
	"bytes"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// MaxLine is the most characters of a matching line that are sent.
const MaxLine = 500

// MaxMatchesPerPoll caps matches per tripwire per poll; the rest are counted.
const MaxMatchesPerPoll = 20

// MaxReadPerPoll caps how much new log is read per file per poll, so a log
// that grows very fast cannot make the agent busy.
const MaxReadPerPoll = 4 << 20

// MaxLineBytes is the longest line kept while waiting for its newline.
const MaxLineBytes = 64 << 10

// Spec is one tripwire as configured in the app.
type Spec struct {
	ID      string
	Path    string // absolute path of a file readable by the agent
	Pattern string // RE2 regex, or plain text when Plain
	Plain   bool
}

// Match is one matching line.
type Match struct {
	ID   string
	TS   int64
	Line string
}

// Result of one poll.
type Result struct {
	Matches    []Match
	Suppressed map[string]int // tripwire ID → matches over MaxMatchesPerPoll
	Errors     map[string]string
}

// Compile checks a spec. Use it to validate before saving.
func Compile(s Spec) (*regexp.Regexp, error) {
	if _, isJournal, err := ParseJournalPath(s.Path); isJournal {
		if err != nil {
			return nil, err
		}
	} else if !strings.HasPrefix(s.Path, "/") && !isWindowsAbs(s.Path) {
		return nil, errors.New("tripwire: path must be absolute, or journal / journal:<unit>")
	}
	if s.Pattern == "" || len(s.Pattern) > 512 {
		return nil, errors.New("tripwire: pattern must be 1-512 characters")
	}
	if s.Plain {
		return regexp.Compile(regexp.QuoteMeta(s.Pattern))
	}
	return regexp.Compile(s.Pattern) // RE2: linear time, no backtracking blowups
}

func isWindowsAbs(p string) bool {
	return len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

type tail struct {
	path    string
	offset  int64
	ident   any // os.FileInfo-based identity to notice rotation
	partial []byte
	started bool
	src     LineSource // set for journal tripwires: lines come from journalctl, not a file
}

// Watcher follows the files (and the journal) of a set of tripwires.
type Watcher struct {
	Now func() time.Time
	// Journal starts following the journal for a unit ("" = all). Default:
	// journalctl as a subprocess. Replaceable for tests.
	Journal func(unit string) LineSource

	mu    sync.Mutex
	specs []compiled
	tails map[string]*tail // by path
}

type compiled struct {
	Spec
	re *regexp.Regexp
}

// Set replaces the tripwires. Invalid specs are skipped and reported.
// Files already followed keep their position; new files start at their end
// (history is never sent).
func (w *Watcher) Set(specs []Spec) map[string]string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.tails == nil {
		w.tails = map[string]*tail{}
	}
	errs := map[string]string{}
	w.specs = w.specs[:0]
	keep := map[string]bool{}
	for _, s := range specs {
		re, err := Compile(s)
		if err != nil {
			errs[s.ID] = err.Error()
			continue
		}
		w.specs = append(w.specs, compiled{Spec: s, re: re})
		keep[s.Path] = true
		if w.tails[s.Path] == nil {
			t := &tail{path: s.Path}
			if unit, isJournal, _ := ParseJournalPath(s.Path); isJournal {
				start := w.Journal
				if start == nil {
					start = func(u string) LineSource { return newJournalctl(u) }
				}
				t.src = start(unit)
				if _, err := t.src.Lines(); err != nil { // could not even start
					errs[s.ID] = err.Error()
				}
			} else {
				t.read() // note the current end now: only lines written from here on count
			}
			w.tails[s.Path] = t
		}
	}
	for p, t := range w.tails {
		if !keep[p] {
			if t.src != nil {
				t.src.Close()
			}
			delete(w.tails, p)
		}
	}
	return errs
}

// Poll reads what was appended to each file since the last poll and returns
// matching lines.
func (w *Watcher) Poll() Result {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now
	if w.Now != nil {
		now = w.Now
	}
	res := Result{Suppressed: map[string]int{}, Errors: map[string]string{}}
	counts := map[string]int{}
	for path, t := range w.tails {
		lines, err := t.read()
		if err != nil {
			for _, s := range w.specs {
				if s.Path == path {
					res.Errors[s.ID] = err.Error()
				}
			}
			continue
		}
		for _, line := range lines {
			for _, s := range w.specs {
				if s.Path != path || !s.re.MatchString(line) {
					continue
				}
				counts[s.ID]++
				if counts[s.ID] > MaxMatchesPerPoll {
					res.Suppressed[s.ID]++
					continue
				}
				res.Matches = append(res.Matches, Match{ID: s.ID, TS: now().Unix(), Line: cut(line)})
			}
		}
	}
	return res
}

func cut(s string) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) <= MaxLine {
		return s
	}
	r := []rune(s)
	if len(r) > MaxLine {
		r = r[:MaxLine]
	}
	return string(r)
}

// read returns complete new lines. The first read only finds the end of the
// file. A file that shrank or was replaced (log rotation) is read from the
// start.
func (t *tail) read() ([]string, error) {
	if t.src != nil {
		lines, err := t.src.Lines()
		for i, l := range lines {
			lines[i] = strings.TrimRight(l, "\r")
		}
		return lines, err
	}
	f, err := os.Open(t.path)
	if err != nil {
		t.started = false // wait for it to (re)appear, then start at its end
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	id := fileIdentity(fi)
	if !t.started {
		t.started, t.offset, t.ident, t.partial = true, fi.Size(), id, nil
		return nil, nil
	}
	if id != t.ident || fi.Size() < t.offset {
		t.offset, t.ident, t.partial = 0, id, nil // rotated or truncated
	}
	if fi.Size() == t.offset {
		return nil, nil
	}
	if _, err := f.Seek(t.offset, io.SeekStart); err != nil {
		return nil, err
	}
	buf, err := io.ReadAll(io.LimitReader(f, MaxReadPerPoll))
	if err != nil {
		return nil, err
	}
	t.offset += int64(len(buf))
	data := append(t.partial, buf...)
	var lines []string
	for {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			break
		}
		lines = append(lines, strings.TrimRight(string(data[:i]), "\r"))
		data = data[i+1:]
	}
	if len(data) > MaxLineBytes {
		data = data[:0] // a runaway line without newline: drop it
	}
	t.partial = append([]byte(nil), data...)
	return lines, nil
}
