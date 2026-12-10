package tripwire

import (
	"bufio"
	"errors"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// A tripwire whose path is "journal" follows the whole systemd journal; one
// whose path is "journal:<unit>" follows a single unit. Matching, limits and
// what leaves the server are the same as for files.

// JournalNoAccess is the error reported when the agent may not read the journal.
const JournalNoAccess = "no access to the journal"

var unitRE = regexp.MustCompile(`^[A-Za-z0-9@._:-]{1,128}$`)

// ParseJournalPath reports whether path names the journal and, if so, the
// unit ("" = all units). The unit is validated strictly: it ends up as an
// argument of journalctl (never through a shell).
func ParseJournalPath(path string) (unit string, ok bool, err error) {
	switch {
	case path == "journal":
		return "", true, nil
	case strings.HasPrefix(path, "journal:"):
		unit = strings.TrimPrefix(path, "journal:")
		if !unitRE.MatchString(unit) || unit[0] == '-' {
			return "", true, errors.New("tripwire: journal unit must be 1-128 letters, digits, @ . _ : or -")
		}
		return unit, true, nil
	}
	return "", false, nil
}

// LineSource delivers new lines from a followed source.
type LineSource interface {
	// Lines returns the lines that arrived since the last call. A non-nil
	// error means the source cannot work right now (the lines are dropped).
	Lines() ([]string, error)
	Close()
}

const (
	// maxJournalBuffered bounds the lines waiting between two polls.
	maxJournalBuffered = 5000
	// journalRetry is how long to wait before starting journalctl again.
	journalRetry = 5 * time.Minute
)

// journalctl follows the journal with a subprocess (no shell).
type journalctl struct {
	bin  string
	unit string
	// output is the journalctl --output format ("cat" when empty); matches
	// are extra journal match arguments such as "_COMM=sshd".
	output  string
	matches []string
	now     func() time.Time

	mu        sync.Mutex
	cmd       *exec.Cmd
	lines     []string
	errMsg    string
	exited    bool
	startedAt time.Time
}

func newJournalctl(unit string) *journalctl {
	j := &journalctl{bin: "journalctl", unit: unit, now: time.Now}
	j.start()
	return j
}

// NewJournalSource follows the whole journal with the given output format
// (for example "short-unix") and journal matches (for example "_COMM=sshd").
// The same rules as for journal Tripwires apply: no shell, read-only, and
// an error from Lines when the user may not read the journal.
func NewJournalSource(output string, matches ...string) LineSource {
	j := &journalctl{bin: "journalctl", output: output, matches: matches, now: time.Now}
	j.start()
	return j
}

func (j *journalctl) args() []string {
	out := j.output
	if out == "" {
		out = "cat"
	}
	a := []string{"--follow", "--lines=0", "--output=" + out, "--no-pager"}
	if j.unit != "" {
		a = append(a, "--unit="+j.unit)
	}
	return append(a, j.matches...)
}

// start launches the process. Caller must not hold j.mu.
func (j *journalctl) start() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.lines, j.errMsg, j.exited, j.startedAt = nil, "", false, j.now()
	cmd := exec.Command(j.bin, j.args()...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		j.fail("cannot read journalctl: " + err.Error())
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		j.fail("cannot read journalctl: " + err.Error())
		return
	}
	if err := cmd.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			j.fail("journalctl is not installed")
		} else {
			j.fail("cannot start journalctl: " + err.Error())
		}
		return
	}
	j.cmd = cmd
	go j.readLines(stdout)
	go j.readStderr(stderr, cmd)
	go func() {
		err := cmd.Wait()
		j.mu.Lock()
		defer j.mu.Unlock()
		if j.cmd == cmd {
			j.exited = true
			if j.errMsg == "" {
				msg := "journalctl stopped"
				if err != nil {
					msg += ": " + err.Error()
				}
				j.errMsg = msg
			}
		}
	}()
}

// fail records an error and marks the process as not running. Caller holds j.mu.
func (j *journalctl) fail(msg string) {
	j.errMsg, j.exited = msg, true
}

func (j *journalctl) readLines(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), MaxLineBytes)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		j.mu.Lock()
		if len(j.lines) >= maxJournalBuffered {
			j.lines = j.lines[1:] // keep the newest
		}
		j.lines = append(j.lines, line)
		j.mu.Unlock()
	}
	if err := sc.Err(); err != nil { // a line longer than MaxLineBytes: skip the rest of the stream
		io.Copy(io.Discard, r)
	}
}

// readStderr watches for the messages journalctl prints when the user may not
// read the journal. It keeps running (showing only the user's own messages),
// so the agent stops it.
func (j *journalctl) readStderr(r io.Reader, cmd *exec.Cmd) {
	sc := bufio.NewScanner(io.LimitReader(r, 64<<10))
	for sc.Scan() {
		low := strings.ToLower(sc.Text())
		if strings.Contains(low, "not seeing messages from other users") ||
			strings.Contains(low, "permission denied") ||
			strings.Contains(low, "insufficient permissions") ||
			strings.Contains(low, "no journal files were") {
			j.mu.Lock()
			if j.cmd == cmd && j.errMsg == "" {
				j.errMsg = JournalNoAccess
				cmd.Process.Kill()
			}
			j.mu.Unlock()
		}
	}
	io.Copy(io.Discard, r)
}

// Lines drains the lines received since the last call. When the process has
// stopped it is started again after journalRetry.
func (j *journalctl) Lines() ([]string, error) {
	j.mu.Lock()
	if j.exited && j.now().Sub(j.startedAt) >= journalRetry {
		j.mu.Unlock()
		j.start()
		j.mu.Lock()
	}
	defer j.mu.Unlock()
	if j.errMsg != "" {
		return nil, errors.New(j.errMsg)
	}
	out := j.lines
	j.lines = nil
	return out, nil
}

// Close stops the process.
func (j *journalctl) Close() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.cmd != nil && j.cmd.Process != nil {
		j.cmd.Process.Kill()
	}
	j.cmd = nil
	j.exited = true
}
