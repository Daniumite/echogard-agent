package security

import (
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Daniumite/echogard-agent/internal/agent/tripwire"
	"github.com/Daniumite/echogard-agent/internal/payload"
)

// LoginNoAccess is the detail of the security_error event sent when the agent
// cannot read the journal.
const LoginNoAccess = tripwire.JournalNoAccess

// journalLine splits `journalctl --output=short-unix` ("1800000000.123456
// host sshd[812]: message") into time and message.
var journalLine = regexp.MustCompile(`^(\d{9,11})(?:\.\d+)? \S+ [^\s\[:]+(?:\[\d+\])?: (.*)$`)

// SplitJournalLine returns the time (zero when the line has none) and the
// message of a short-unix journal line.
func SplitJournalLine(line string) (time.Time, string) {
	if m := journalLine.FindStringSubmatch(line); m != nil {
		if sec, err := strconv.ParseInt(m[1], 10, 64); err == nil {
			return time.Unix(sec, 0), m[2]
		}
	}
	return time.Time{}, line
}

// Login is a successful SSH login.
type Login struct {
	User, From, Method string
}

// Failure is one failed SSH attempt. Port identifies the connection so the
// lines one attempt writes ("Invalid user", "Failed password", "Connection
// closed") are counted once.
type Failure struct {
	User, From string
	Port       string
	// Failed is true for a "Failed <method>" line (each one is an attempt);
	// false for lines that only show the connection failed ("Invalid user",
	// "Connection closed by authenticating user").
	Failed bool
}

var (
	reAccepted = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port \d+`)
	reFailed   = regexp.MustCompile(`^Failed (password|keyboard-interactive/pam|keyboard-interactive) for (?:invalid user )?(\S+) from (\S+) port (\d+)`)
	reInvalid  = regexp.MustCompile(`^Invalid user (.*?) from (\S+) port (\d+)`)
	reClosed   = regexp.MustCompile(`^Connection closed by authenticating user (\S+) (\S+) port (\d+)`)
)

// ParseSSHLine classifies one sshd message. At most one of the results is
// non-nil.
func ParseSSHLine(msg string) (*Login, *Failure) {
	msg = strings.TrimSpace(msg)
	if m := reAccepted.FindStringSubmatch(msg); m != nil {
		ip, ok := cleanIP(m[3])
		if !ok {
			return nil, nil
		}
		method := strings.TrimSuffix(m[1], "/pam")
		return &Login{User: cleanUser(m[2]), From: ip, Method: method}, nil
	}
	if m := reFailed.FindStringSubmatch(msg); m != nil {
		if ip, ok := cleanIP(m[3]); ok {
			return nil, &Failure{User: cleanUser(m[2]), From: ip, Port: m[4], Failed: true}
		}
		return nil, nil
	}
	if m := reInvalid.FindStringSubmatch(msg); m != nil {
		if ip, ok := cleanIP(m[2]); ok {
			return nil, &Failure{User: cleanUser(m[1]), From: ip, Port: m[3]}
		}
		return nil, nil
	}
	if m := reClosed.FindStringSubmatch(msg); m != nil {
		if ip, ok := cleanIP(m[2]); ok {
			return nil, &Failure{User: cleanUser(m[1]), From: ip, Port: m[3]}
		}
	}
	return nil, nil
}

func cleanIP(s string) (string, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", false
	}
	return a.Unmap().WithZone("").String(), true
}

// cleanUser keeps a user name printable and short: it ends up in a push-free
// but app-visible field.
func cleanUser(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return clip(s, 64)
}

// FailAggregator sums failed logins per IP per minute.
type FailAggregator struct {
	buckets map[int64]map[string]*ipFails // minute → IP
}

type ipFails struct {
	conns map[string]*connFails // by source port
	users map[string]bool
}

type connFails struct {
	failed int
	other  bool
}

// maxIPsPerMinute bounds memory when a flood comes from many addresses.
const maxIPsPerMinute = 5000

// Add records a failure seen at t.
func (a *FailAggregator) Add(t time.Time, f Failure) {
	if a.buckets == nil {
		a.buckets = map[int64]map[string]*ipFails{}
	}
	min := t.Unix() / 60
	b := a.buckets[min]
	if b == nil {
		b = map[string]*ipFails{}
		a.buckets[min] = b
	}
	ip := b[f.From]
	if ip == nil {
		if len(b) >= maxIPsPerMinute {
			return
		}
		ip = &ipFails{conns: map[string]*connFails{}, users: map[string]bool{}}
		b[f.From] = ip
	}
	c := ip.conns[f.Port]
	if c == nil {
		c = &connFails{}
		ip.conns[f.Port] = c
	}
	if f.Failed {
		c.failed++
	} else {
		c.other = true
	}
	if len(ip.users) < 8 {
		ip.users[f.User] = true
	}
}

// Flush returns one login_failed event per IP for every minute that is over
// at now, and forgets those minutes.
func (a *FailAggregator) Flush(now time.Time) []payload.Event {
	var events []payload.Event
	cur := now.Unix() / 60
	var mins []int64
	for m := range a.buckets {
		if m < cur {
			mins = append(mins, m)
		}
	}
	sort.Slice(mins, func(i, j int) bool { return mins[i] < mins[j] })
	for _, m := range mins {
		ips := make([]string, 0, len(a.buckets[m]))
		for ip := range a.buckets[m] {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		for _, ip := range ips {
			f := a.buckets[m][ip]
			n := 0
			for _, c := range f.conns {
				switch {
				case c.failed > 0:
					n += c.failed
				case c.other:
					n++
				}
			}
			if n == 0 {
				continue
			}
			subject := "*"
			if len(f.users) == 1 {
				for u := range f.users {
					subject = u
				}
			}
			events = append(events, payload.Event{TS: m*60 + 59, Kind: payload.EventLoginFailed, Subject: subject, From: ip, Count: n})
		}
		delete(a.buckets, m)
	}
	return events
}

// LoginWatcher follows sshd in the journal. Successful logins become events
// at once; failures are summed per IP per minute. Without access to the
// journal it reports a security_error once a day.
type LoginWatcher struct {
	// Source delivers short-unix journal lines of sshd. Nil until Start.
	Source tripwire.LineSource
	// NewSource is called once to open the journal (replaceable for tests).
	NewSource func() tripwire.LineSource
	// Records, when set (or NewRecords), replaces the journal: Windows
	// reads the Security event log.
	Records    RecordSource
	NewRecords func() RecordSource
	Now        func() time.Time

	agg     FailAggregator
	errSent time.Time
}

// ErrorEvery is how often a missing journal is reported.
const ErrorEvery = 24 * time.Hour

// sshdMatches selects sshd and its split-out session process.
var sshdMatches = []string{"_COMM=sshd", "_COMM=sshd-session"}

func (w *LoginWatcher) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// Poll reads the new lines and returns the events due.
func (w *LoginWatcher) Poll() []payload.Event {
	if w.Records == nil && w.NewRecords != nil {
		w.Records = w.NewRecords()
	}
	if w.Records != nil {
		return w.pollRecords()
	}
	if w.Source == nil {
		if w.NewSource != nil {
			w.Source = w.NewSource()
		} else {
			w.Source = tripwire.NewJournalSource("short-unix", sshdMatches...)
		}
	}
	now := w.now()
	lines, err := w.Source.Lines()
	var events []payload.Event
	for _, line := range lines {
		t, msg := SplitJournalLine(line)
		if t.IsZero() || t.After(now.Add(time.Minute)) {
			t = now
		}
		login, fail := ParseSSHLine(msg)
		switch {
		case login != nil:
			events = append(events, payload.Event{TS: t.Unix(), Kind: payload.EventLogin, Subject: login.User, From: login.From, Method: login.Method})
		case fail != nil:
			w.agg.Add(t, *fail)
		}
	}
	events = append(events, w.agg.Flush(now)...)
	if err != nil && (w.errSent.IsZero() || now.Sub(w.errSent) >= ErrorEvery) {
		w.errSent = now
		events = append(events, payload.Event{TS: now.Unix(), Kind: payload.EventSecurityError, Subject: "logins", Detail: clip(err.Error(), 200)})
	}
	return events
}

func (w *LoginWatcher) pollRecords() []payload.Event {
	now := w.now()
	recs, err := w.Records.Records()
	var events []payload.Event
	for _, r := range recs {
		t := r.T
		if t.IsZero() || t.After(now.Add(time.Minute)) {
			t = now
		}
		switch {
		case r.Login != nil:
			events = append(events, payload.Event{TS: t.Unix(), Kind: payload.EventLogin, Subject: r.Login.User, From: r.Login.From, Method: r.Login.Method})
		case r.Fail != nil:
			w.agg.Add(t, *r.Fail)
		}
	}
	events = append(events, w.agg.Flush(now)...)
	if err != nil && (w.errSent.IsZero() || now.Sub(w.errSent) >= ErrorEvery) {
		w.errSent = now
		events = append(events, payload.Event{TS: now.Unix(), Kind: payload.EventSecurityError, Subject: "logins", Detail: clip(err.Error(), 200)})
	}
	return events
}

// Close stops the journal follower.
func (w *LoginWatcher) Close() {
	if w.Records != nil {
		w.Records.Close()
	}
	if w.Source != nil {
		w.Source.Close()
	}
}
