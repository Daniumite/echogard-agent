package security

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// Real sshd messages (OpenSSH 9.x) as `journalctl -o short-unix` prints them.
const (
	jAccepted = "1800000100.123456 web-1 sshd[812]: Accepted publickey for deploy from 203.0.113.7 port 51234 ssh2: ED25519 SHA256:abcdef"
	jPassword = "1800000101.000001 web-1 sshd[813]: Accepted password for root from 198.51.100.4 port 40022 ssh2"
	jKbd      = "1800000102.000001 web-1 sshd[814]: Accepted keyboard-interactive/pam for ana from 2001:db8::7 port 40023 ssh2"
	jSession  = "1800000103.000001 web-1 sshd-session[900]: Accepted publickey for deploy from 203.0.113.7 port 51240 ssh2: RSA SHA256:xyz"
)

func TestParseSSHLine(t *testing.T) {
	cases := []struct {
		msg   string
		login *Login
		fail  *Failure
	}{
		{"Accepted publickey for deploy from 203.0.113.7 port 51234 ssh2: ED25519 SHA256:abc", &Login{"deploy", "203.0.113.7", "publickey"}, nil},
		{"Accepted password for root from 198.51.100.4 port 40022 ssh2", &Login{"root", "198.51.100.4", "password"}, nil},
		{"Accepted keyboard-interactive/pam for ana from 2001:db8::7 port 40023 ssh2", &Login{"ana", "2001:db8::7", "keyboard-interactive"}, nil},
		{"Accepted publickey for x from ::ffff:203.0.113.9 port 1 ssh2", &Login{"x", "203.0.113.9", "publickey"}, nil},
		{"Failed password for root from 198.51.100.23 port 4444 ssh2", nil, &Failure{"root", "198.51.100.23", "4444", true}},
		{"Failed password for invalid user admin from 198.51.100.23 port 4445 ssh2", nil, &Failure{"admin", "198.51.100.23", "4445", true}},
		{"Failed keyboard-interactive/pam for root from 198.51.100.23 port 4446 ssh2", nil, &Failure{"root", "198.51.100.23", "4446", true}},
		{"Invalid user oracle from 198.51.100.23 port 4447", nil, &Failure{"oracle", "198.51.100.23", "4447", false}},
		{"Invalid user  from 198.51.100.23 port 4448", nil, &Failure{"", "198.51.100.23", "4448", false}},
		{"Connection closed by authenticating user root 198.51.100.23 port 4449 [preauth]", nil, &Failure{"root", "198.51.100.23", "4449", false}},
		{"Failed publickey for deploy from 203.0.113.7 port 1 ssh2: RSA SHA256:x", nil, nil},
		{"Accepted password for root from not-an-ip port 22 ssh2", nil, nil},
		{"Connection closed by 203.0.113.7 port 51234 [preauth]", nil, nil},
		{"Received disconnect from 203.0.113.7 port 51234:11: disconnected by user", nil, nil},
		{"", nil, nil},
	}
	for _, c := range cases {
		l, f := ParseSSHLine(c.msg)
		if !reflect.DeepEqual(l, c.login) || !reflect.DeepEqual(f, c.fail) {
			t.Errorf("%q: %+v %+v", c.msg, l, f)
		}
	}
}

func TestCleanUserStripsControlCharacters(t *testing.T) {
	l, _ := ParseSSHLine("Accepted password for ro\x1b[31mot from 203.0.113.7 port 22 ssh2")
	if l == nil || l.User != "ro[31mot" {
		t.Fatalf("%+v", l)
	}
	long := make([]byte, 200)
	for i := range long {
		long[i] = 'a'
	}
	if u := cleanUser(string(long)); len(u) != 64 {
		t.Fatalf("%d", len(u))
	}
}

func TestSplitJournalLine(t *testing.T) {
	ts, msg := SplitJournalLine(jAccepted)
	if ts.Unix() != 1800000100 || msg[:8] != "Accepted" {
		t.Fatalf("%v %q", ts, msg)
	}
	ts, msg = SplitJournalLine(jSession)
	if ts.Unix() != 1800000103 || msg[:8] != "Accepted" {
		t.Fatalf("sshd-session: %v %q", ts, msg)
	}
	ts, msg = SplitJournalLine("Failed password for root from 198.51.100.23 port 1 ssh2")
	if !ts.IsZero() || msg == "" {
		t.Fatalf("a line without a time is kept whole: %v %q", ts, msg)
	}
}

func fail(user, ip, port string, failed bool) Failure {
	return Failure{User: user, From: ip, Port: port, Failed: failed}
}

func TestFailAggregatorSumsPerIPPerMinuteAndCountsAConnectionOnce(t *testing.T) {
	base := time.Unix(1_800_000_000, 0) // a minute boundary
	var a FailAggregator
	// one attempt writes "Invalid user" then "Failed password" on the same port: 1
	a.Add(base.Add(1*time.Second), fail("admin", "198.51.100.23", "4000", false))
	a.Add(base.Add(1*time.Second), fail("admin", "198.51.100.23", "4000", true))
	// a connection with three password tries: 3
	for i := 0; i < 3; i++ {
		a.Add(base.Add(5*time.Second), fail("root", "198.51.100.23", "4001", true))
	}
	// a connection closed before authenticating: 1
	a.Add(base.Add(9*time.Second), fail("root", "198.51.100.23", "4002", false))
	// another address, one user
	a.Add(base.Add(10*time.Second), fail("deploy", "198.51.100.99", "5000", true))
	// next minute, still open: not flushed yet
	a.Add(base.Add(61*time.Second), fail("root", "198.51.100.23", "4100", true))

	ev := a.Flush(base.Add(61 * time.Second))
	if len(ev) != 2 {
		t.Fatalf("%+v", ev)
	}
	e0, e1 := ev[0], ev[1]
	if e0.From != "198.51.100.23" || e0.Count != 5 || e0.Subject != "*" || e0.Kind != payload.EventLoginFailed {
		t.Fatalf("%+v", e0)
	}
	if e1.From != "198.51.100.99" || e1.Count != 1 || e1.Subject != "deploy" {
		t.Fatalf("%+v", e1)
	}
	if e0.TS < base.Unix() || e0.TS >= base.Unix()+60 {
		t.Fatalf("event time must fall in its minute: %d", e0.TS)
	}
	if again := a.Flush(base.Add(62 * time.Second)); len(again) != 0 {
		t.Fatalf("flushed minutes are forgotten: %+v", again)
	}
	if later := a.Flush(base.Add(125 * time.Second)); len(later) != 1 || later[0].Count != 1 {
		t.Fatalf("%+v", later)
	}
}

type fakeLines struct {
	lines  []string
	err    error
	closed bool
}

func (f *fakeLines) Lines() ([]string, error) { l := f.lines; f.lines = nil; return l, f.err }
func (f *fakeLines) Close()                   { f.closed = true }

func TestLoginWatcherEvents(t *testing.T) {
	now := time.Unix(1_800_000_200, 0)
	src := &fakeLines{lines: []string{
		jAccepted, jPassword, jKbd, jSession,
		"1800000110.1 web-1 sshd[1]: Failed password for root from 198.51.100.23 port 7000 ssh2",
		"1800000111.1 web-1 sshd[1]: Failed password for root from 198.51.100.23 port 7001 ssh2",
		"1800000112.1 web-1 sshd[1]: Connection closed by 203.0.113.7 port 1 [preauth]",
	}}
	w := &LoginWatcher{Source: src, Now: func() time.Time { return now }}
	ev := w.Poll()
	var logins, fails []payload.Event
	for _, e := range ev {
		switch e.Kind {
		case payload.EventLogin:
			logins = append(logins, e)
		case payload.EventLoginFailed:
			fails = append(fails, e)
		default:
			t.Fatalf("unexpected %+v", e)
		}
	}
	if len(logins) != 4 || logins[0].Subject != "deploy" || logins[0].From != "203.0.113.7" || logins[0].Method != "publickey" || logins[0].TS != 1800000100 {
		t.Fatalf("%+v", logins)
	}
	if logins[2].Method != "keyboard-interactive" || logins[2].From != "2001:db8::7" {
		t.Fatalf("%+v", logins[2])
	}
	if len(fails) != 1 || fails[0].Count != 2 || fails[0].Subject != "root" {
		t.Fatalf("%+v", fails)
	}
	w.Close()
	if !src.closed {
		t.Fatal("close must stop the follower")
	}
}

func TestLoginWatcherReportsMissingJournalOncePerDay(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	src := &fakeLines{err: errors.New(LoginNoAccess)}
	w := &LoginWatcher{Source: src, Now: func() time.Time { return now }}
	ev := w.Poll()
	if len(ev) != 1 || ev[0].Kind != payload.EventSecurityError || ev[0].Subject != "logins" || ev[0].Detail != "no access to the journal" {
		t.Fatalf("%+v", ev)
	}
	now = now.Add(23 * time.Hour)
	if ev = w.Poll(); len(ev) != 0 {
		t.Fatalf("only once a day: %+v", ev)
	}
	now = now.Add(2 * time.Hour)
	if ev = w.Poll(); len(ev) != 1 {
		t.Fatalf("again after a day: %+v", ev)
	}
}
