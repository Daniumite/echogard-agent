package security

import (
	"context"
	"encoding/base64"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

func winEventXML(id, rec int, at string, data map[string]string) string {
	var b strings.Builder
	b.WriteString(`<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/>`)
	b.WriteString(`<EventID>` + itoa(id) + `</EventID><TimeCreated SystemTime='` + at + `'/><EventRecordID>` + itoa(rec) + `</EventRecordID></System><EventData>`)
	for k, v := range data {
		b.WriteString(`<Data Name='` + k + `'>` + v + `</Data>`)
	}
	b.WriteString(`</EventData></Event>`)
	return b.String()
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestParseWinEvents(t *testing.T) {
	out := winEventXML(4624, 101, "2026-12-09T10:00:00.1234567Z", map[string]string{"TargetUserName": "admin", "TargetDomainName": "WEB01", "LogonType": "10", "IpAddress": "203.0.113.5", "IpPort": "0"}) +
		winEventXML(4624, 102, "2026-12-09T10:00:01Z", map[string]string{"TargetUserName": "svc", "LogonType": "3", "IpAddress": "10.0.0.2"}) +
		winEventXML(4624, 103, "2026-12-09T10:00:02Z", map[string]string{"TargetUserName": "WEB01$", "LogonType": "10", "IpAddress": "10.0.0.2"}) +
		winEventXML(4625, 104, "2026-12-09T10:00:03Z", map[string]string{"TargetUserName": "administrator", "LogonType": "3", "IpAddress": "198.51.100.9", "IpPort": "51000"}) +
		winEventXML(4625, 105, "2026-12-09T10:00:04Z", map[string]string{"TargetUserName": "x", "LogonType": "2", "IpAddress": "-"}) +
		winEventXML(4625, 106, "2026-12-09T10:00:05Z", map[string]string{"TargetUserName": "x", "IpAddress": "127.0.0.1"})
	recs, last, err := ParseWinEvents([]byte(out + "\r\n"))
	if err != nil || last != 106 {
		t.Fatalf("%v %d", err, last)
	}
	if len(recs) != 2 {
		t.Fatalf("%+v", recs)
	}
	if l := recs[0].Login; l == nil || l.User != `WEB01\admin` || l.From != "203.0.113.5" || l.Method != "rdp" || recs[0].T.Unix() != 1796810400 {
		t.Fatalf("login %+v %v", l, recs[0].T)
	}
	if f := recs[1].Fail; f == nil || f.User != "administrator" || f.From != "198.51.100.9" || !f.Failed {
		t.Fatalf("fail %+v", f)
	}
	if _, _, err := ParseWinEvents(nil); err != nil {
		t.Fatal(err)
	}
}

func TestEventLogSourceAndWatcher(t *testing.T) {
	var calls []string
	reply := ""
	src := &EventLogSource{Exec: func(_ context.Context, path string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return []byte(reply), nil
	}}
	reply = winEventXML(4625, 500, "2026-12-09T10:00:00Z", map[string]string{"TargetUserName": "a", "IpAddress": "198.51.100.9"})
	if r, err := src.Records(); err != nil || len(r) != 0 || src.last != 500 {
		t.Fatalf("first call only bookmarks: %v %v %d", r, err, src.last)
	}
	var b strings.Builder
	for i := 0; i < 25; i++ {
		b.WriteString(winEventXML(4625, 501+i, "2026-12-09T10:00:10Z", map[string]string{"TargetUserName": "admin", "IpAddress": "198.51.100.9", "IpPort": "0"}))
	}
	reply = b.String()
	now := time.Date(2026, 12, 9, 10, 2, 0, 0, time.UTC)
	w := &LoginWatcher{Records: src, Now: func() time.Time { return now }}
	ev := w.Poll()
	if !strings.Contains(calls[1], "EventRecordID>500") || src.last != 525 {
		t.Fatalf("query %q last %d", calls[1], src.last)
	}
	if len(ev) != 1 || ev[0].Kind != payload.EventLoginFailed || ev[0].Count != 25 || ev[0].From != "198.51.100.9" {
		t.Fatalf("events %+v", ev)
	}
}

func TestCollectWindows(t *testing.T) {
	var gotScript string
	c := &Collector{OS: "windows", Now: func() time.Time { return time.Unix(1000, 0) },
		ReadFile: func(string) ([]byte, error) { return nil, context.Canceled }, Exists: func(string) bool { return false },
		Exec: func(_ context.Context, path string, args ...string) ([]byte, error) {
			if !strings.HasSuffix(strings.ToLower(path), "powershell.exe") || args[len(args)-2] != "-EncodedCommand" {
				t.Fatalf("%s %v", path, args)
			}
			raw, _ := base64.StdEncoding.DecodeString(args[len(args)-1])
			u := make([]uint16, len(raw)/2)
			for i := range u {
				u[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
			}
			gotScript = string(utf16.Decode(u))
			return []byte(string(rune(0xFEFF)) + `{"updates":[{"title":"2026-12 Cumulative Update (KB5050001)","kb":"KB5050001","severity":"Critical","security":true},{"title":"Defender definitions","kb":"KB2267602","severity":"","security":false}],"reboot":true,"defender":{"mode":"Normal","enabled":true,"realtime":false,"signature_age":9,"threats":1,"threat":"Trojan:Win32/Test"},"errors":[]}`), nil
		}}
	sec, _ := c.Collect(context.Background())
	if !strings.Contains(gotScript, "Microsoft.Update.Session") || !strings.Contains(gotScript, "$q.Online = $false") {
		t.Fatal("script not passed")
	}
	if len(sec.Updates) != 2 || sec.Updates[0].Severity != "critical" || !sec.Updates[0].Security || sec.UpdatesChecked != 1000 {
		t.Fatalf("%+v", sec)
	}
	if !sec.RebootRequired || sec.Defender == nil || !sec.Defender.Active() || sec.Defender.RealTime || sec.Defender.Threats != 1 || sec.Error != "" {
		t.Fatalf("%+v %+v", sec, sec.Defender)
	}
	if (&payload.Defender{Mode: "Passive Mode"}).Active() {
		t.Fatal("passive is not active")
	}
}
