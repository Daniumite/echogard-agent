package security

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Record is one login or failed login read from a source other than the
// journal (Windows: the Security event log).
type Record struct {
	T     time.Time
	Login *Login
	Fail  *Failure
}

// RecordSource delivers the records since the last call.
type RecordSource interface {
	Records() ([]Record, error)
	Close()
}

// winEvent is the part of a Security log event that is read.
type winEvent struct {
	System struct {
		EventID       int    `xml:"EventID"`
		EventRecordID uint64 `xml:"EventRecordID"`
		TimeCreated   struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

func (e winEvent) field(name string) string {
	for _, d := range e.Data {
		if d.Name == name {
			return strings.TrimSpace(d.Value)
		}
	}
	return ""
}

// logonRemoteInteractive is the logon type of a Remote Desktop sign-in.
// Network sign-ins (type 3) succeed all day on file servers, so only their
// failures are counted.
const logonRemoteInteractive = "10"

// ParseWinEvents reads wevtutil's /f:xml output (events one after another,
// no root element) and returns the records and the highest record ID.
// Successful logins are Remote Desktop sign-ins (logon type 10) from an
// address; failures are any failed sign-in from an address (RDP, SMB,
// WinRM…), which is what a brute-force attempt looks like.
func ParseWinEvents(out []byte) ([]Record, uint64, error) {
	dec := xml.NewDecoder(bytes.NewReader(out))
	var recs []Record
	var last uint64
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return recs, last, nil
		}
		if err != nil {
			return recs, last, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "Event" {
			continue
		}
		var ev winEvent
		if err := dec.DecodeElement(&ev, &se); err != nil {
			return recs, last, err
		}
		last = max(last, ev.System.EventRecordID)
		t, _ := time.Parse(time.RFC3339Nano, ev.System.TimeCreated.SystemTime)
		ip, ok := cleanIP(ev.field("IpAddress"))
		if !ok || ip == "127.0.0.1" || ip == "::1" {
			continue
		}
		user := ev.field("TargetUserName")
		if d := ev.field("TargetDomainName"); d != "" && d != "-" && user != "" && !strings.EqualFold(d, "WORKGROUP") {
			user = d + `\` + user
		}
		user = cleanUser(user)
		port := ev.field("IpPort")
		switch ev.System.EventID {
		case 4624:
			if ev.field("LogonType") != logonRemoteInteractive || strings.HasSuffix(user, "$") {
				continue
			}
			recs = append(recs, Record{T: t, Login: &Login{User: user, From: ip, Method: "rdp"}})
		case 4625:
			if user == "" || user == "-" {
				user = "*"
			}
			recs = append(recs, Record{T: t, Fail: &Failure{User: user, From: ip, Port: port + "/" + strconv.FormatUint(ev.System.EventRecordID, 10), Failed: true}})
		}
	}
}

// EventLogSource follows the Security log with wevtutil (no PowerShell:
// it runs every poll). The first call only finds where the log ends.
type EventLogSource struct {
	Exec Exec
	last uint64
	init bool
}

// NewEventLogSource reads the real Security log.
func NewEventLogSource() RecordSource { return &EventLogSource{Exec: RunCommand} }

func wevtutilPath() string { return filepath.Join(systemRoot(), "System32", "wevtutil.exe") }

// maxEventsPerPoll bounds one read; the rest comes at the next poll.
const maxEventsPerPoll = 2000

// Records implements RecordSource.
func (s *EventLogSource) Records() ([]Record, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if !s.init {
		out, err := s.Exec(ctx, wevtutilPath(), "qe", "Security", "/rd:true", "/c:1", "/f:xml")
		if err != nil {
			return nil, fmt.Errorf("security log: %w", err)
		}
		_, s.last, err = ParseWinEvents(out)
		if err != nil {
			return nil, errors.New("security log: unreadable output")
		}
		s.init = true
		return nil, nil
	}
	q := fmt.Sprintf("*[System[(EventID=4624 or EventID=4625) and EventRecordID>%d]]", s.last)
	out, err := s.Exec(ctx, wevtutilPath(), "qe", "Security", "/q:"+q, "/c:"+strconv.Itoa(maxEventsPerPoll), "/f:xml")
	if err != nil {
		return nil, fmt.Errorf("security log: %w", err)
	}
	recs, last, err := ParseWinEvents(out)
	if last > s.last {
		s.last = last
	}
	if err != nil {
		return recs, errors.New("security log: unreadable output")
	}
	return recs, nil
}

// Close implements RecordSource.
func (s *EventLogSource) Close() {}
