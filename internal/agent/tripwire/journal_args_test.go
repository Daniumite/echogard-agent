package tripwire

import (
	"reflect"
	"testing"
)

func TestJournalctlArgs(t *testing.T) {
	j := &journalctl{unit: "nginx.service"}
	want := []string{"--follow", "--lines=0", "--output=cat", "--no-pager", "--unit=nginx.service"}
	if got := j.args(); !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
	j = &journalctl{output: "short-unix", matches: []string{"_COMM=sshd", "_COMM=sshd-session"}}
	want = []string{"--follow", "--lines=0", "--output=short-unix", "--no-pager", "_COMM=sshd", "_COMM=sshd-session"}
	if got := j.args(); !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
}
