//go:build windows

package collect

import (
	"os"
	"testing"
)

func TestFastProcsSeesOtherProcesses(t *testing.T) {
	list, ok := fastProcs(16 << 30)
	if !ok {
		t.Fatal("NtQuerySystemInformation failed")
	}
	if len(list) < 10 {
		t.Fatalf("only %d processes", len(list))
	}
	var self, system, busy bool
	for _, p := range list {
		if p.PID == 0 {
			t.Error("the idle process is listed")
		}
		if int(p.PID) == os.Getpid() && p.RSS > 0 {
			self = true
		}
		if p.PID == 4 {
			system = true // owned by SYSTEM: what LocalService could not open
		}
		if p.CPUSeconds > 0 {
			busy = true
		}
	}
	if !self || !system || !busy {
		t.Errorf("self %v, System %v, some CPU time %v", self, system, busy)
	}
}
