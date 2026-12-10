package collect

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

type systemExtras struct{ warnOnce sync.Once }

// NewSystemExtras reads processes (name, CPU time, memory only), listening
// ports and systemd service states from the real machine.
func NewSystemExtras() ExtrasSource { return &systemExtras{} }

func (*systemExtras) Procs() ([]ProcInfo, error) {
	var total uint64
	if v, err := mem.VirtualMemory(); err == nil {
		total = v.Total
	}
	if list, ok := fastProcs(total); ok {
		return list, nil
	}
	ps, err := process.Processes()
	if err != nil {
		return nil, err
	}
	out := make([]ProcInfo, 0, len(ps))
	for _, p := range ps {
		name, err := procName(p)
		if err != nil {
			continue // vanished or access denied
		}
		times, err := p.Times()
		if err != nil {
			continue
		}
		mi, err := p.MemoryInfo()
		if err != nil || mi == nil {
			continue
		}
		var pct float64
		if total > 0 {
			pct = float64(mi.RSS) / float64(total) * 100
		}
		out = append(out, ProcInfo{
			PID: p.Pid, Name: name,
			CPUSeconds: times.User + times.System,
			RSS:        mi.RSS, MemPct: pct,
		})
	}
	return out, nil
}

// procName returns the executable name. On Linux it reads /proc/<pid>/comm
// directly: gopsutil's Name() reads the full command line when the name is
// 15 characters or longer, and the agent promises never to read it.
func procName(p *process.Process) (string, error) {
	if runtime.GOOS != "linux" {
		return p.Name()
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", p.Pid))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

const (
	sockStream = 1 // SOCK_STREAM
	sockDgram  = 2 // SOCK_DGRAM
	afInet6    = 10
)

func (*systemExtras) Ports() ([]payload.Port, error) {
	conns, err := net.ConnectionsWithoutUids("inet")
	if err != nil {
		return nil, err
	}
	var out []payload.Port
	for _, c := range conns {
		var proto string
		switch {
		case c.Type == sockStream && c.Status == "LISTEN":
			proto = "tcp"
		case c.Type == sockDgram && c.Raddr.Port == 0:
			proto = "udp"
		default:
			continue
		}
		if c.Family == afInet6 {
			proto += "6"
		}
		if c.Laddr.Port == 0 || c.Laddr.Port > 65535 {
			continue
		}
		out = append(out, payload.Port{Proto: proto, Addr: c.Laddr.IP, Port: uint16(c.Laddr.Port)})
	}
	return out, nil
}

func (s *systemExtras) Services(watch []string) ([]payload.Service, error) {
	if runtime.GOOS != "linux" {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "list-units", "--type=service", "--all",
		"--no-legend", "--plain", "--no-pager").Output()
	if err != nil {
		s.warnOnce.Do(func() { log.Printf("service states unavailable (systemctl): %v", err) })
		return nil, nil
	}
	return ParseSystemctlUnits(string(out), watch), nil
}
