package collect

import (
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// ExtrasInterval is how often processes, ports and services are attached.
const ExtrasInterval = 60 * time.Second

// topN is how many processes are kept per ranking (CPU and memory).
const topN = 5

// ProcInfo is one process as read from the OS. It never carries arguments or
// environment: only the executable name.
type ProcInfo struct {
	PID        int32
	Name       string
	CPUSeconds float64 // cumulative user+system CPU time
	RSS        uint64  // bytes
	MemPct     float64 // percent of total RAM
}

// ExtrasSource wraps the OS parts that are read about once a minute.
type ExtrasSource interface {
	// Procs lists running processes. Ones that vanish or deny access are skipped.
	Procs() ([]ProcInfo, error)
	// Ports lists listening TCP and bound UDP sockets.
	Ports() ([]payload.Port, error)
	// Services returns failed services plus the watched ones.
	Services(watch []string) ([]payload.Service, error)
}

type extrasState struct {
	mu       sync.Mutex
	src      ExtrasSource
	watch    []string
	has      bool
	last     time.Time
	prevAt   time.Time
	prevCPU  map[int32]float64
	prevHave bool
}

// SetExtras enables processes, ports and services. Without it the Collector
// only reports the base metrics.
func (c *Collector) SetExtras(src ExtrasSource) {
	c.extras.mu.Lock()
	c.extras.src = src
	c.extras.mu.Unlock()
}

// SetWatch sets the service names to report even when healthy. Safe to call
// while another goroutine collects.
func (c *Collector) SetWatch(names []string) {
	c.extras.mu.Lock()
	c.extras.watch = append([]string(nil), names...)
	c.extras.mu.Unlock()
}

func (c *Collector) attachExtras(s *payload.Sample, t time.Time) {
	e := &c.extras
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.src == nil || (e.has && t.Sub(e.last) < ExtrasInterval) {
		return
	}
	e.has, e.last = true, t
	if procs, err := e.src.Procs(); err == nil {
		s.Procs = e.pickProcs(procs, t)
	}
	if ports, err := e.src.Ports(); err == nil {
		s.Ports = NormalizePorts(ports)
	}
	if svcs, err := e.src.Services(e.watch); err == nil {
		if len(svcs) > payload.MaxServices {
			svcs = svcs[:payload.MaxServices]
		}
		s.Services = svcs
	}
}

// pickProcs computes CPU percent from the delta against the previous reading
// and returns the top processes by CPU and by memory.
func (e *extrasState) pickProcs(procs []ProcInfo, t time.Time) []payload.Proc {
	secs := t.Sub(e.prevAt).Seconds()
	cur := make(map[int32]float64, len(procs))
	all := make([]payload.Proc, 0, len(procs))
	for _, p := range procs {
		cur[p.PID] = p.CPUSeconds
		var pct float64
		if prev, ok := e.prevCPU[p.PID]; ok && e.prevHave && secs > 0 && p.CPUSeconds >= prev {
			pct = (p.CPUSeconds - prev) / secs * 100
		}
		all = append(all, payload.Proc{PID: p.PID, Name: p.Name, CPU: pct, MemPct: p.MemPct, RSS: p.RSS})
	}
	e.prevCPU, e.prevAt, e.prevHave = cur, t, true
	return TopProcs(all)
}

// TopProcs returns the top 5 by CPU and the top 5 by memory, deduplicated by
// PID and capped at payload.MaxProcs. Ties break on the lower PID.
func TopProcs(all []payload.Proc) []payload.Proc {
	if len(all) == 0 {
		return nil
	}
	byCPU := append([]payload.Proc(nil), all...)
	sort.Slice(byCPU, func(i, j int) bool {
		if byCPU[i].CPU != byCPU[j].CPU {
			return byCPU[i].CPU > byCPU[j].CPU
		}
		return byCPU[i].PID < byCPU[j].PID
	})
	byMem := append([]payload.Proc(nil), all...)
	sort.Slice(byMem, func(i, j int) bool {
		if byMem[i].RSS != byMem[j].RSS {
			return byMem[i].RSS > byMem[j].RSS
		}
		return byMem[i].PID < byMem[j].PID
	})
	seen := map[int32]bool{}
	var out []payload.Proc
	for _, list := range [][]payload.Proc{byCPU, byMem} {
		for i := 0; i < topN && i < len(list); i++ {
			p := list[i]
			if seen[p.PID] || len(out) >= payload.MaxProcs {
				continue
			}
			seen[p.PID] = true
			out = append(out, p)
		}
	}
	return out
}

// NormalizePorts removes duplicates, sorts by port, protocol and address, and
// caps the list at payload.MaxPorts.
func NormalizePorts(in []payload.Port) []payload.Port {
	seen := make(map[payload.Port]bool, len(in))
	out := make([]payload.Port, 0, len(in))
	for _, p := range in {
		if p.Port == 0 || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		return a.Addr < b.Addr
	})
	if len(out) > payload.MaxPorts {
		out = out[:payload.MaxPorts]
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ParseSystemctlUnits parses the output of
// `systemctl list-units --type=service --all --no-legend --plain --no-pager`
// (columns UNIT LOAD ACTIVE SUB DESCRIPTION). It returns every unit whose
// ACTIVE state is "failed" plus every unit named in watch (with or without the
// ".service" suffix). Failed units come first. Names have no ".service" suffix.
func ParseSystemctlUnits(out string, watch []string) []payload.Service {
	want := make(map[string]bool, len(watch))
	for _, w := range watch {
		w = strings.TrimSuffix(strings.TrimSpace(w), ".service")
		if w != "" {
			want[w] = true
		}
	}
	var failed, watched []payload.Service
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && (f[0] == "●" || f[0] == "*" || f[0] == "○" || f[0] == "×") {
			f = f[1:]
		}
		if len(f) < 4 || !strings.HasSuffix(f[0], ".service") {
			continue
		}
		name := strings.TrimSuffix(f[0], ".service")
		if seen[name] {
			continue
		}
		svc := payload.Service{Name: name, Active: f[2], Sub: f[3]}
		switch {
		case f[2] == "failed":
			seen[name] = true
			failed = append(failed, svc)
		case want[name]:
			seen[name] = true
			watched = append(watched, svc)
		}
	}
	return append(failed, watched...)
}
