package collect

import (
	"runtime"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/net"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

type systemSource struct{}

// NewSystemSource reads the real machine through gopsutil.
func NewSystemSource() Source { return systemSource{} }

func (systemSource) CPUPercent() (float64, error) {
	p, err := cpu.Percent(time.Second, false)
	if err != nil || len(p) == 0 {
		return 0, err
	}
	return p[0], nil
}

func (systemSource) Mem() (float64, float64, error) {
	v, err := mem.VirtualMemory()
	if err != nil {
		return 0, 0, err
	}
	var swap float64
	if s, err := mem.SwapMemory(); err == nil {
		swap = s.UsedPercent
	}
	return v.UsedPercent, swap, nil
}

func (systemSource) Load() (float64, float64, float64, error) {
	l, err := load.Avg()
	if err != nil {
		return 0, 0, 0, err
	}
	return l.Load1, l.Load5, l.Load15, nil
}

func (systemSource) Uptime() (uint64, error) { return host.Uptime() }

func (systemSource) NetBytes() (uint64, uint64, error) {
	io, err := net.IOCounters(true)
	if err != nil {
		return 0, 0, err
	}
	var rx, tx uint64
	for _, c := range io {
		if c.Name == "lo" || strings.HasPrefix(c.Name, "veth") || strings.HasPrefix(c.Name, "docker") || strings.HasPrefix(c.Name, "br-") {
			continue
		}
		rx += c.BytesRecv
		tx += c.BytesSent
	}
	return rx, tx, nil
}

func (systemSource) DiskIOBytes() (uint64, uint64, error) {
	io, err := disk.IOCounters()
	if err != nil {
		return 0, 0, err
	}
	var rd, wr uint64
	for _, c := range io {
		rd += c.ReadBytes
		wr += c.WriteBytes
	}
	return rd, wr, nil
}

func (systemSource) Disks() ([]payload.Disk, error) {
	parts, err := disk.Partitions(false)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []payload.Disk
	for _, p := range parts {
		if skipFS(p.Fstype, p.Mountpoint) || seen[p.Mountpoint] {
			continue
		}
		seen[p.Mountpoint] = true
		u, err := disk.Usage(p.Mountpoint)
		if err != nil || u.Total == 0 {
			continue
		}
		out = append(out, payload.Disk{Mount: p.Mountpoint, UsedPct: u.UsedPercent, Total: u.Total, Used: u.Used})
	}
	return out, nil
}

func (systemSource) Host() (payload.Host, error) {
	i, err := host.Info()
	if err != nil {
		return payload.Host{OS: runtime.GOOS, Arch: runtime.GOARCH}, err
	}
	return payload.Host{
		Hostname:        i.Hostname,
		OS:              i.OS,
		Platform:        i.Platform,
		PlatformVersion: i.PlatformVersion,
		Kernel:          i.KernelVersion,
		Arch:            runtime.GOARCH,
		BootTime:        int64(i.BootTime),
		MachineID:       MachineID(),
	}, nil
}

var pseudoFS = map[string]bool{
	"tmpfs": true, "devtmpfs": true, "overlay": true, "squashfs": true, "proc": true,
	"sysfs": true, "nsfs": true, "tracefs": true, "debugfs": true, "securityfs": true,
	"devpts": true, "mqueue": true, "hugetlbfs": true, "pstore": true, "bpf": true,
	"autofs": true, "configfs": true, "fusectl": true, "ramfs": true, "efivarfs": true,
}

func skipFS(fstype, mount string) bool {
	if pseudoFS[fstype] || strings.HasPrefix(fstype, "cgroup") {
		return true
	}
	for _, p := range []string{"/snap/", "/proc", "/sys", "/run", "/dev"} {
		if strings.HasPrefix(mount, p) {
			return true
		}
	}
	return false
}
