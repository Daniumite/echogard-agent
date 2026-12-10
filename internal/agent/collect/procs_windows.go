//go:build windows

package collect

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fastProcs reads every process's name, CPU time and memory with one
// NtQuerySystemInformation call. Opening each process (gopsutil) needs
// rights the agent does not have: it runs as LocalService, so processes of
// SYSTEM and of other users were skipped and the list could show only
// monagent.exe. This call needs no rights over the processes and reads
// nothing else (no command lines, no owners).
func fastProcs(total uint64) ([]ProcInfo, bool) {
	buf, err := systemProcessInfo()
	if err != nil {
		return nil, false
	}
	entry := int(unsafe.Sizeof(windows.SYSTEM_PROCESS_INFORMATION{}))
	var out []ProcInfo
	for off := 0; off+entry <= len(buf); {
		p := (*windows.SYSTEM_PROCESS_INFORMATION)(unsafe.Pointer(&buf[off]))
		// PID 0 is the idle process: its "CPU time" is the idle time.
		if p.UniqueProcessID != 0 {
			name := p.ImageName.String()
			if name == "" {
				name = "System"
			}
			rss := uint64(p.WorkingSetSize)
			var pct float64
			if total > 0 {
				pct = float64(rss) / float64(total) * 100
			}
			out = append(out, ProcInfo{
				PID: int32(p.UniqueProcessID), Name: name,
				// UserTime and KernelTime count 100-nanosecond units.
				CPUSeconds: float64(p.UserTime+p.KernelTime) / 1e7,
				RSS:        rss, MemPct: pct,
			})
		}
		if p.NextEntryOffset == 0 {
			break
		}
		off += int(p.NextEntryOffset)
	}
	return out, len(out) > 0
}

// systemProcessInfo returns the raw SystemProcessInformation list, growing
// the buffer while processes start between the size query and the read.
func systemProcessInfo() ([]byte, error) {
	size := uint32(512 << 10)
	for i := 0; i < 6; i++ {
		buf := make([]byte, size)
		var need uint32
		err := windows.NtQuerySystemInformation(windows.SystemProcessInformation, unsafe.Pointer(&buf[0]), size, &need)
		if err == nil {
			return buf, nil
		}
		if err != windows.STATUS_INFO_LENGTH_MISMATCH {
			return nil, err
		}
		if need > size {
			size = need + 64<<10
		} else {
			size *= 2
		}
	}
	return nil, errors.New("process list kept growing")
}
