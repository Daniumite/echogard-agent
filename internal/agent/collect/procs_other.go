//go:build !windows

package collect

// fastProcs is Windows only: elsewhere gopsutil reads /proc (or sysctl).
func fastProcs(uint64) ([]ProcInfo, bool) { return nil, false }
