//go:build !linux && !windows

package collect

func rawMachineID() string { return "" }
