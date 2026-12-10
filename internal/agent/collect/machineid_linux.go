package collect

import "os"

func rawMachineID() string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(p); err == nil && len(b) >= 16 {
			return string(b)
		}
	}
	return ""
}
