package collect

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// MachineID is a hash of the operating system's machine id (Linux
// /etc/machine-id, Windows MachineGuid), so the hub can tell a reinstall on
// the same computer from a new computer. The raw id never leaves the machine.
// Empty when the system has none.
func MachineID() string {
	raw := strings.TrimSpace(rawMachineID())
	if raw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("echogard-machine-v1:" + strings.ToLower(raw)))
	return hex.EncodeToString(sum[:16])
}
