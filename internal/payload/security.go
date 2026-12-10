package payload

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// Security is sent at start, every 6 hours, and at once when the package
// inventory, the update list or the reboot flag changes (milestone 3).
type Security struct {
	TS int64 `json:"ts"`
	// Ecosystem is the OSV ecosystem with the release: "Debian:12",
	// "Ubuntu:24.04", "Rocky Linux:9", "AlmaLinux:9". "" when OSV does not
	// cover the OS (RHEL, other distributions, Windows): no CVE matching.
	Ecosystem string `json:"ecosystem"`
	// PackagesHash is the SHA-256 hex of the sorted "name=version\n" lines.
	// Packages is sent only when the hub asks for it (IngestResponse
	// NeedPackages) or the hash changed since the last send.
	PackagesHash   string    `json:"packages_hash"`
	Packages       []Package `json:"packages,omitempty"`
	Updates        []Update  `json:"updates"`
	UpdatesChecked int64     `json:"updates_checked"` // unix seconds of the last successful check
	RebootRequired bool      `json:"reboot_required"`
	RebootReason   string    `json:"reboot_reason,omitempty"`
	Error          string    `json:"error,omitempty"` // up to MaxSecurityError characters
	// Defender is Microsoft Defender's state (Windows only; nil elsewhere
	// or when Defender is not installed).
	Defender *Defender `json:"defender,omitempty"`
}

// Defender is Microsoft Defender Antivirus as Get-MpComputerStatus sees it.
type Defender struct {
	// Mode is AMRunningMode: "Normal", or "Passive Mode" / "EDR Block Mode"
	// when another antivirus is the main one (then off is not a problem).
	Mode         string `json:"mode"`
	Enabled      bool   `json:"enabled"`
	RealTime     bool   `json:"realtime"`
	SignatureAge int    `json:"signature_age"` // days
	Threats      int    `json:"threats"`       // active threats
	Threat       string `json:"threat,omitempty"`
}

// Active reports whether Defender is the antivirus in charge.
func (d *Defender) Active() bool {
	return d != nil && (d.Mode == "" || strings.EqualFold(d.Mode, "Normal"))
}

// Package is one installed package, named as OSV lists it.
type Package struct {
	Name    string `json:"name"`    // SOURCE package (dpkg ${source:Package}, rpm SOURCERPM name)
	Version string `json:"version"` // full version with epoch: "1:2.3.4-1ubuntu2.1"
}

// Update is one pending update.
type Update struct {
	Name      string `json:"name"` // binary package, or the KB title on Windows
	Current   string `json:"current,omitempty"`
	Available string `json:"available"`
	Security  bool   `json:"security"`
	Severity  string `json:"severity,omitempty"` // dnf/MSRC: critical, important, moderate, low
	KB        string `json:"kb,omitempty"`       // Windows only
}

// Limits on a Security report.
const (
	MaxPackages      = 6000
	MaxUpdates       = 500
	MaxSecurityError = 200
	// MaxPackageField bounds a package name or version.
	MaxPackageField = 256
)

// OSVEcosystemRoots are the OSV ecosystems the hub can match against.
// "Red Hat" also covers CentOS and Oracle Linux ("Red Hat:9"); "SUSE" covers
// SLES ("SUSE:15.6") and openSUSE Leap ("SUSE:leap-15.6").
var OSVEcosystemRoots = []string{"Debian", "Ubuntu", "Rocky Linux", "AlmaLinux", "Alpine", "Red Hat", "SUSE"}

// ValidEcosystem reports whether e is "" or an OSV ecosystem with a release
// ("Debian:12") of a root the hub covers.
func ValidEcosystem(e string) bool {
	if e == "" {
		return true
	}
	root, rel, ok := strings.Cut(e, ":")
	if !ok || rel == "" || len(rel) > 16 || strings.ContainsAny(rel, ": \t\r\n/\\") {
		return false
	}
	for _, r := range OSVEcosystemRoots {
		if root == r {
			return true
		}
	}
	return false
}

// PackagesHash is the SHA-256 hex of the sorted "name=version\n" lines.
func PackagesHash(pkgs []Package) string {
	lines := make([]string, len(pkgs))
	for i, p := range pkgs {
		lines[i] = p.Name + "=" + p.Version + "\n"
	}
	sort.Strings(lines)
	h := sha256.New()
	for _, l := range lines {
		h.Write([]byte(l))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Security event kinds sent by agents (see Event.From, Method, Count).
const (
	EventLogin         = "login"          // Subject: user; From: IP; Method
	EventLoginFailed   = "login_failed"   // Subject: user or "*"; From: IP with most failures; Count
	EventFileChanged   = "file_changed"   // Subject: absolute path; Detail: modified, created, deleted, mode, owner
	EventSecurityError = "security_error" // Subject: "logins"; Detail: why
)
