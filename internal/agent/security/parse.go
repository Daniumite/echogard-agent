// Package security collects what the owner needs to judge a server's
// security: pending updates, the package inventory for CVE matching,
// reboot-required, SSH logins and changes to a few critical files. All
// parsers are pure functions over the text of the commands (tested with
// recorded outputs); the commands run read-only, from absolute paths, with
// LANG=C and a timeout, and never as root-only operations.
package security

import (
	"bufio"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Daniumite/echogard-agent/internal/payload"

	"github.com/google/osv-scalibr/semantic"
)

// ParseOSRelease reads /etc/os-release and returns the OSV ecosystem with the
// release ("Debian:12", "Ubuntu:24.04", "Rocky Linux:9", "AlmaLinux:9",
// "Alpine:v3.20", "Red Hat:9" for RHEL, CentOS and Oracle Linux, "SUSE:15.6"
// for SLES, "SUSE:leap-15.6" for openSUSE Leap), or "" when OSV does not cover
// the system (Amazon Linux, Fedora, Arch...).
func ParseOSRelease(text string) string {
	kv := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		kv[k] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	id, ver := strings.ToLower(kv["ID"]), kv["VERSION_ID"]
	major, _, _ := strings.Cut(ver, ".")
	switch id {
	case "debian":
		if major != "" && isDigits(major) {
			return "Debian:" + major
		}
	case "ubuntu":
		if ver != "" && validUbuntu(ver) {
			return "Ubuntu:" + ver
		}
	case "rocky":
		if major != "" && isDigits(major) {
			return "Rocky Linux:" + major
		}
	case "almalinux":
		if major != "" && isDigits(major) {
			return "AlmaLinux:" + major
		}
	case "alpine":
		// VERSION_ID 3.20.3: OSV keys releases by branch, v3.20
		parts := strings.Split(ver, ".")
		if len(parts) >= 2 && isDigits(parts[0]) && isDigits(parts[1]) {
			return "Alpine:v" + parts[0] + "." + parts[1]
		}
	case "rhel", "centos", "ol":
		// CentOS and Oracle Linux rebuild RHEL with the same package versions.
		if major != "" && isDigits(major) {
			return "Red Hat:" + major
		}
	case "sles", "sled", "sles_sap":
		if suseVer(ver) {
			return "SUSE:" + ver
		}
	case "opensuse-leap":
		if suseVer(ver) && strings.Contains(ver, ".") {
			return "SUSE:leap-" + ver
		}
	}
	return ""
}

// suseVer accepts 15 or 15.6 (SLES 15 SP6).
func suseVer(v string) bool {
	major, minor, ok := strings.Cut(v, ".")
	return isDigits(major) && (!ok || isDigits(minor))
}

// ParseApkInstalled reads /lib/apk/db/installed (Alpine) and returns the
// installed packages by origin (the source package OSV names), sorted.
func ParseApkInstalled(db string) []payload.Package {
	seen := map[payload.Package]bool{}
	var res []payload.Package
	var name, origin, ver string
	flush := func() {
		n := origin
		if n == "" {
			n = name
		}
		if n != "" && ver != "" && !tooLong(n, ver) {
			p := payload.Package{Name: n, Version: ver}
			if !seen[p] {
				seen[p] = true
				res = append(res, p)
			}
		}
		name, origin, ver = "", "", ""
	}
	for _, line := range strings.Split(db, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok || len(k) != 1 {
			continue
		}
		switch k {
		case "P":
			name = strings.TrimSpace(v)
		case "o":
			origin = strings.TrimSpace(v)
		case "V":
			ver = strings.TrimSpace(v)
		}
	}
	flush()
	sortPackages(res)
	return res
}

var ubuntuVer = regexp.MustCompile(`^\d{2}\.\d{2}$`)

func validUbuntu(v string) bool { return ubuntuVer.MatchString(v) }

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ParseDpkgSources reads the output of
//
//	dpkg-query -W -f '${source:Package}\t${source:Version}\n'
//
// and returns the unique source packages sorted by name then version.
func ParseDpkgSources(out string) []payload.Package {
	seen := map[payload.Package]bool{}
	var res []payload.Package
	for _, line := range strings.Split(out, "\n") {
		name, ver, ok := strings.Cut(strings.TrimSpace(line), "\t")
		name, ver = strings.TrimSpace(name), strings.TrimSpace(ver)
		if !ok || name == "" || ver == "" || tooLong(name, ver) {
			continue
		}
		p := payload.Package{Name: name, Version: ver}
		if !seen[p] {
			seen[p] = true
			res = append(res, p)
		}
	}
	sortPackages(res)
	return res
}

// ParseRPMSources reads the output of
//
//	rpm -qa --qf '%{SOURCERPM}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n'
//
// The source package name comes from the SOURCERPM column
// ("openssh-8.7p1-38.el9.src.rpm" is "openssh"). Packages without a source
// (gpg-pubkey, "(none)") are skipped.
func ParseRPMSources(out string) []payload.Package {
	seen := map[payload.Package]bool{}
	var res []payload.Package
	for _, line := range strings.Split(out, "\n") {
		srpm, ver, ok := strings.Cut(strings.TrimSpace(line), "\t")
		srpm, ver = strings.TrimSpace(srpm), strings.TrimSpace(ver)
		if !ok || srpm == "" || srpm == "(none)" || ver == "" {
			continue
		}
		name := nameFromNVR(strings.TrimSuffix(srpm, ".src.rpm"))
		if name == "" || tooLong(name, ver) {
			continue
		}
		p := payload.Package{Name: name, Version: ver}
		if !seen[p] {
			seen[p] = true
			res = append(res, p)
		}
	}
	sortPackages(res)
	return res
}

// nameFromNVR cuts "name-version-release" down to name.
func nameFromNVR(nvr string) string {
	i := strings.LastIndex(nvr, "-")
	if i <= 0 {
		return ""
	}
	j := strings.LastIndex(nvr[:i], "-")
	if j <= 0 {
		return ""
	}
	return nvr[:j]
}

// nameFromNEVRA cuts "name-version-release.arch" down to name.
func nameFromNEVRA(nevra string) string {
	if i := strings.LastIndex(nevra, "."); i > 0 {
		nevra = nevra[:i]
	}
	return nameFromNVR(nevra)
}

func tooLong(name, ver string) bool {
	return len(name) > payload.MaxPackageField || len(ver) > payload.MaxPackageField
}

func sortPackages(p []payload.Package) {
	sort.Slice(p, func(i, j int) bool {
		if p[i].Name != p[j].Name {
			return p[i].Name < p[j].Name
		}
		return p[i].Version < p[j].Version
	})
}

var aptLine = regexp.MustCompile(`^([^/\s]+)/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from: (\S+?)\]\s*$`)

// ParseAptUpgradable reads `apt list --upgradable`. An update is a security
// update when it comes from a "-security" pocket.
func ParseAptUpgradable(out string) []payload.Update {
	var res []payload.Update
	for _, line := range strings.Split(out, "\n") {
		m := aptLine.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue // "Listing...", warnings, blank lines
		}
		sec := false
		for _, pocket := range strings.Split(m[2], ",") {
			if strings.HasSuffix(pocket, "-security") || strings.Contains(pocket, "-security/") || strings.Contains(pocket, "security") {
				sec = true
			}
		}
		res = append(res, payload.Update{Name: m[1], Current: m[4], Available: m[3], Security: sec})
	}
	return SortUpdates(res)
}

// ParseDnfCheckUpdate reads `dnf -q --cacheonly check-update` ("name.arch
// version repo" per line, blank-separated sections; the section after
// "Obsoleting Packages" is ignored).
func ParseDnfCheckUpdate(out string) []payload.Update {
	var res []payload.Update
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Obsoleting Packages") {
			break
		}
		f := strings.Fields(line)
		if len(f) != 3 || !strings.Contains(f[0], ".") || !isVersionish(f[1]) {
			continue
		}
		name := f[0][:strings.LastIndex(f[0], ".")]
		res = append(res, payload.Update{Name: name, Available: f[1]})
	}
	return SortUpdates(res)
}

func isVersionish(s string) bool {
	return s != "" && s[0] >= '0' && s[0] <= '9'
}

// ParseDnfSecurityList reads `dnf -q --cacheonly updateinfo list --security`
// ("RLSA-2023:7877 Important/Sec. kernel-5.14.0-362.13.1.el9_3.x86_64") and
// returns, per package name, the highest severity of its advisories.
func ParseDnfSecurityList(out string) map[string]string {
	rank := map[string]int{"low": 1, "moderate": 2, "important": 3, "critical": 4}
	res := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || !strings.Contains(f[1], "/Sec") {
			continue
		}
		sev := strings.ToLower(strings.SplitN(f[1], "/", 2)[0])
		if rank[sev] == 0 {
			sev = ""
		}
		name := nameFromNEVRA(f[2])
		if name == "" {
			continue
		}
		if cur, ok := res[name]; !ok || rank[sev] > rank[cur] {
			res[name] = sev
		}
	}
	return res
}

// MergeDnfSecurity marks the updates that have a security advisory and sets
// their severity.
func MergeDnfSecurity(updates []payload.Update, sec map[string]string) []payload.Update {
	for i := range updates {
		if sev, ok := sec[updates[i].Name]; ok {
			updates[i].Security = true
			updates[i].Severity = sev
		}
	}
	return SortUpdates(updates)
}

// SortUpdates orders security updates first, then by name, and caps the list
// at payload.MaxUpdates.
func SortUpdates(u []payload.Update) []payload.Update {
	sort.SliceStable(u, func(i, j int) bool {
		if u[i].Security != u[j].Security {
			return u[i].Security
		}
		return u[i].Name < u[j].Name
	})
	if len(u) > payload.MaxUpdates {
		u = u[:payload.MaxUpdates]
	}
	return u
}

// ParseRebootPkgs reads /var/run/reboot-required.pkgs (one package per line)
// into a short reason such as "linux-image-6.8.0-49-generic" (or the first
// three followed by "+N more").
func ParseRebootPkgs(text string) string {
	var names []string
	seen := map[string]bool{}
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !seen[l] {
			seen[l] = true
			names = append(names, l)
		}
	}
	switch {
	case len(names) == 0:
		return ""
	case len(names) <= 3:
		return clip(strings.Join(names, ", "), 120)
	}
	return clip(strings.Join(names[:3], ", ")+" +"+strconv.Itoa(len(names)-3)+" more", 120)
}

// KernelReboot compares the newest installed kernel with the running one
// (RPM systems). installed is the output of
// `rpm -q kernel-core --qf '%{VERSION}-%{RELEASE}.%{ARCH}\n'` (one line per
// installed kernel), running is /proc/sys/kernel/osrelease. A reboot is
// needed when the newest installed kernel is newer than the running one.
func KernelReboot(installed, running string) (bool, string) {
	running = strings.TrimSpace(running)
	if running == "" {
		return false, ""
	}
	runVR := trimArch(running)
	var newest string
	for _, l := range strings.Split(installed, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.Contains(l, "not installed") || strings.Contains(l, " ") {
			continue
		}
		l = trimArch(l)
		if newest == "" || cmpRPM(l, newest) > 0 {
			newest = l
		}
	}
	if newest == "" || cmpRPM(newest, runVR) <= 0 {
		return false, ""
	}
	return true, clip("kernel "+newest+" installed, "+runVR+" running", 120)
}

// trimArch removes a trailing ".x86_64", ".aarch64", ... architecture.
func trimArch(s string) string {
	i := strings.LastIndex(s, ".")
	if i <= 0 {
		return s
	}
	switch s[i+1:] {
	case "x86_64", "aarch64", "i686", "i386", "ppc64le", "s390x", "armv7hl", "noarch":
		return s[:i]
	}
	return s
}

func cmpRPM(a, b string) int {
	c, err := semantic.ParseRedHatVersion(a).CompareStr(b)
	if err != nil {
		return 0
	}
	return c
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
