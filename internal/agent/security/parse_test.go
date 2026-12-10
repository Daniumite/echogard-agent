package security

import (
	"reflect"
	"testing"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

func TestParseOSRelease(t *testing.T) {
	cases := []struct{ name, text, want string }{
		{"ubuntu", "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.1 LTS (Noble Numbat)\"\nID=ubuntu\nID_LIKE=debian\n", "Ubuntu:24.04"},
		{"debian", "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nID=debian\n", "Debian:12"},
		{"debian testing has no version", "PRETTY_NAME=\"Debian GNU/Linux trixie/sid\"\nID=debian\n", ""},
		{"rocky minor release", "NAME=\"Rocky Linux\"\nVERSION_ID=\"9.3\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n", "Rocky Linux:9"},
		{"alma", "NAME=\"AlmaLinux\"\nVERSION_ID=\"8.9\"\nID=\"almalinux\"\n", "AlmaLinux:8"},
		{"rhel", "NAME=\"Red Hat Enterprise Linux\"\nVERSION_ID=\"9.3\"\nID=\"rhel\"\n", "Red Hat:9"},
		{"centos 7", "NAME=\"CentOS Linux\"\nVERSION_ID=\"7\"\nID=\"centos\"\n", "Red Hat:7"},
		{"oracle", "ID=\"ol\"\nVERSION_ID=\"8.10\"\n", "Red Hat:8"},
		{"alpine", "ID=alpine\nVERSION_ID=3.19.1\n", "Alpine:v3.19"},
		{"sles sp", "ID=\"sles\"\nVERSION_ID=\"15.6\"\n", "SUSE:15.6"},
		{"sles ga", "ID=\"sles\"\nVERSION_ID=\"15\"\n", "SUSE:15"},
		{"leap", "ID=\"opensuse-leap\"\nVERSION_ID=\"15.6\"\n", "SUSE:leap-15.6"},
		{"tumbleweed is not covered", "ID=\"opensuse-tumbleweed\"\nVERSION_ID=\"20241201\"\n", ""},
		{"amazon is not covered", "ID=\"amzn\"\nVERSION_ID=\"2023\"\n", ""},
		{"ubuntu odd version", "ID=ubuntu\nVERSION_ID=\"24.04.1\"\n", ""},
		{"empty", "", ""},
		{"comment and quotes", "# x\nID='debian'\nVERSION_ID='11'\n", "Debian:11"},
	}
	for _, c := range cases {
		if got := ParseOSRelease(c.text); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		if !payload.ValidEcosystem(ParseOSRelease(c.text)) {
			t.Errorf("%s: result must be a valid ecosystem", c.name)
		}
	}
}

// Output of: dpkg-query -W -f '${source:Package}\t${source:Version}\n'
// (binary packages of one source repeat; "linux-image-*" come from "linux-signed-*").
const dpkgFixture = "adduser\t3.137ubuntu1\n" +
	"apt\t2.7.14build2\n" +
	"apt\t2.7.14build2\n" +
	"bash\t5.2.21-2ubuntu4\n" +
	"openssh\t1:9.6p1-3ubuntu13.3\n" +
	"openssh\t1:9.6p1-3ubuntu13.3\n" +
	"linux-signed-hwe-6.8\t6.8.0-49.49~22.04.1\n" +
	"base-files\t13ubuntu10.1\n" +
	"\n" +
	"broken line without a tab\n" +
	"nover\t\n"

func TestParseDpkgSources(t *testing.T) {
	got := ParseDpkgSources(dpkgFixture)
	want := []payload.Package{
		{Name: "adduser", Version: "3.137ubuntu1"},
		{Name: "apt", Version: "2.7.14build2"},
		{Name: "base-files", Version: "13ubuntu10.1"},
		{Name: "bash", Version: "5.2.21-2ubuntu4"},
		{Name: "linux-signed-hwe-6.8", Version: "6.8.0-49.49~22.04.1"},
		{Name: "openssh", Version: "1:9.6p1-3ubuntu13.3"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
	if ParseDpkgSources("") != nil {
		t.Fatal("empty input, no packages")
	}
}

// Output of: rpm -qa --qf '%{SOURCERPM}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' (Rocky Linux 9)
const rpmFixture = "openssh-8.7p1-38.el9.src.rpm\t0:8.7p1-38.el9\n" +
	"openssh-8.7p1-38.el9.src.rpm\t0:8.7p1-38.el9\n" +
	"openssl-3.0.7-27.el9.src.rpm\t1:3.0.7-27.el9\n" +
	"kernel-5.14.0-362.8.1.el9_3.src.rpm\t0:5.14.0-362.8.1.el9_3\n" +
	"(none)\t0:1.0-1\n" +
	"python-pip-21.2.3-8.el9.src.rpm\t0:21.2.3-8.el9\n" +
	"systemd-252-18.el9.src.rpm\t0:252-18.el9\n" +
	"garbage\t0:1-1\n"

func TestParseRPMSources(t *testing.T) {
	got := ParseRPMSources(rpmFixture)
	want := []payload.Package{
		{Name: "kernel", Version: "0:5.14.0-362.8.1.el9_3"},
		{Name: "openssh", Version: "0:8.7p1-38.el9"},
		{Name: "openssl", Version: "1:3.0.7-27.el9"},
		{Name: "python-pip", Version: "0:21.2.3-8.el9"},
		{Name: "systemd", Version: "0:252-18.el9"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
}

// Output of: apt list --upgradable (Ubuntu 24.04). The warning goes to stderr
// and is not part of stdout, but a copy is tolerated.
const aptFixture = `Listing...
WARNING: apt does not have a stable CLI interface. Use with caution in scripts.
openssl/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]
tzdata/noble-updates,noble-updates 2024b-0ubuntu0.24.04 all [upgradable from: 2024a-3ubuntu1]
curl/noble-updates 8.5.0-2ubuntu10.5 amd64 [upgradable from: 8.5.0-2ubuntu10.4]
libssl3t64/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]
`

func TestParseAptUpgradable(t *testing.T) {
	got := ParseAptUpgradable(aptFixture)
	want := []payload.Update{
		{Name: "libssl3t64", Current: "3.0.13-0ubuntu3.4", Available: "3.0.13-0ubuntu3.5", Security: true},
		{Name: "openssl", Current: "3.0.13-0ubuntu3.4", Available: "3.0.13-0ubuntu3.5", Security: true},
		{Name: "curl", Current: "8.5.0-2ubuntu10.4", Available: "8.5.0-2ubuntu10.5"},
		{Name: "tzdata", Current: "2024a-3ubuntu1", Available: "2024b-0ubuntu0.24.04"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
	debian := "Listing...\nlibc6/stable-security 2.36-9+deb12u8 amd64 [upgradable from: 2.36-9+deb12u7]\nbash/stable 5.2.15-2+b7 amd64 [upgradable from: 5.2.15-2+b6]\n"
	d := ParseAptUpgradable(debian)
	if len(d) != 2 || !d[0].Security || d[0].Name != "libc6" || d[1].Security {
		t.Fatalf("%+v", d)
	}
	if len(ParseAptUpgradable("Listing...\n")) != 0 {
		t.Fatal("no updates")
	}
}

func TestParseAptCapsAtMaxUpdates(t *testing.T) {
	var s string
	for i := 0; i < payload.MaxUpdates+50; i++ {
		s += "pkg" + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676)) + "/noble 2 amd64 [upgradable from: 1]\n"
	}
	if n := len(ParseAptUpgradable(s)); n != payload.MaxUpdates {
		t.Fatalf("%d", n)
	}
}

// Output of: dnf -q --cacheonly check-update (Rocky Linux 9; exit code 100)
const dnfCheckFixture = `
kernel.x86_64                      5.14.0-362.13.1.el9_3        baseos
kernel-core.x86_64                 5.14.0-362.13.1.el9_3        baseos
openssl.x86_64                     1:3.0.7-27.el9_3             baseos
openssl-libs.x86_64                1:3.0.7-27.el9_3             baseos
tzdata.noarch                      2024a-1.el9                  appstream
Obsoleting Packages
foo.x86_64                         2.0-1.el9                    appstream
    bar.x86_64                     1.0-1.el9                    @baseos
`

// Output of: dnf -q --cacheonly updateinfo list --security
const dnfSecFixture = `RLSA-2023:7877 Important/Sec. kernel-5.14.0-362.13.1.el9_3.x86_64
RLSA-2023:7877 Important/Sec. kernel-core-5.14.0-362.13.1.el9_3.x86_64
RLSA-2023:7878 Critical/Sec.  openssl-1:3.0.7-27.el9_3.x86_64
RLBA-2023:0001 bugfix         tzdata-2024a-1.el9.noarch
RLSA-2023:9999 Moderate/Sec.  openssl-libs-1:3.0.7-27.el9_3.x86_64
RLSA-2023:9998 Low/Sec.       openssl-libs-1:3.0.7-27.el9_3.x86_64
`

func TestParseDnf(t *testing.T) {
	ups := ParseDnfCheckUpdate(dnfCheckFixture)
	if len(ups) != 5 {
		t.Fatalf("obsoleting section must be ignored: %+v", ups)
	}
	if ups[0].Name != "kernel" || ups[0].Available != "5.14.0-362.13.1.el9_3" {
		t.Fatalf("%+v", ups[0])
	}
	sec := ParseDnfSecurityList(dnfSecFixture)
	want := map[string]string{"kernel": "important", "kernel-core": "important", "openssl": "critical", "openssl-libs": "moderate"}
	if !reflect.DeepEqual(sec, want) {
		t.Fatalf("%v", sec)
	}
	merged := MergeDnfSecurity(ups, sec)
	// security first (by name), then the rest
	var names []string
	for _, u := range merged {
		names = append(names, u.Name)
	}
	if !reflect.DeepEqual(names, []string{"kernel", "kernel-core", "openssl", "openssl-libs", "tzdata"}) {
		t.Fatalf("%v", names)
	}
	if !merged[2].Security || merged[2].Severity != "critical" || merged[4].Security {
		t.Fatalf("%+v", merged)
	}
}

func TestParseRebootPkgs(t *testing.T) {
	cases := map[string]string{
		"":                                     "",
		"linux-image-6.8.0-49-generic\n":       "linux-image-6.8.0-49-generic",
		"a\nb\na\n":                            "a, b",
		"a\nb\nc\nd\ne\n":                      "a, b, c +2 more",
		"linux-base\nlinux-image-6.8.0-49\n\n": "linux-base, linux-image-6.8.0-49",
	}
	for in, want := range cases {
		if got := ParseRebootPkgs(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestKernelReboot(t *testing.T) {
	cases := []struct {
		name, installed, running string
		need                     bool
		reason                   string
	}{
		{"same", "5.14.0-362.8.1.el9_3.x86_64\n", "5.14.0-362.8.1.el9_3.x86_64\n", false, ""},
		{"newer installed", "5.14.0-362.8.1.el9_3.x86_64\n5.14.0-362.13.1.el9_3.x86_64\n", "5.14.0-362.8.1.el9_3.x86_64\n", true,
			"kernel 5.14.0-362.13.1.el9_3 installed, 5.14.0-362.8.1.el9_3 running"},
		{"running is the newest of several", "5.14.0-284.el9.x86_64\n5.14.0-362.8.1.el9_3.x86_64\n", "5.14.0-362.8.1.el9_3.x86_64", false, ""},
		{"double digit release", "5.14.0-362.9.el9.x86_64\n5.14.0-362.13.1.el9.x86_64\n", "5.14.0-362.9.el9.x86_64", true,
			"kernel 5.14.0-362.13.1.el9 installed, 5.14.0-362.9.el9 running"},
		{"not installed text", "package kernel-core is not installed\n", "5.14.0-1.el9.x86_64", false, ""},
		{"no running kernel known", "5.14.0-1.el9.x86_64\n", "", false, ""},
		{"older installed than running (kernel removed)", "5.14.0-1.el9.x86_64\n", "5.14.0-2.el9.x86_64", false, ""},
	}
	for _, c := range cases {
		need, reason := KernelReboot(c.installed, c.running)
		if need != c.need || reason != c.reason {
			t.Errorf("%s: %v %q, want %v %q", c.name, need, reason, c.need, c.reason)
		}
	}
}

func TestPackagesHashIsOrderIndependent(t *testing.T) {
	a := []payload.Package{{Name: "a", Version: "1"}, {Name: "b", Version: "2"}}
	b := []payload.Package{{Name: "b", Version: "2"}, {Name: "a", Version: "1"}}
	c := []payload.Package{{Name: "a", Version: "1"}, {Name: "b", Version: "3"}}
	if payload.PackagesHash(a) != payload.PackagesHash(b) || payload.PackagesHash(a) == payload.PackagesHash(c) {
		t.Fatal("hash must depend on content, not order")
	}
}

func TestParseApkInstalled(t *testing.T) {
	db := "C:Q1abc=\nP:musl\nV:1.2.5-r0\nA:x86_64\no:musl\n\nP:libcrypto3\nV:3.3.2-r0\no:openssl\n\nP:libssl3\nV:3.3.2-r0\no:openssl\n\nP:noorigin\nV:1-r0\n"
	got := ParseApkInstalled(db)
	want := []payload.Package{{Name: "musl", Version: "1.2.5-r0"}, {Name: "noorigin", Version: "1-r0"}, {Name: "openssl", Version: "3.3.2-r0"}}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
