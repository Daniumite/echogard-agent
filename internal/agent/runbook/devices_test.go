package runbook

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFingerprintIsFirst16BytesOfSHA256AsHex(t *testing.T) {
	p := newPhone(t)
	sum := sha256.Sum256(p.raw)
	if want := hex.EncodeToString(sum[:16]); p.fp != want || len(p.fp) != 32 {
		t.Fatalf("%s != %s", p.fp, want)
	}
	if len(p.keyArg()) != 87 || strings.ContainsAny(p.keyArg(), "+/=") {
		t.Fatalf("key arg must be 87 chars base64url without padding: %q", p.keyArg())
	}
}

func TestParseKey(t *testing.T) {
	p := newPhone(t)
	pub, raw, err := ParseKey(p.keyArg())
	if err != nil || pub == nil || len(raw) != 65 {
		t.Fatalf("%v", err)
	}
	bad := map[string]string{
		"not base64":  "!!!",
		"too short":   base64.RawURLEncoding.EncodeToString(p.raw[:64]),
		"compressed":  base64.RawURLEncoding.EncodeToString(append([]byte{2}, p.raw[1:33]...)),
		"off curve":   base64.RawURLEncoding.EncodeToString(append([]byte{4}, make([]byte, 64)...)),
		"std padding": base64.StdEncoding.EncodeToString(p.raw),
	}
	for name, k := range bad {
		if _, _, err := ParseKey(k); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDeviceNameRules(t *testing.T) {
	ok := []string{"iPhone", "Dan’s iPhone 15 Pro", "a", strings.Repeat("é", 40), "Büro (Berlin)"}
	for _, n := range ok {
		if err := ValidDeviceName(n); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	}
	bad := []string{"", strings.Repeat("a", 41), `a"b`, "a'b", "a`b", `a\b`, "a$b", "a\nb", "a\x00b", "a\tb", " lead", "trail ", "bad\xffutf"}
	for _, n := range bad {
		if err := ValidDeviceName(n); err == nil {
			t.Errorf("%q: accepted", n)
		}
	}
}

func TestPairUnpairAndLimit(t *testing.T) {
	f := newFixture(t) // pairs one phone already
	dir := filepath.Join(f.dir, DevicesDir)
	now := time.Unix(testNow, 0)

	fi, err := os.Stat(filepath.Join(dir, f.phone.fp+".pub"))
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("%v %v", err, fi)
	}
	res := LoadDevices(dir, f.trust)
	if len(res.Devices) != 1 || res.Devices[0].Name != "Test iPhone" || res.Devices[0].PairedAt != testNow || len(res.Errors) != 0 {
		t.Fatalf("%+v", res)
	}
	// pairing the same key again is an update, not a second device
	if _, err := PairDevice(dir, f.phone.keyArg(), "Renamed", now, f.trust); err != nil {
		t.Fatal(err)
	}
	if res := LoadDevices(dir, f.trust); len(res.Devices) != 1 || res.Devices[0].Name != "Renamed" {
		t.Fatalf("%+v", res)
	}
	for i := 1; i < 10; i++ {
		if _, err := PairDevice(dir, newPhone(t).keyArg(), fmt.Sprintf("phone %d", i), now, f.trust); err != nil {
			t.Fatalf("device %d: %v", i+1, err)
		}
	}
	_, err = PairDevice(dir, newPhone(t).keyArg(), "eleventh", now, f.trust)
	if err == nil || !strings.Contains(err.Error(), "10") {
		t.Fatalf("eleventh device: %v", err)
	}
	if err := UnpairDevice(dir, f.phone.fp); err != nil {
		t.Fatal(err)
	}
	if err := UnpairDevice(dir, f.phone.fp); err == nil {
		t.Fatal("second unpair should fail")
	}
	if err := UnpairDevice(dir, "../../etc/passwd"); err == nil {
		t.Fatal("path must be refused")
	}
	if _, err := PairDevice(dir, newPhone(t).keyArg(), "now fits", now, f.trust); err != nil {
		t.Fatal(err)
	}
}

func TestPairNeedsFolderAndTrustedOwner(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "devices.d")
	p := newPhone(t)
	trust := TrustUID(uint32(os.Getuid()))
	if _, err := PairDevice(dir, p.keyArg(), "x", time.Now(), trust); err == nil || !strings.Contains(err.Error(), "--actions") {
		t.Fatalf("%v", err)
	}
	os.Mkdir(dir, 0o755)
	os.Chmod(dir, 0o777)
	if _, err := PairDevice(dir, p.keyArg(), "x", time.Now(), trust); err == nil {
		t.Fatal("world-writable folder must be refused")
	}
	if _, err := PairDevice(dir, p.keyArg(), `bad"name`, time.Now(), trust); err == nil {
		t.Fatal("bad name accepted")
	}
}

func TestLoadDevicesIgnoresTamperedFiles(t *testing.T) {
	f := newFixture(t)
	dir := filepath.Join(f.dir, DevicesDir)
	other := newPhone(t)
	// a key stored under another device's fingerprint
	os.WriteFile(filepath.Join(dir, f.phone.fp[:31]+"0.pub"), encodeDevice(other.raw, "fake", 1), 0o644)
	os.WriteFile(filepath.Join(dir, other.fp+".pub"), encodeDevice(other.raw, "writable", 1), 0o666)
	os.Chmod(filepath.Join(dir, other.fp+".pub"), 0o666)
	res := LoadDevices(dir, f.trust)
	if len(res.Devices) != 1 || len(res.Errors) != 2 {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(strings.Join(res.Errors, "\n"), "does not match the file name") || !strings.Contains(strings.Join(res.Errors, "\n"), "-writable") {
		t.Fatalf("%v", res.Errors)
	}
}
