package runbook

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

var fingerprintRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ValidFingerprint reports whether s looks like a device fingerprint.
func ValidFingerprint(s string) bool { return fingerprintRE.MatchString(s) }

// Device is a paired iPhone: a P-256 public key and a name.
type Device struct {
	Fingerprint string
	Name        string
	PairedAt    int64
	Key         *ecdsa.PublicKey
}

// Paired is the part the hub and the app see.
func (d Device) Paired() payload.PairedDevice {
	return payload.PairedDevice{Fingerprint: d.Fingerprint, Name: d.Name, PairedAt: d.PairedAt}
}

// Fingerprint is the first 16 bytes of SHA-256 over the 65 raw X9.63 key
// bytes, lowercase hex (32 characters).
func Fingerprint(x963 []byte) string {
	sum := sha256.Sum256(x963)
	return hex.EncodeToString(sum[:16])
}

// ParseKey reads the base64url (no padding) form of a 65-byte uncompressed
// X9.63 P-256 public key, as the app prints it.
func ParseKey(s string) (*ecdsa.PublicKey, []byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, nil, errors.New("the key is not base64url (87 characters, no padding)")
	}
	if len(raw) != 65 || raw[0] != 4 {
		return nil, nil, errors.New("the key must be 65 bytes in uncompressed X9.63 form")
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	if err != nil {
		return nil, nil, errors.New("the key is not a point on the P-256 curve")
	}
	return pub, raw, nil
}

// ValidDeviceName checks the name rules: 1-40 printable characters, no
// quotes, backslash, backtick, dollar sign or control characters.
func ValidDeviceName(s string) error {
	if n := utf8.RuneCountInString(s); n < 1 || n > 40 {
		return errors.New("the device name must be 1-40 characters")
	}
	if !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return errors.New("the device name must be printable text without leading or trailing spaces")
	}
	for _, r := range s {
		if !unicode.IsPrint(r) || strings.ContainsRune("\"'\\`$", r) {
			return errors.New("the device name must be printable characters without quotes, backslash, backtick or $")
		}
	}
	return nil
}

// File format of devices.d/<fingerprint>.pub, one "field value" per line.
func encodeDevice(rawKey []byte, name string, at int64) []byte {
	return []byte("key " + base64.RawURLEncoding.EncodeToString(rawKey) + "\nname " + name + "\npaired_at " + strconv.FormatInt(at, 10) + "\n")
}

func decodeDevice(fingerprint string, data []byte) (Device, error) {
	d := Device{Fingerprint: fingerprint}
	var haveKey bool
	for _, line := range strings.Split(string(data), "\n") {
		field, val, _ := strings.Cut(line, " ")
		switch field {
		case "key":
			pub, raw, err := ParseKey(val)
			if err != nil {
				return d, err
			}
			if Fingerprint(raw) != fingerprint {
				return d, errors.New("the key does not match the file name")
			}
			d.Key, haveKey = pub, true
		case "name":
			if err := ValidDeviceName(val); err != nil {
				return d, err
			}
			d.Name = val
		case "paired_at":
			d.PairedAt, _ = strconv.ParseInt(val, 10, 64)
		}
	}
	if !haveKey {
		return d, errors.New("no key")
	}
	if d.Name == "" {
		d.Name = "device"
	}
	return d, nil
}

// DevicesResult is what reading devices.d produced.
type DevicesResult struct {
	Devices []Device // sorted by fingerprint
	Errors  []string
}

// Find returns the device with that fingerprint.
func (r DevicesResult) Find(fp string) (Device, bool) {
	for _, d := range r.Devices {
		if d.Fingerprint == fp {
			return d, true
		}
	}
	return Device{}, false
}

// LoadDevices reads every *.pub in dir. The folder and the files must pass
// trust, otherwise nothing from them is believed.
func LoadDevices(dir string, trust Trust) DevicesResult {
	var res DevicesResult
	fi, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return res
	}
	if err != nil {
		res.Errors = append(res.Errors, DevicesDir+": "+shortErr(err))
		return res
	}
	if !fi.IsDir() {
		res.Errors = append(res.Errors, DevicesDir+": not a folder")
		return res
	}
	if err := trust(dir, fi); err != nil {
		res.Errors = append(res.Errors, DevicesDir+": "+err.Error()+"; all devices ignored")
		return res
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		res.Errors = append(res.Errors, DevicesDir+": "+shortErr(err))
		return res
	}
	for _, e := range ents {
		file := e.Name()
		fp, ok := strings.CutSuffix(file, ".pub")
		if !ok || !fingerprintRE.MatchString(fp) {
			continue
		}
		d, err := loadDeviceFile(filepath.Join(dir, file), fp, trust)
		if err != nil {
			res.Errors = append(res.Errors, file+": "+err.Error())
			continue
		}
		if len(res.Devices) >= payload.MaxDevices {
			res.Errors = append(res.Errors, file+": more than 10 devices, ignored")
			continue
		}
		res.Devices = append(res.Devices, d)
	}
	slices.SortFunc(res.Devices, func(a, b Device) int { return strings.Compare(a.Fingerprint, b.Fingerprint) })
	return res
}

func loadDeviceFile(path, fp string, trust Trust) (Device, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return Device{}, errors.New(shortErr(err))
	}
	if !fi.Mode().IsRegular() {
		return Device{}, errors.New("not a regular file")
	}
	if err := trust(path, fi); err != nil {
		return Device{}, errors.New("file " + err.Error())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Device{}, errors.New(shortErr(err))
	}
	if len(data) > 4096 {
		return Device{}, errors.New("file is too large")
	}
	return decodeDevice(fp, data)
}

// PairDevice writes devices.d/<fingerprint>.pub (0644). The folder must
// exist (install.sh --actions) and pass trust. A device that is already
// paired is updated and does not count towards the limit of 10.
func PairDevice(dir, key, name string, now time.Time, trust Trust) (Device, error) {
	var d Device
	if err := ValidDeviceName(name); err != nil {
		return d, err
	}
	pub, raw, err := ParseKey(key)
	if err != nil {
		return d, err
	}
	fp := Fingerprint(raw)
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return d, errors.New("the folder " + dir + " does not exist: run the installer with --actions (Windows: -Actions) first")
	}
	if err := trust(dir, fi); err != nil {
		return d, errors.New(DevicesDir + " " + err.Error())
	}
	target := filepath.Join(dir, fp+".pub")
	if _, err := os.Lstat(target); err != nil {
		ents, _ := os.ReadDir(dir)
		n := 0
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".pub") {
				n++
			}
		}
		if n >= payload.MaxDevices {
			return d, fmt.Errorf("%d devices are already paired (the most allowed); unpair one first", n)
		}
	}
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, encodeDevice(raw, name, now.Unix()), 0o644); err != nil {
		return d, err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		os.Remove(tmp)
		return d, err
	}
	claimFile(tmp)
	if err := os.Rename(tmp, target); err != nil {
		os.Remove(tmp)
		return d, err
	}
	return Device{Fingerprint: fp, Name: name, PairedAt: now.Unix(), Key: pub}, nil
}

// UnpairDevice removes a paired device.
func UnpairDevice(dir, fingerprint string) error {
	if !fingerprintRE.MatchString(fingerprint) {
		return errors.New("a fingerprint is 32 lowercase hex characters")
	}
	err := os.Remove(filepath.Join(dir, fingerprint+".pub"))
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("no paired device with that fingerprint")
	}
	return err
}
