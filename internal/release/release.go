// Package release describes signed agent releases: a manifest with the hash of
// every file, an Ed25519 signature made offline by the owner, and the public
// key compiled into monagent and monhub. Agents install only what verifies.
package release

import (
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Manifest is release.json.
type Manifest struct {
	Version     string          `json:"version"`
	PublishedAt int64           `json:"published_at"` // Unix seconds
	Files       map[string]File `json:"files"`
}

// File is one downloadable file of a release.
type File struct {
	SHA256 string `json:"sha256"` // lowercase hex
	Size   int64  `json:"size"`
}

// MaxManifest is the largest release.json accepted.
const MaxManifest = 64 << 10

// MaxBinary is the largest binary an updater downloads.
const MaxBinary = 128 << 20

//go:embed release.pub
var embeddedKey string

// PublicKey returns the release key compiled into this build, or nil when the
// build has none (then nothing ever verifies and agents never self-update).
func PublicKey() ed25519.PublicKey {
	k, err := ParsePublicKey(embeddedKey)
	if err != nil {
		return nil
	}
	return k
}

// PublicKeyPEM is the release key as a PEM public key (SubjectPublicKeyInfo),
// the form "openssl pkeyutl -verify" reads.
func PublicKeyPEM() string { return PEM(PublicKey()) }

// PEM writes an Ed25519 public key as PEM (SubjectPublicKeyInfo).
func PEM(pub ed25519.PublicKey) string {
	der := append([]byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}, pub...)
	return "-----BEGIN PUBLIC KEY-----\n" + base64.StdEncoding.EncodeToString(der) + "\n-----END PUBLIC KEY-----\n"
}

// InstallerFiles are the install scripts listed (with their hashes) in the
// signed release, so anyone can check one before running it.
var InstallerFiles = []string{"install.sh", "install.ps1", "install-legacy.ps1", "enable-runbooks.sh"}

// ParsePublicKey reads a base64 Ed25519 public key; lines starting with # are ignored.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	var b64 string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			b64 = line
			break
		}
	}
	if b64 == "" {
		return nil, errors.New("release: no public key")
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("release: public key must be 32 bytes in base64")
	}
	return ed25519.PublicKey(raw), nil
}

// Sign returns the base64 signature of the manifest bytes.
func Sign(priv ed25519.PrivateKey, manifest []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifest)) + "\n")
}

// Verify checks sig (base64, as written by Sign) over the exact manifest bytes
// and parses the manifest.
func Verify(pub ed25519.PublicKey, manifest, sig []byte) (Manifest, error) {
	var m Manifest
	if len(pub) != ed25519.PublicKeySize {
		return m, errors.New("release: this build has no release key")
	}
	if len(manifest) > MaxManifest {
		return m, errors.New("release: manifest too large")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return m, errors.New("release: malformed signature")
	}
	if !ed25519.Verify(pub, manifest, raw) {
		return m, errors.New("release: signature does not match the release key")
	}
	if err := json.Unmarshal(manifest, &m); err != nil {
		return m, fmt.Errorf("release: bad manifest: %w", err)
	}
	if _, ok := parse(m.Version); !ok {
		return m, fmt.Errorf("release: bad version %q", m.Version)
	}
	for name, f := range m.Files {
		if len(f.SHA256) != 64 || f.Size <= 0 || f.Size > MaxBinary || strings.ContainsAny(name, "/\\") {
			return m, fmt.Errorf("release: bad entry for %q", name)
		}
	}
	return m, nil
}

// parse reads MAJOR.MINOR.PATCH (an optional leading v is allowed).
func parse(v string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(v), "v"), ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 1_000_000 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// Valid reports whether v is a release version (MAJOR.MINOR.PATCH).
func Valid(v string) bool { _, ok := parse(v); return ok }

// Newer reports whether candidate is a strictly higher version than current.
// A current version that is not a release version ("dev") is never updated.
func Newer(candidate, current string) bool {
	c, ok1 := parse(candidate)
	cur, ok2 := parse(current)
	if !ok1 || !ok2 {
		return false
	}
	for i := range 3 {
		if c[i] != cur[i] {
			return c[i] > cur[i]
		}
	}
	return false
}

// AgentFile is the release file name of the agent binary for a platform.
func AgentFile(goos, arch string) string {
	name := "monagent-" + goos + "-" + arch
	if goos == "windows" {
		name += ".exe"
	}
	return name
}
