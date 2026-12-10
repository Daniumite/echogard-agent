package runbook

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const (
	testServer = "srv_test1"
	testNow    = int64(1_800_000_050)
)

// phone plays the iPhone: a P-256 key that builds and signs requests.
type phone struct {
	key *ecdsa.PrivateKey
	raw []byte // X9.63
	fp  string
}

func newPhone(t *testing.T) *phone {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return &phone{key: k, raw: raw, fp: Fingerprint(raw)}
}

func (p *phone) keyArg() string { return base64.RawURLEncoding.EncodeToString(p.raw) }

func (p *phone) sign(t *testing.T, b []byte) []byte {
	t.Helper()
	h := sha256.Sum256(b)
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// requestBytes builds the exact bytes the app builds: keys sorted, no
// spaces, slashes not escaped (JSONSerialization .sortedKeys,
// .withoutEscapingSlashes). args must already be in sorted key order.
func requestBytes(server, action, argsJSON, nonce string, issued, expires int64, key string) []byte {
	return []byte(fmt.Sprintf(`{"action":"%s","args":%s,"expires_at":%d,"issued_at":%d,"key":"%s","nonce":"%s","server_id":"%s","v":1}`,
		action, argsJSON, expires, issued, key, nonce, server))
}

// fixture is a config dir with actions.d and devices.d.
type fixture struct {
	t     *testing.T
	dir   string
	trust Trust
	phone *phone
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{t: t, dir: dir, trust: TrustUID(uint32(os.Getuid())), phone: newPhone(t)}
	for _, d := range []string{ActionsDir, DevicesDir} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
		os.Chmod(filepath.Join(dir, d), 0o755)
	}
	if _, err := PairDevice(filepath.Join(dir, DevicesDir), f.phone.keyArg(), "Test iPhone", time.Unix(testNow, 0), f.trust); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) script(name, body string) string {
	f.t.Helper()
	p := filepath.Join(f.t.TempDir(), name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		f.t.Fatal(err)
	}
	os.Chmod(p, 0o755)
	return p
}

func (f *fixture) action(name, mode, command, extra string) {
	f.t.Helper()
	y := fmt.Sprintf("name: %s\ntitle: Title %s\nmode: %s\ncommand: %s\n%s", name, name, mode, command, extra)
	p := filepath.Join(f.dir, ActionsDir, name+".yml")
	if err := os.WriteFile(p, []byte(y), 0o644); err != nil {
		f.t.Fatal(err)
	}
	os.Chmod(p, 0o644)
}

func (f *fixture) engine(role Role, nonces string) *Engine {
	f.t.Helper()
	n, err := OpenNonces(filepath.Join(f.t.TempDir(), nonces), testNow)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { n.Close() })
	return &Engine{Dir: f.dir, ServerID: testServer, Trust: f.trust, Nonces: n, Now: func() time.Time { return time.Unix(testNow, 0) }, Role: role}
}

var nonceCounter int

func nextNonce() string {
	nonceCounter++
	return fmt.Sprintf("%032x", nonceCounter)
}

// signed builds a valid request for action with argsJSON, signed by the phone.
func (f *fixture) signed(action, argsJSON string) (req, sig []byte) {
	req = requestBytes(testServer, action, argsJSON, nextNonce(), testNow-5, testNow+115, f.phone.fp)
	return req, f.phone.sign(f.t, req)
}
