package release

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
)

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

const goodManifest = `{"version":"0.2.0","published_at":1700000000,"files":{"monagent-linux-amd64":{"sha256":"` +
	"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" + `","size":1000}}}`

func TestSignVerify(t *testing.T) {
	pub, priv := testKey(t)
	m := []byte(goodManifest)
	sig := Sign(priv, m)
	got, err := Verify(pub, m, sig)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != "0.2.0" || got.Files["monagent-linux-amd64"].Size != 1000 {
		t.Fatalf("parsed %+v", got)
	}
	// one changed byte breaks it
	bad := []byte(strings.Replace(goodManifest, "0.2.0", "0.3.0", 1))
	if _, err := Verify(pub, bad, sig); err == nil {
		t.Fatal("tampered manifest verified")
	}
	// another key does not verify
	other, _ := testKey(t)
	if _, err := Verify(other, m, sig); err == nil {
		t.Fatal("wrong key verified")
	}
	// no key: never verifies
	if _, err := Verify(nil, m, sig); err == nil {
		t.Fatal("empty key verified")
	}
}

func TestVerifyRejectsBadEntries(t *testing.T) {
	pub, priv := testKey(t)
	for _, m := range []string{
		`{"version":"dev","files":{}}`,
		`{"version":"0.2.0","files":{"../monagent":{"sha256":"` + strings.Repeat("a", 64) + `","size":1}}}`,
		`{"version":"0.2.0","files":{"monagent":{"sha256":"abc","size":1}}}`,
		`{"version":"0.2.0","files":{"monagent":{"sha256":"` + strings.Repeat("a", 64) + `","size":0}}}`,
	} {
		if _, err := Verify(pub, []byte(m), Sign(priv, []byte(m))); err == nil {
			t.Errorf("accepted %s", m)
		}
	}
}

func TestNewer(t *testing.T) {
	cases := []struct {
		cand, cur string
		want      bool
	}{
		{"0.2.0", "0.1.0", true},
		{"0.1.10", "0.1.9", true},
		{"1.0.0", "0.99.99", true},
		{"0.1.0", "0.1.0", false},
		{"0.1.0", "0.2.0", false},
		{"0.2.0", "dev", false},
		{"v0.2.0", "0.1.0", true},
		{"0.2", "0.1.0", false},
	}
	for _, c := range cases {
		if got := Newer(c.cand, c.cur); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.cand, c.cur, got)
		}
	}
}

func TestParsePublicKey(t *testing.T) {
	pub, _ := testKey(t)
	s := "# comment\n\n" + base64.StdEncoding.EncodeToString(pub) + "\n"
	k, err := ParsePublicKey(s)
	if err != nil || !k.Equal(pub) {
		t.Fatalf("got %v %v", k, err)
	}
	if _, err := ParsePublicKey("# only comments\n"); err == nil {
		t.Fatal("empty file parsed")
	}
	if _, err := ParsePublicKey("bm90IGEga2V5"); err == nil {
		t.Fatal("short key parsed")
	}
}

func TestAgentFile(t *testing.T) {
	if AgentFile("linux", "arm64") != "monagent-linux-arm64" || AgentFile("windows", "amd64") != "monagent-windows-amd64.exe" {
		t.Fatal("names")
	}
}
