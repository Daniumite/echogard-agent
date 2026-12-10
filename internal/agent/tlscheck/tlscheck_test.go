package tlscheck

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

type pki struct {
	ca    *x509.Certificate
	caKey *ecdsa.PrivateKey
	pool  *x509.CertPool
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root", Organization: []string{"Test Org"}},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &pki{ca: ca, caKey: key, pool: pool}
}

// leaf signs a server certificate. selfSigned makes one nobody trusts.
func (p *pki) leaf(t *testing.T, cn string, names []string, notBefore, notAfter time.Time, selfSigned bool) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		DNSNames: names, NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	parent, signer := p.ca, p.caKey
	if selfSigned {
		parent, signer = tpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serve starts a local TLS server and returns its port.
func serve(t *testing.T, cert tls.Certificate) int {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestCheckResults(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	valid := func(names ...string) tls.Certificate {
		return p.leaf(t, names[0], names, now.Add(-time.Hour), now.Add(30*24*time.Hour), false)
	}
	tests := []struct {
		name    string
		cert    tls.Certificate
		host    string // "name" or "name:PORT" is added below
		wantErr string
		days    int
	}{
		{"valid", valid("example.test", "www.example.test"), "example.test", "", 30},
		{"hostname mismatch", valid("other.test"), "example.test", "hostname mismatch", 30},
		{"expired", p.leaf(t, "example.test", []string{"example.test"}, now.Add(-72*time.Hour), now.Add(-time.Hour), false), "example.test", "expired", -1},
		{"not yet valid", p.leaf(t, "example.test", []string{"example.test"}, now.Add(time.Hour), now.Add(48*time.Hour), false), "example.test", "not yet valid", 2},
		{"self signed", p.leaf(t, "example.test", []string{"example.test"}, now.Add(-time.Hour), now.Add(10*24*time.Hour), true), "example.test", "unknown authority", 10},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port := serve(t, tt.cert)
			c := &Checker{Roots: p.pool}
			entry := tt.host + ":" + strconv.Itoa(port)
			got := c.Check(context.Background(), entry)
			if got.Error != tt.wantErr {
				t.Fatalf("error %q, want %q (%+v)", got.Error, tt.wantErr, got)
			}
			if got.Host != entry || got.Subject == "" || got.NotAfter == 0 {
				t.Fatalf("details missing: %+v", got)
			}
			left := int(time.Until(time.Unix(got.NotAfter, 0)).Hours() / 24)
			if left < tt.days-1 || left > tt.days+1 {
				t.Fatalf("about %d days left, want %d", left, tt.days)
			}
		})
	}
}

func TestCheckReportsDetails(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	var names []string
	for i := 0; i < 15; i++ {
		names = append(names, fmt.Sprintf("h%d.example.test", i))
	}
	names[0] = "example.test"
	port := serve(t, p.leaf(t, "example.test", names, now.Add(-time.Hour), now.Add(time.Hour*24*90), false))
	got := (&Checker{Roots: p.pool}).Check(context.Background(), "example.test:"+strconv.Itoa(port))
	if got.Error != "" || got.Subject != "example.test" || got.Issuer != "Test Root" {
		t.Fatalf("%+v", got)
	}
	if len(got.DNSNames) != 10 {
		t.Fatalf("dns names capped at 10, got %d", len(got.DNSNames))
	}
}

func TestSNIIsTheHost(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	seen := make(chan string, 1)
	cert := p.leaf(t, "example.test", []string{"example.test"}, now.Add(-time.Hour), now.Add(time.Hour*24*40), false)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		seen <- h.ServerName
		return &cert, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	(&Checker{Roots: p.pool}).Check(context.Background(), "example.test:"+strconv.Itoa(port))
	if sni := <-seen; sni != "example.test" {
		t.Fatalf("SNI %q", sni)
	}
}

func TestConnectErrors(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close() // nothing listens any more
	got := (&Checker{}).Check(context.Background(), "example.test:"+strconv.Itoa(port))
	if !strings.HasPrefix(got.Error, "connect: ") || got.NotAfter != 0 || strings.Contains(got.Error, "127.0.0.1") {
		t.Fatalf("%+v", got)
	}
	// a plain TCP service that never speaks TLS: the handshake times out or fails
	pl, _ := net.Listen("tcp", "127.0.0.1:0")
	defer pl.Close()
	go func() {
		c, err := pl.Accept()
		if err == nil {
			c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			c.Close()
		}
	}()
	got = (&Checker{}).Check(context.Background(), "example.test:"+strconv.Itoa(pl.Addr().(*net.TCPAddr).Port))
	if !strings.HasPrefix(got.Error, "connect: ") {
		t.Fatalf("non-TLS service: %+v", got)
	}
}

func TestBadHostAndLimits(t *testing.T) {
	c := &Checker{}
	if got := c.Check(context.Background(), "not a host"); got.Error != "bad host" {
		t.Fatalf("%+v", got)
	}
	hosts := make([]string, 30)
	for i := range hosts {
		hosts[i] = "bad host"
	}
	if got := c.CheckAll(context.Background(), hosts); len(got) != 20 {
		t.Fatalf("CheckAll must cap at 20, got %d", len(got))
	}
}

func TestCancelledContextStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := (&Checker{}).CheckAll(ctx, []string{"a.test", "b.test"}); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}
