// Package tlscheck reads the TLS certificate a local service presents for a
// host name and reports when it expires or is wrong. It connects only to
// 127.0.0.1 (the machine itself), needs no key files and sends nothing but a
// ClientHello.
package tlscheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// Timeout bounds one dial plus handshake.
const Timeout = 5 * time.Second

// Checker checks hosts. The zero value uses the system roots and the clock.
type Checker struct {
	Roots *x509.CertPool   // nil = system roots
	Now   func() time.Time // nil = time.Now
	// Addr overrides where to connect (tests). Default 127.0.0.1:<port>.
	Addr func(host string, port int) string
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Check connects to 127.0.0.1:<port> with SNI = host, reads the chain
// without verifying it, then verifies it itself so the failure can be named.
// entry is what the owner listed ("example.com" or "example.com:8443"); it
// becomes Cert.Host.
func (c *Checker) Check(ctx context.Context, entry string) payload.Cert {
	out := payload.Cert{Host: entry}
	host, port, ok := payload.ParseTLSHost(entry)
	if !ok {
		out.Error = "bad host"
		return out
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if c.Addr != nil {
		addr = c.Addr(host, port)
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10} // #nosec: verified below, by hand
	if net.ParseIP(host) == nil {
		cfg.ServerName = host
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: Timeout}, Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		out.Error = "connect: " + clean(err)
		return out
	}
	defer conn.Close()
	chain := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(chain) == 0 {
		out.Error = "no certificate"
		return out
	}
	leaf := chain[0]
	out.Subject = clipRunes(leaf.Subject.CommonName, 256)
	out.Issuer = clipRunes(issuer(leaf), 256)
	out.NotAfter = leaf.NotAfter.Unix()
	for _, n := range leaf.DNSNames {
		if len(out.DNSNames) >= payload.MaxCertDNSNames {
			break
		}
		out.DNSNames = append(out.DNSNames, clipRunes(n, 253))
	}
	out.Error = c.verify(chain, host)
	return out
}

func (c *Checker) verify(chain []*x509.Certificate, host string) string {
	now := c.now()
	leaf := chain[0]
	if now.After(leaf.NotAfter) {
		return "expired"
	}
	if now.Before(leaf.NotBefore) {
		return "not yet valid"
	}
	inter := x509.NewCertPool()
	for _, ic := range chain[1:] {
		inter.AddCert(ic)
	}
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: c.Roots, Intermediates: inter, CurrentTime: now})
	if err == nil {
		return ""
	}
	var (
		hostErr x509.HostnameError
		authErr x509.UnknownAuthorityError
		invErr  x509.CertificateInvalidError
	)
	switch {
	case errors.As(err, &hostErr):
		return "hostname mismatch"
	case errors.As(err, &authErr):
		return "unknown authority"
	case errors.As(err, &invErr) && invErr.Reason == x509.Expired:
		return "expired"
	}
	return clipRunes(clean(err), 120)
}

func issuer(c *x509.Certificate) string {
	if c.Issuer.CommonName != "" {
		return c.Issuer.CommonName
	}
	if len(c.Issuer.Organization) > 0 {
		return c.Issuer.Organization[0]
	}
	return ""
}

// clean makes a network error short: the leading "dial tcp 127.0.0.1:443: "
// is dropped, the rest ("connect: connection refused") is kept.
func clean(err error) string {
	s := err.Error()
	if i := strings.Index(s, ": "); i > 0 && strings.HasPrefix(s, "dial ") {
		s = s[i+2:]
	}
	s = strings.TrimPrefix(s, "connect: ")
	return clipRunes(s, 120)
}

func clipRunes(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// CheckAll checks hosts one after the other (the list is at most
// payload.MaxCerts long).
func (c *Checker) CheckAll(ctx context.Context, hosts []string) []payload.Cert {
	if len(hosts) > payload.MaxCerts {
		hosts = hosts[:payload.MaxCerts]
	}
	out := make([]payload.Cert, 0, len(hosts))
	for _, h := range hosts {
		if ctx.Err() != nil {
			break
		}
		out = append(out, c.Check(ctx, h))
	}
	return out
}
