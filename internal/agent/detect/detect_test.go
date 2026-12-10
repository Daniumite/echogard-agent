package detect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

const unitFiles = `apache2.service                          disabled        enabled
cron.service                             enabled         enabled
nginx.service                            enabled         enabled
nginx@.service                           static          -
postgresql.service                       enabled         enabled
postgresql@.service                      indirect        enabled
redis-server.service                     enabled         enabled
redis.service                            alias           -
mysql.service                            masked          enabled
sshd.service                             enabled         enabled
docker.service                           enabled         enabled
`

func TestParseUnitFiles(t *testing.T) {
	got := ParseUnitFiles(unitFiles)
	want := []string{"nginx", "apache2", "postgresql", "redis-server"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if ParseUnitFiles("") != nil {
		t.Fatal("empty input")
	}
}

func TestProbePortsPrioritisesAndCaps(t *testing.T) {
	var ports []payload.Port
	for p := 1000; p < 1030; p++ {
		ports = append(ports, payload.Port{Proto: "tcp", Addr: "0.0.0.0", Port: uint16(p)})
	}
	ports = append(ports,
		payload.Port{Proto: "tcp6", Addr: "::", Port: 8443},
		payload.Port{Proto: "udp", Addr: "0.0.0.0", Port: 53},
		payload.Port{Proto: "tcp", Addr: "0.0.0.0", Port: 443},
		payload.Port{Proto: "tcp6", Addr: "::", Port: 443}, // duplicate
	)
	got := ProbePorts(ports)
	if len(got) != MaxTLSProbes || got[0] != 443 || got[1] != 8443 || got[2] != 1000 {
		t.Fatalf("%v", got)
	}
	for _, p := range got {
		if p == 53 {
			t.Fatal("udp ports are never probed")
		}
	}
	if got := ProbePorts(nil); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestTLSPortsFindsOnlyTLSOnListedPorts(t *testing.T) {
	tl, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}})
	if err != nil {
		t.Fatal(err)
	}
	defer tl.Close()
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	pl, _ := net.Listen("tcp", "127.0.0.1:0") // plain TCP, answers HTTP in clear
	defer pl.Close()
	go func() {
		for {
			c, err := pl.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			c.Close()
		}
	}()
	// a third TLS server that is NOT in the listening list must not be found
	unlisted, _ := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}})
	defer unlisted.Close()
	go func() {
		for {
			c, err := unlisted.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	tp := uint16(tl.Addr().(*net.TCPAddr).Port)
	pp := uint16(pl.Addr().(*net.TCPAddr).Port)
	listed := []payload.Port{{Proto: "tcp", Addr: "127.0.0.1", Port: tp}, {Proto: "tcp", Addr: "127.0.0.1", Port: pp}}
	got := TLSPorts(context.Background(), listed)
	if !reflect.DeepEqual(got, []int{int(tp)}) {
		t.Fatalf("got %v, want [%d]", got, tp)
	}
}
