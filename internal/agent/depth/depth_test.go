package depth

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
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/agent/docker"
	"github.com/Daniumite/echogard-agent/internal/agent/tlscheck"
	"github.com/Daniumite/echogard-agent/internal/payload"
)

func dockerFake(t *testing.T, calls *atomic.Int32) *docker.Client {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/containers/json" {
			if r.URL.Query().Get("limit") == "1" {
				w.Write([]byte(`[]`))
				return
			}
			w.Write([]byte(`[{"Id":"8f3c1a2b4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8","Names":["/web"],"Image":"nginx","State":"exited","Status":"Exited (0)"}]`))
			return
		}
		w.Write([]byte(`{"RestartCount":1,"State":{}}`))
	}))
	t.Cleanup(srv.Close)
	c, err := docker.New("tcp://" + strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDockerOffMakesNoCalls(t *testing.T) {
	r := &Runner{}
	r.RefreshContainers(context.Background())
	r.RefreshDetected(context.Background())
	var s payload.Sample
	r.Attach(&s)
	if s.Containers != nil {
		t.Fatalf("%+v", s.Containers)
	}
	if s.Detected == nil || s.Detected.Docker {
		t.Fatalf("detected must say docker is off: %+v", s.Detected)
	}
}

func TestContainersAttachOnce(t *testing.T) {
	var calls atomic.Int32
	r := &Runner{Docker: dockerFake(t, &calls)}
	r.RefreshContainers(context.Background())
	var s1, s2 payload.Sample
	r.Attach(&s1)
	r.Attach(&s2)
	if len(s1.Containers) != 1 || s1.Containers[0].Name != "web" || s1.Containers[0].Restarts != 1 {
		t.Fatalf("%+v", s1.Containers)
	}
	if s2.Containers != nil {
		t.Fatal("must be attached once")
	}
	r.RefreshDetected(context.Background())
	var s3 payload.Sample
	r.Attach(&s3)
	if s3.Detected == nil || !s3.Detected.Docker {
		t.Fatalf("docker answers: %+v", s3.Detected)
	}
}

func TestDockerErrorDoesNotAttachOldData(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := strings.TrimPrefix(srv.URL, "http://")
	srv.Close()
	c, _ := docker.New("tcp://" + addr)
	r := &Runner{Docker: c}
	r.RefreshContainers(context.Background())
	var s payload.Sample
	r.Attach(&s)
	if s.Containers != nil {
		t.Fatal("nothing to send when the proxy is down")
	}
}

func TestTLSHostsChangeAndCerts(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(20 * 24 * time.Hour), DNSNames: []string{"example.test"}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	entry := "example.test:" + strconv.Itoa(l.Addr().(*net.TCPAddr).Port)

	r := &Runner{Checker: &tlscheck.Checker{}}
	if !r.SetTLSHosts([]string{entry, entry, "bad host", "-x.test"}) {
		t.Fatal("first list is a change")
	}
	if r.SetTLSHosts([]string{entry}) {
		t.Fatal("same list is not a change")
	}
	select {
	case <-r.wake:
	default:
		t.Fatal("a change must wake the checker")
	}
	r.RefreshCerts(context.Background())
	var s payload.Sample
	r.Attach(&s)
	if len(s.Certs) != 1 || s.Certs[0].Host != entry || s.Certs[0].Error != "unknown authority" || s.Certs[0].NotAfter == 0 {
		t.Fatalf("%+v", s.Certs)
	}
	// emptying the list stops sending certificates
	r.SetTLSHosts(nil)
	r.RefreshCerts(context.Background())
	var s2 payload.Sample
	r.Attach(&s2)
	if s2.Certs != nil {
		t.Fatalf("%+v", s2.Certs)
	}
}

func TestHostListIsCapped(t *testing.T) {
	var hosts []string
	for i := 0; i < 40; i++ {
		hosts = append(hosts, "h"+strconv.Itoa(i)+".test")
	}
	r := &Runner{}
	r.SetTLSHosts(hosts)
	if len(r.hosts) != payload.MaxCerts {
		t.Fatalf("%d", len(r.hosts))
	}
}

func TestStartCollectsInBackground(t *testing.T) {
	var calls atomic.Int32
	r := &Runner{Docker: dockerFake(t, &calls)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Start(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var s payload.Sample
		r.Attach(&s)
		if len(s.Containers) == 1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no containers collected in the background")
}
