package payload

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestDepthFieldsRoundTripAndStayOptional(t *testing.T) {
	s := Sample{TS: 5, M: map[string]float64{"cpu": 1}}
	b, _ := json.Marshal(s)
	for _, k := range []string{"containers", "certs", "detected"} {
		if strings.Contains(string(b), k) {
			t.Fatalf("%s must be omitted when empty: %s", k, b)
		}
	}
	s.Containers = []Container{{ID: "abc123abc123", Name: "web", Image: "nginx:1", State: "running", Status: "Up 3 hours", Health: "healthy", CPU: 1.5, Mem: 10, MemLimit: 20, Restarts: 2}}
	s.Certs = []Cert{{Host: "example.com", Subject: "example.com", Issuer: "R3", DNSNames: []string{"example.com"}, NotAfter: 1800000000}}
	s.Detected = &Detected{Docker: true, Services: []string{"nginx"}, TLSPorts: []int{443}}
	b, _ = json.Marshal(s)
	var back Sample
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s, back) {
		t.Fatalf("round trip: %+v vs %+v", s, back)
	}
	// an old agent's sample decodes with the new fields empty
	var old Sample
	if err := json.Unmarshal([]byte(`{"ts":1,"m":{"cpu":2}}`), &old); err != nil || old.Containers != nil || old.Detected != nil {
		t.Fatalf("old sample: %+v %v", old, err)
	}
}

func TestIngestResponseTLSHosts(t *testing.T) {
	var r IngestResponse
	json.Unmarshal([]byte(`{"config_version":1}`), &r)
	if r.TLSHosts != nil {
		t.Fatal("absent must be nil (unchanged)")
	}
	json.Unmarshal([]byte(`{"tls_hosts":[]}`), &r)
	if r.TLSHosts == nil || len(*r.TLSHosts) != 0 {
		t.Fatal("empty list must replace")
	}
}

func TestParseTLSHost(t *testing.T) {
	tests := []struct {
		in   string
		host string
		port int
		ok   bool
	}{
		{"example.com", "example.com", 443, true},
		{"example.com:8443", "example.com", 8443, true},
		{"api.example.com:1", "api.example.com", 1, true},
		{"example.com:65535", "example.com", 65535, true},
		{"203.0.113.7", "203.0.113.7", 443, true},
		{"203.0.113.7:8443", "203.0.113.7", 8443, true},
		{"::1", "::1", 443, true},
		{"[::1]:8443", "::1", 8443, true},
		{"[2001:db8::1]", "2001:db8::1", 443, true},
		{"localhost", "localhost", 443, true},
		{"example.com:0", "", 0, false},
		{"example.com:65536", "", 0, false},
		{"example.com:08", "", 0, false},
		{"example.com:", "", 0, false},
		{"example.com:abc", "", 0, false},
		{"", "", 0, false},
		{"-bad.example.com", "", 0, false},
		{"bad_host.example.com", "", 0, false},
		{"exa mple.com", "", 0, false},
		{"https://example.com", "", 0, false},
		{"example.com/path", "", 0, false},
		{"user@example.com", "", 0, false},
		{"a..b", "", 0, false},
		{"[::1", "", 0, false},
		{"[203.0.113.7]:443", "", 0, false},
		{"not:an:ip", "", 0, false},
		{strings.Repeat("a", 64) + ".com", "", 0, false},
	}
	for _, tt := range tests {
		h, p, ok := ParseTLSHost(tt.in)
		if ok != tt.ok || (ok && (h != tt.host || p != tt.port)) {
			t.Errorf("%q: got %q %d %v, want %q %d %v", tt.in, h, p, ok, tt.host, tt.port, tt.ok)
		}
	}
}
