package payload

import (
	"bytes"
	"compress/gzip"
	"errors"
	"reflect"
	"testing"
)

func sampleBatch() *Batch {
	return &Batch{
		V:            Version,
		AgentVersion: "0.1.0",
		Host:         Host{Hostname: "web-01", OS: "linux", Arch: "amd64"},
		Samples: []Sample{
			{TS: 100, M: map[string]float64{KeyCPU: 12.5}},
			{TS: 130, M: map[string]float64{KeyCPU: 14}, Disks: []Disk{{Mount: "/", UsedPct: 40, Total: 100, Used: 40}}},
		},
		Events: []Event{{TS: 120, Kind: "service_down", Subject: "nginx"}},
	}
}

func TestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	in := sampleBatch()
	if err := Encode(&buf, in); err != nil {
		t.Fatal(err)
	}
	var out Batch
	if err := Decode(&buf, &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, &out) {
		t.Fatalf("round trip mismatch:\n in=%+v\nout=%+v", in, out)
	}
}

func gz(t *testing.T, s string) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	w.Close()
	return &buf
}

func TestDecodeIgnoresUnknownFields(t *testing.T) {
	var b Batch
	if err := Decode(gz(t, `{"v":1,"future":"x","samples":[{"ts":1,"m":{"cpu":1},"new":2}]}`), &b); err != nil {
		t.Fatal(err)
	}
	if len(b.Samples) != 1 || b.Samples[0].M[KeyCPU] != 1 {
		t.Fatalf("got %+v", b)
	}
}

func TestDecodeRejectsVersionZero(t *testing.T) {
	var b Batch
	err := Decode(gz(t, `{"v":0}`), &b)
	if !errors.Is(err, ErrVersion) {
		t.Fatalf("want ErrVersion, got %v", err)
	}
}

func TestDecodeRejectsNonGzip(t *testing.T) {
	var b Batch
	if err := Decode(bytes.NewBufferString(`{"v":1}`), &b); err == nil {
		t.Fatal("want error for non-gzip body")
	}
}

func TestDecodeLimit(t *testing.T) {
	big := `{"v":1,"agent_version":"` + string(bytes.Repeat([]byte("a"), 5000)) + `"}`
	var b Batch
	if err := DecodeLimit(gz(t, big), &b, 1000); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	if err := DecodeLimit(gz(t, big), &b, 10000); err != nil {
		t.Fatalf("under limit: %v", err)
	}
}
