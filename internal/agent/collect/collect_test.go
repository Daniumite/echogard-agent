package collect

import (
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

type fakeSource struct {
	rx, tx, rd, wr uint64
	loadErr        error
}

func (f *fakeSource) CPUPercent() (float64, error)         { return 42, nil }
func (f *fakeSource) Mem() (float64, float64, error)       { return 60, 5, nil }
func (f *fakeSource) Uptime() (uint64, error)              { return 1000, nil }
func (f *fakeSource) NetBytes() (uint64, uint64, error)    { return f.rx, f.tx, nil }
func (f *fakeSource) DiskIOBytes() (uint64, uint64, error) { return f.rd, f.wr, nil }
func (f *fakeSource) Host() (payload.Host, error)          { return payload.Host{Hostname: "h"}, nil }
func (f *fakeSource) Disks() ([]payload.Disk, error) {
	return []payload.Disk{{Mount: "/", UsedPct: 50}}, nil
}
func (f *fakeSource) Load() (float64, float64, float64, error) {
	if f.loadErr != nil {
		return 0, 0, 0, f.loadErr
	}
	return 1, 2, 3, nil
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func TestFirstCollectHasNoRates(t *testing.T) {
	src := &fakeSource{rx: 1000}
	c := New(src, (&clock{time.Unix(100, 0)}).now)
	s := c.Collect()
	if s.M[payload.KeyCPU] != 42 || s.M[payload.KeyMem] != 60 || s.M[payload.KeyLoad1] != 1 {
		t.Fatalf("missing base metrics: %+v", s.M)
	}
	if _, ok := s.M[payload.KeyNetRxBps]; ok {
		t.Fatal("first sample must not have rates")
	}
	if s.TS != 100 || len(s.Disks) != 1 {
		t.Fatalf("bad ts/disks: %+v", s)
	}
}

func TestRatesFromDeltas(t *testing.T) {
	src := &fakeSource{rx: 1000, tx: 0, rd: 0, wr: 0}
	clk := &clock{time.Unix(100, 0)}
	c := New(src, clk.now)
	c.Collect()
	src.rx += 3000
	src.wr += 600
	clk.t = clk.t.Add(30 * time.Second)
	s := c.Collect()
	if s.M[payload.KeyNetRxBps] != 100 {
		t.Fatalf("rx bps = %v, want 100", s.M[payload.KeyNetRxBps])
	}
	if s.M[payload.KeyDiskWriteBps] != 20 {
		t.Fatalf("write bps = %v, want 20", s.M[payload.KeyDiskWriteBps])
	}
}

func TestCounterResetGivesNoRate(t *testing.T) {
	src := &fakeSource{rx: 5000}
	clk := &clock{time.Unix(100, 0)}
	c := New(src, clk.now)
	c.Collect()
	src.rx = 10
	clk.t = clk.t.Add(30 * time.Second)
	s := c.Collect()
	if v, ok := s.M[payload.KeyNetRxBps]; ok {
		t.Fatalf("want no rate after reset, got %v", v)
	}
}

func TestSourceErrorSkipsOnlyThatPart(t *testing.T) {
	src := &fakeSource{loadErr: errors.New("boom")}
	s := New(src, (&clock{time.Unix(1, 0)}).now).Collect()
	if _, ok := s.M[payload.KeyLoad1]; ok {
		t.Fatal("load should be omitted")
	}
	if s.M[payload.KeyCPU] != 42 {
		t.Fatal("cpu should still be present")
	}
}

func TestSystemSourceHost(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	h, err := NewSystemSource().Host()
	if err != nil || h.Hostname == "" {
		t.Fatalf("host: %+v %v", h, err)
	}
}

func TestSkipFilesystem(t *testing.T) {
	cases := map[[2]string]bool{
		{"tmpfs", "/run"}:             true,
		{"ext4", "/"}:                 false,
		{"squashfs", "/snap/core/1"}:  true,
		{"xfs", "/data"}:              false,
		{"ext4", "/proc/x"}:           true,
		{"cgroup2", "/sys/fs/cgroup"}: true,
	}
	for in, want := range cases {
		if got := skipFS(in[0], in[1]); got != want {
			t.Errorf("skipFS(%q,%q)=%v want %v", in[0], in[1], got, want)
		}
	}
}
