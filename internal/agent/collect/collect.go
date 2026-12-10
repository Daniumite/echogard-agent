// Package collect gathers host metrics into payload samples.
package collect

import (
	"time"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// Source wraps the operating system so tests can fake it.
type Source interface {
	CPUPercent() (float64, error)
	Mem() (usedPct, swapPct float64, err error)
	Load() (l1, l5, l15 float64, err error)
	Uptime() (uint64, error)
	NetBytes() (rx, tx uint64, err error)
	DiskIOBytes() (read, write uint64, err error)
	Disks() ([]payload.Disk, error)
	Host() (payload.Host, error)
}

type counters struct {
	ok             bool
	at             time.Time
	rx, tx, rd, wr uint64
}

// Collector turns Source readings into samples, computing rates from counters.
type Collector struct {
	src    Source
	now    func() time.Time
	prev   counters
	extras extrasState
}

// New returns a Collector. now defaults to time.Now.
func New(src Source, now func() time.Time) *Collector {
	if now == nil {
		now = time.Now
	}
	return &Collector{src: src, now: now}
}

// Collect reads all metrics. Parts that fail are left out.
func (c *Collector) Collect() payload.Sample {
	t := c.now()
	m := map[string]float64{}
	s := payload.Sample{TS: t.Unix(), M: m}

	if v, err := c.src.CPUPercent(); err == nil {
		m[payload.KeyCPU] = v
	}
	if mem, swap, err := c.src.Mem(); err == nil {
		m[payload.KeyMem] = mem
		m[payload.KeySwap] = swap
	}
	if l1, l5, l15, err := c.src.Load(); err == nil {
		m[payload.KeyLoad1], m[payload.KeyLoad5], m[payload.KeyLoad15] = l1, l5, l15
	}
	if u, err := c.src.Uptime(); err == nil {
		m[payload.KeyUptime] = float64(u)
	}
	if d, err := c.src.Disks(); err == nil {
		s.Disks = d
	}

	cur := counters{at: t}
	rx, tx, netErr := c.src.NetBytes()
	rd, wr, ioErr := c.src.DiskIOBytes()
	if netErr == nil && ioErr == nil {
		cur.ok, cur.rx, cur.tx, cur.rd, cur.wr = true, rx, tx, rd, wr
	}
	if c.prev.ok && cur.ok {
		secs := cur.at.Sub(c.prev.at).Seconds()
		if secs > 0 {
			setRate(m, payload.KeyNetRxBps, c.prev.rx, cur.rx, secs)
			setRate(m, payload.KeyNetTxBps, c.prev.tx, cur.tx, secs)
			setRate(m, payload.KeyDiskReadBps, c.prev.rd, cur.rd, secs)
			setRate(m, payload.KeyDiskWriteBps, c.prev.wr, cur.wr, secs)
		}
	}
	c.prev = cur
	c.attachExtras(&s, t)
	return s
}

func setRate(m map[string]float64, key string, prev, cur uint64, secs float64) {
	if cur < prev { // counter reset (reboot or wrap)
		return
	}
	m[key] = float64(cur-prev) / secs
}
