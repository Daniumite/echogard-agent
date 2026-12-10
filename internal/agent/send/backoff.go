package send

import (
	"math/rand/v2"
	"time"
)

// Backoff doubles the wait after each failure, up to Max, with ±Jitter.
type Backoff struct {
	Min, Max time.Duration
	Jitter   float64        // 0.2 means ±20%
	Rand     func() float64 // [0,1); defaults to math/rand
	cur      time.Duration
}

// DefaultBackoff is 5 s doubling to 5 min with ±20% jitter.
func DefaultBackoff() *Backoff {
	return &Backoff{Min: 5 * time.Second, Max: 5 * time.Minute, Jitter: 0.2}
}

// Next returns the next wait.
func (b *Backoff) Next() time.Duration {
	if b.cur == 0 {
		b.cur = b.Min
	} else {
		b.cur *= 2
		if b.cur > b.Max {
			b.cur = b.Max
		}
	}
	r := b.Rand
	if r == nil {
		r = rand.Float64
	}
	f := 1 + b.Jitter*(2*r()-1)
	return time.Duration(float64(b.cur) * f)
}

// Reset starts over from Min.
func (b *Backoff) Reset() { b.cur = 0 }
