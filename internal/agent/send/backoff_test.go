package send

import (
	"testing"
	"time"
)

func TestBackoffDoublesAndCaps(t *testing.T) {
	b := DefaultBackoff()
	b.Rand = func() float64 { return 0.5 } // no jitter
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second, 300 * time.Second, 300 * time.Second}
	for i, w := range want {
		if got := b.Next(); got != w {
			t.Fatalf("step %d: got %v want %v", i, got, w)
		}
	}
	b.Reset()
	if got := b.Next(); got != 5*time.Second {
		t.Fatalf("after reset got %v", got)
	}
}

func TestBackoffJitterBounds(t *testing.T) {
	lo := DefaultBackoff()
	lo.Rand = func() float64 { return 0 }
	if got := lo.Next(); got != 4*time.Second {
		t.Fatalf("low jitter got %v", got)
	}
	hi := DefaultBackoff()
	hi.Rand = func() float64 { return 1 }
	if got := hi.Next(); got != 6*time.Second {
		t.Fatalf("high jitter got %v", got)
	}
}
