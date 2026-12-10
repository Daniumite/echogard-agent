// Package buffer holds samples that could not be sent yet.
package buffer

import (
	"sync"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// Buffer is a bounded FIFO. When full, the oldest sample is dropped.
type Buffer struct {
	mu    sync.Mutex
	max   int
	items []payload.Sample
}

// New returns a buffer holding at most max samples.
func New(max int) *Buffer { return &Buffer{max: max} }

// Push appends s, dropping the oldest sample if the buffer is full.
func (b *Buffer) Push(s payload.Sample) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.items = append(b.items, s)
	if over := len(b.items) - b.max; over > 0 {
		b.items = append([]payload.Sample(nil), b.items[over:]...)
	}
}

// Peek returns up to n oldest samples, oldest first, as a copy.
func (b *Buffer) Peek(n int) []payload.Sample {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > len(b.items) {
		n = len(b.items)
	}
	return append([]payload.Sample(nil), b.items[:n]...)
}

// Drop removes the n oldest samples.
func (b *Buffer) Drop(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > len(b.items) {
		n = len(b.items)
	}
	b.items = append([]payload.Sample(nil), b.items[n:]...)
}

// Len returns the number of buffered samples.
func (b *Buffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.items)
}
