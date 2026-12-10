package buffer

import (
	"testing"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

func s(ts int64) payload.Sample { return payload.Sample{TS: ts} }

func TestDropsOldestWhenFull(t *testing.T) {
	b := New(2)
	b.Push(s(1))
	b.Push(s(2))
	b.Push(s(3))
	got := b.Peek(10)
	if len(got) != 2 || got[0].TS != 2 || got[1].TS != 3 {
		t.Fatalf("got %+v", got)
	}
}

func TestPeekAndDrop(t *testing.T) {
	b := New(5)
	b.Push(s(1))
	b.Push(s(2))
	if got := b.Peek(1); len(got) != 1 || got[0].TS != 1 {
		t.Fatalf("peek %+v", got)
	}
	b.Drop(1)
	if b.Len() != 1 || b.Peek(1)[0].TS != 2 {
		t.Fatalf("after drop: %+v", b.Peek(5))
	}
	b.Drop(10)
	if b.Len() != 0 {
		t.Fatal("drop beyond len should empty")
	}
}
