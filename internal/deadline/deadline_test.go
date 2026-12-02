package deadline

import (
	"context"
	"testing"
	"time"
)

func TestOf(t *testing.T) {
	ctx := context.Background()
	if d := time.Until(Of(ctx, time.Minute)); d < 59*time.Second || d > time.Minute {
		t.Errorf("without a carried deadline: %v left, want the limit", d)
	}
	near := With(ctx, time.Now().Add(time.Second))
	if d := time.Until(Of(near, time.Minute)); d > time.Second {
		t.Errorf("carried deadline: %v left, want at most 1s", d)
	}
	if d := time.Until(Of(near, time.Millisecond)); d > time.Millisecond {
		t.Errorf("own limit: %v left, want at most 1ms", d)
	}
}

func TestWithKeepsTheEarlierDeadline(t *testing.T) {
	early := time.Now().Add(time.Second)
	ctx := With(With(context.Background(), early), early.Add(time.Hour))
	if got := Of(ctx, time.Hour); !got.Equal(early) {
		t.Errorf("deadline = %v, want %v", got, early)
	}
}

func TestWithDoesNotCancel(t *testing.T) {
	ctx := With(context.Background(), time.Now().Add(-time.Second))
	if ctx.Err() != nil {
		t.Fatal("a carried deadline ended the context")
	}
	if _, ok := ctx.Deadline(); ok {
		t.Fatal("a carried deadline is a context deadline")
	}
}
