package logging

import (
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestRateLimiterLetsOneMessagePerIntervalThrough(t *testing.T) {
	now := time.Unix(1000, 0)
	r := NewRateLimiter(10 * time.Second)
	r.SetClock(func() time.Time { return now })

	if suppressed, ok := r.Allow(); !ok || suppressed != 0 {
		t.Fatalf("first = %d, %v", suppressed, ok)
	}
	for range 3 {
		now = now.Add(2 * time.Second)
		if _, ok := r.Allow(); ok {
			t.Fatalf("allowed again after %v", now.Sub(time.Unix(1000, 0)))
		}
	}
	now = time.Unix(1010, 0)
	if suppressed, ok := r.Allow(); !ok || suppressed != 3 {
		t.Fatalf("after the interval = %d, %v, want 3 suppressed", suppressed, ok)
	}
	now = now.Add(10 * time.Second)
	if suppressed, ok := r.Allow(); !ok || suppressed != 0 {
		t.Fatalf("count was not reset = %d, %v", suppressed, ok)
	}
}

func TestRateLimiterWarnf(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo})
	now := time.Unix(1000, 0)
	r := NewRateLimiter(10 * time.Second)
	r.SetClock(func() time.Time { return now })

	r.Warnf(l, "agent from %s failed authentication as %q", "10.0.0.1:1", "a")
	r.Warnf(l, "agent from %s failed authentication as %q", "10.0.0.1:2", "b")
	now = now.Add(10 * time.Second)
	r.Warnf(l, "agent from %s sent no credentials", "10.0.0.1:3")
	now = now.Add(10 * time.Second)
	r.Warnf(l, "agent from %s sent no credentials", "10.0.0.1:4")

	lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("logged %d lines, want 3:\n%s", len(lines), stderr)
	}
	for i, want := range []string{
		` [warn] agent from 10.0.0.1:1 failed authentication as "a"`,
		` [warn] agent from 10.0.0.1:3 sent no credentials (1 similar message suppressed)`,
		` [warn] agent from 10.0.0.1:4 sent no credentials`,
	} {
		if !strings.HasSuffix(lines[i], want) {
			t.Errorf("line %d = %q, want it to end with %q", i, lines[i], want)
		}
	}
}
