package logging

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// fakeTimers collects the timers of a rate limiter, which a test fires by hand.
type fakeTimers struct {
	timers []*fakeTimer
}

type fakeTimer struct {
	d       time.Duration
	f       func()
	stopped bool
}

func (t *fakeTimers) afterFunc(d time.Duration, f func()) (stop func()) {
	timer := &fakeTimer{d: d, f: f}
	t.timers = append(t.timers, timer)
	return func() { timer.stopped = true }
}

// active returns the timers that were not stopped.
func (t *fakeTimers) active() []*fakeTimer {
	var active []*fakeTimer
	for _, timer := range t.timers {
		if !timer.stopped {
			active = append(active, timer)
		}
	}
	return active
}

func newTestLimiter(now *time.Time) (*RateLimiter, *fakeTimers) {
	r := NewRateLimiter(10 * time.Second)
	r.SetClock(func() time.Time { return *now })
	timers := new(fakeTimers)
	r.SetAfterFunc(timers.afterFunc)
	return r, timers
}

func logLines(t *testing.T, stderr fmt.Stringer) []string {
	t.Helper()
	text := strings.TrimSpace(stderr.String())
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func checkLines(t *testing.T, stderr fmt.Stringer, want ...string) {
	t.Helper()
	lines := logLines(t, stderr)
	if len(lines) != len(want) {
		t.Fatalf("logged %d lines, want %d:\n%s", len(lines), len(want), stderr)
	}
	for i, w := range want {
		if !strings.HasSuffix(lines[i], " [warn] "+w) {
			t.Errorf("line %d = %q, want it to end with %q", i, lines[i], w)
		}
	}
}

func TestRateLimiterLetsOneMessagePerIntervalThrough(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo})
	now := time.Unix(1000, 0)
	r, _ := newTestLimiter(&now)

	r.Warnf(l, "message %d", 1)
	for i := 2; i <= 4; i++ {
		now = now.Add(2 * time.Second)
		r.Warnf(l, "message %d", i)
	}
	checkLines(t, stderr, "message 1")
	now = time.Unix(1010, 0)
	r.Warnf(l, "message %d", 5)
	checkLines(t, stderr, "message 1", "message 5 (3 similar messages suppressed)")
	now = now.Add(10 * time.Second)
	r.Warnf(l, "message %d", 6)
	checkLines(t, stderr, "message 1", "message 5 (3 similar messages suppressed)", "message 6")
}

func TestRateLimiterFlushesTheLatestHeldMessage(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo})
	now := time.Unix(1000, 0)
	r, timers := newTestLimiter(&now)

	r.Warnf(l, "message %d", 1)
	if n := len(timers.active()); n != 0 {
		t.Fatalf("%d timers after a message that was logged", n)
	}
	now = now.Add(3 * time.Second)
	r.Warnf(l, "message %d", 2)
	now = now.Add(3 * time.Second)
	r.Warnf(l, "message %d", 3)
	now = now.Add(3 * time.Second)
	r.Warnf(l, "message %d", 4)
	active := timers.active()
	if len(active) != 1 {
		t.Fatalf("%d timers, want one for the whole interval", len(active))
	}
	// The first message was held back 3 seconds after the one that was
	// logged, so 7 seconds of the interval were left.
	if want := 7 * time.Second; active[0].d != want {
		t.Errorf("timer = %v, want %v (the rest of the interval)", active[0].d, want)
	}
	checkLines(t, stderr, "message 1")

	now = time.Unix(1010, 0)
	active[0].f()
	checkLines(t, stderr, "message 1", "message 4 (2 similar messages suppressed)")

	// The flushed line starts a new interval and resets the count.
	now = now.Add(4 * time.Second)
	r.Warnf(l, "message %d", 5)
	checkLines(t, stderr, "message 1", "message 4 (2 similar messages suppressed)")
	if n := len(timers.active()); n != 1 {
		t.Fatalf("%d timers, want one for the new interval", n)
	}
	now = now.Add(6 * time.Second)
	timers.active()[0].f()
	checkLines(t, stderr, "message 1", "message 4 (2 similar messages suppressed)", "message 5")
	if n := len(timers.active()); n != 0 {
		t.Errorf("%d timers left after the flush", n)
	}
}

func TestRateLimiterFlushesOneHeldMessageWithoutCount(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo})
	now := time.Unix(1000, 0)
	r, timers := newTestLimiter(&now)

	r.Warnf(l, "first")
	now = now.Add(time.Second)
	r.Warnf(l, "second")
	now = time.Unix(1010, 0)
	timers.active()[0].f()
	checkLines(t, stderr, "first", "second")
}

func TestRateLimiterMessageBeforeTheTimerCountsTheHeldOnes(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo})
	now := time.Unix(1000, 0)
	r, timers := newTestLimiter(&now)

	r.Warnf(l, "message %d", 1)
	now = now.Add(time.Second)
	r.Warnf(l, "message %d", 2)
	now = now.Add(time.Second)
	r.Warnf(l, "message %d", 3)
	pending := timers.active()
	now = time.Unix(1010, 0)
	// A message arrives after the interval, and the timer has not run yet.
	r.Warnf(l, "message %d", 4)
	checkLines(t, stderr, "message 1", "message 4 (2 similar messages suppressed)")
	if n := len(timers.active()); n != 0 {
		t.Errorf("%d timers left after the message was logged", n)
	}
	// A timer that was stopped too late finds nothing to do.
	pending[0].f()
	checkLines(t, stderr, "message 1", "message 4 (2 similar messages suppressed)")
}

func TestRateLimiterNeverFlushesWithoutHeldMessages(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo})
	now := time.Unix(1000, 0)
	r, timers := newTestLimiter(&now)

	r.Warnf(l, "only")
	now = now.Add(20 * time.Second)
	r.Warnf(l, "later")
	if n := len(timers.timers); n != 0 {
		t.Errorf("%d timers started without held messages", n)
	}
	checkLines(t, stderr, "only", "later")
}

func TestRateLimiterRealTimerFlushes(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo})
	r := NewRateLimiter(20 * time.Millisecond)
	r.Warnf(l, "message %d", 1)
	r.Warnf(l, "message %d", 2)
	deadline := time.Now().Add(5 * time.Second)
	for len(logLines(t, stderr)) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("the held message was never logged:\n%s", stderr)
		}
		time.Sleep(5 * time.Millisecond)
	}
	checkLines(t, stderr, "message 1", "message 2")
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

func TestCloseFlushesAHeldMessage(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo})
	now := time.Unix(1000, 0)
	r, timers := newTestLimiter(&now)

	r.Warnf(l, "message %d", 1)
	now = now.Add(time.Second)
	r.Warnf(l, "message %d", 2)
	now = now.Add(time.Second)
	r.Warnf(l, "message %d", 3)
	checkLines(t, stderr, "message 1")

	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	checkLines(t, stderr, "message 1", "message 3 (1 similar message suppressed)")
	if n := len(timers.active()); n != 0 {
		t.Errorf("%d timers still active after Close", n)
	}
	// Nothing is left to log, and a late timer does nothing.
	timers.timers[0].f()
	checkLines(t, stderr, "message 1", "message 3 (1 similar message suppressed)")
}

func TestCloseWritesNothingWhenNothingIsHeld(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo})
	now := time.Unix(1000, 0)
	r, timers := newTestLimiter(&now)

	r.Warnf(l, "message %d", 1)
	now = now.Add(time.Second)
	r.Warnf(l, "message %d", 2)
	now = time.Unix(1010, 0)
	timers.active()[0].f()
	checkLines(t, stderr, "message 1", "message 2")

	l.Close()
	checkLines(t, stderr, "message 1", "message 2")
}
