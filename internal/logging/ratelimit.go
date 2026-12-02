package logging

import (
	"sync"
	"time"
)

// RateLimiter lets a repetitive message through at most once per interval, and
// counts the ones it holds back so that the next message can say how many.
// A flood of failed logins then costs one log line per interval. The zero value
// is not usable; see NewRateLimiter.
type RateLimiter struct {
	interval time.Duration
	now      func() time.Time

	mu         sync.Mutex
	last       time.Time
	logged     bool
	suppressed int
}

// NewRateLimiter returns a limiter that allows one message per interval.
func NewRateLimiter(interval time.Duration) *RateLimiter {
	return &RateLimiter{interval: interval, now: time.Now}
}

// SetClock replaces the clock of the limiter. Tests use it.
func (r *RateLimiter) SetClock(now func() time.Time) {
	r.mu.Lock()
	r.now = now
	r.mu.Unlock()
}

// Allow reports whether a message may be logged now. If it may, suppressed is
// the number of messages held back since the previous one.
func (r *RateLimiter) Allow() (suppressed int, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if r.logged && now.Sub(r.last) < r.interval {
		r.suppressed++
		return 0, false
	}
	r.logged, r.last = true, now
	suppressed, r.suppressed = r.suppressed, 0
	return suppressed, true
}

// Warnf logs a warning through log if the limiter allows it. When messages
// were held back, the line ends with how many.
func (r *RateLimiter) Warnf(log *Logger, format string, args ...any) {
	suppressed, ok := r.Allow()
	if !ok {
		return
	}
	if suppressed == 0 {
		log.Warnf(format, args...)
		return
	}
	log.Warnf(format+" (%d similar %s suppressed)", append(args, suppressed, plural(suppressed))...)
}

func plural(n int) string {
	if n == 1 {
		return "message"
	}
	return "messages"
}
