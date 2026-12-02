package logging

import (
	"sync"
	"time"
)

// RateLimiter lets a repetitive message through at most once per interval, and
// counts the ones it holds back so that a line can say how many. A flood of
// failed logins then costs one log line per interval.
//
// When the interval ends and messages were held back, the limiter logs the
// most recent of them, with the count of the others. A message that arrives
// after the interval but before that happens is logged instead, with the
// count of all that were held back. Closing the logger flushes a message that
// is still held back. The zero value is not usable; see NewRateLimiter.
type RateLimiter struct {
	interval time.Duration
	now      func() time.Time
	// afterFunc calls f after d and returns a function that stops the call.
	// It is time.AfterFunc unless a test replaces it.
	afterFunc func(d time.Duration, f func()) (stop func())

	mu     sync.Mutex
	last   time.Time
	logged bool
	// held counts the messages that were held back since the last line, and
	// latest is the most recent of them.
	held   int
	latest *heldMessage
	// pending identifies the timer that will log latest. A timer that finds
	// that it is not the pending one has been replaced and does nothing.
	// holder is the logger whose Close flushes the message early.
	pending *struct{}
	stop    func()
	holder  *Logger
}

// heldMessage is a message that the limiter held back.
type heldMessage struct {
	log    *Logger
	format string
	args   []any
}

// NewRateLimiter returns a limiter that allows one message per interval.
func NewRateLimiter(interval time.Duration) *RateLimiter {
	return &RateLimiter{interval: interval, now: time.Now, afterFunc: afterFunc}
}

func afterFunc(d time.Duration, f func()) (stop func()) {
	t := time.AfterFunc(d, f)
	return func() { t.Stop() }
}

// SetClock replaces the clock of the limiter. Tests use it.
func (r *RateLimiter) SetClock(now func() time.Time) {
	r.mu.Lock()
	r.now = now
	r.mu.Unlock()
}

// SetAfterFunc replaces the timer that logs a held-back message when the
// interval ends. Tests use it.
func (r *RateLimiter) SetAfterFunc(afterFunc func(d time.Duration, f func()) (stop func())) {
	r.mu.Lock()
	r.afterFunc = afterFunc
	r.mu.Unlock()
}

// Warnf logs a warning through log if the limiter allows it, and otherwise
// holds it back. When messages were held back, the line ends with how many.
func (r *RateLimiter) Warnf(log *Logger, format string, args ...any) {
	r.mu.Lock()
	now := r.now()
	if r.logged && now.Sub(r.last) < r.interval {
		r.latest = &heldMessage{log: log, format: format, args: args}
		r.held++
		if r.pending == nil {
			token := new(struct{})
			r.pending, r.holder = token, log
			r.stop = r.afterFunc(r.last.Add(r.interval).Sub(now), func() { r.flush(token) })
			log.holdFor(r)
		}
		r.mu.Unlock()
		return
	}
	suppressed := r.takeLocked(now)
	r.mu.Unlock()
	warnf(log, format, args, suppressed)
}

// Flush logs the message that is held back, if there is one, without waiting
// for the end of the interval. Logger.Close calls it.
func (r *RateLimiter) Flush() {
	r.mu.Lock()
	token := r.pending
	r.mu.Unlock()
	if token != nil {
		r.flush(token)
	}
}

// flush logs the latest held-back message, if the timer of token is still the
// pending one.
func (r *RateLimiter) flush(token *struct{}) {
	r.mu.Lock()
	if r.pending != token {
		r.mu.Unlock()
		return
	}
	msg := r.latest
	// The message itself is not one of the similar ones.
	suppressed := r.held - 1
	r.takeLocked(r.now())
	r.mu.Unlock()
	warnf(msg.log, msg.format, msg.args, suppressed)
}

// takeLocked starts a new interval at now and returns how many messages were
// held back in the previous one, which it forgets together with the timer.
func (r *RateLimiter) takeLocked(now time.Time) int {
	if r.pending != nil {
		r.stop()
		r.holder.release(r)
		r.pending, r.stop, r.holder = nil, nil, nil
	}
	held := r.held
	r.logged, r.last = true, now
	r.held, r.latest = 0, nil
	return held
}

func warnf(log *Logger, format string, args []any, suppressed int) {
	if suppressed == 0 {
		log.Warnf(format, args...)
		return
	}
	log.Warnf(format+" (%d similar %s suppressed)", append(args[:len(args):len(args)], suppressed, plural(suppressed))...)
}

func plural(n int) string {
	if n == 1 {
		return "message"
	}
	return "messages"
}
