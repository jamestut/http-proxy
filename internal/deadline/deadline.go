// Package deadline carries the time by which a request has to reach its
// destination from one dial to the next, so that advanced.targets.connect_timeout
// limits the whole connection and not each step of it.
//
// It is not a context deadline. A context deadline would also end a tunnel
// that is opened with that context, which has to live as long as the request.
package deadline

import (
	"context"
	"sync/atomic"
	"time"
)

type key struct{}

// With returns a context that carries t as the time by which the connection
// must be made. It keeps an earlier time that ctx already carries.
func With(ctx context.Context, t time.Time) context.Context {
	if earlier, ok := ctx.Value(key{}).(time.Time); ok && earlier.Before(t) {
		return ctx
	}
	return context.WithValue(ctx, key{}, t)
}

// Of returns the time by which a dial that starts now and has limit to make
// the connection must finish: the end of its own limit, or the time that ctx
// carries if that is earlier.
func Of(ctx context.Context, limit time.Duration) time.Time {
	own := time.Now().Add(limit)
	if carried, ok := ctx.Value(key{}).(time.Time); ok && carried.Before(own) {
		return carried
	}
	return own
}

// Timer cancels an operation when its time is up, and tells afterwards
// whether it did. Checking the context is not enough to tell a timeout from
// a client that left, and a timer that fires as the operation succeeds must
// still make it fail, or the caller gets a result whose context is dead.
type Timer struct {
	t     *time.Timer
	fired atomic.Bool
}

// Start calls cancel at t. If t has passed already it returns
// context.DeadlineExceeded without starting anything, so the operation is not
// begun at all.
func Start(t time.Time, cancel func()) (*Timer, error) {
	d := time.Until(t)
	if d <= 0 {
		return nil, context.DeadlineExceeded
	}
	w := new(Timer)
	w.t = time.AfterFunc(d, func() {
		w.fired.Store(true)
		cancel()
	})
	return w, nil
}

// Stop ends the timer and reports whether it fired, even if its callback is
// still running. Call it once, as soon as the operation has returned.
func (w *Timer) Stop() (fired bool) {
	return !w.t.Stop() || w.fired.Load()
}
