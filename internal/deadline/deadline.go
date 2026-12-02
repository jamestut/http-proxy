// Package deadline carries the time by which a request has to reach its
// destination from one dial to the next, so that advanced.targets.connect_timeout
// limits the whole connection and not each step of it.
//
// It is not a context deadline. A context deadline would also end a tunnel
// that is opened with that context, which has to live as long as the request.
package deadline

import (
	"context"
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
