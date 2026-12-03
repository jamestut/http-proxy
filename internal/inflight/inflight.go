// Package inflight counts things that are running, such as connections or
// requests, and lets a caller wait for them to end.
package inflight

import (
	"sync"
	"time"
)

// ShutdownLimit is how long a program takes at most to stop its connections
// and wait for the requests that were running on them. The connections and the
// requests share it.
const ShutdownLimit = 5 * time.Second

// AtShutdown is the event that a program passes to WaitIdle when it stops, as
// opposed to when a connection ended and the program keeps running.
const AtShutdown = "at shutdown"

// ShutdownEvent says AtShutdown. It is the event of a program that waits for
// its requests only when it stops.
func ShutdownEvent() string { return AtShutdown }

// Counter is the number of things that have begun and not ended. The zero
// value is ready to use.
type Counter struct {
	mu   sync.Mutex
	n    int
	idle chan struct{} // closed when n drops to zero, nil if nobody waits
}

// Begin counts one more thing.
func (c *Counter) Begin() {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
}

// End counts one thing less.
func (c *Counter) End() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n--
	if c.n == 0 && c.idle != nil {
		close(c.idle)
		c.idle = nil
	}
}

// Wait waits until nothing is running, or until deadline. It returns how many
// are still running. If the deadline has passed, it only counts.
func (c *Counter) Wait(deadline time.Time) int {
	var timer *time.Timer
	for {
		c.mu.Lock()
		if c.n == 0 {
			c.mu.Unlock()
			return 0
		}
		limit := time.Until(deadline)
		if limit <= 0 {
			defer c.mu.Unlock()
			return c.n
		}
		if c.idle == nil {
			c.idle = make(chan struct{})
		}
		idle := c.idle
		c.mu.Unlock()
		if timer == nil {
			timer = time.NewTimer(limit)
			defer timer.Stop()
		}
		select {
		case <-idle:
			// Something may have begun since the count dropped to zero, so
			// look at the count again.
		case <-timer.C:
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.n
		}
	}
}
