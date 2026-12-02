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
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-idle:
	case <-timer.C:
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}
