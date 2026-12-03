package listen

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"http-proxy/internal/advanced"
	"http-proxy/internal/logging"
)

// Limits caps the connections of a group. A limit that is zero does not apply.
type Limits struct {
	// MaxConnections is how many connections of the group may be open,
	// including the ones that a handler hijacked.
	MaxConnections int
	// MaxPendingPerAddress is how many connections from one client address, an
	// IPv6 one being its /64 prefix, may be waiting for their first accepted
	// request, see MarkAccepted.
	MaxPendingPerAddress int
	// PendingBuffer is how many bytes are read from a connection before its
	// first accepted request. Reading then waits until the connection is
	// accepted or closed. It does not apply to a group with a
	// PendingReadLimit.
	PendingBuffer int
}

// LimitsOf returns the limits that the listener settings set.
func LimitsOf(cfg advanced.ListenersConfig) Limits {
	return Limits{MaxConnections: cfg.MaxConnections, MaxPendingPerAddress: cfg.MaxPendingPerAddress, PendingBuffer: cfg.PendingBuffer << 10}
}

// connCounter counts the connections of a group, across its listeners, and
// refuses the ones over the limits. The counts are kept whatever the limits
// are, so that they are right when a reload changes the limits. A nil counter
// admits everything.
type connCounter struct {
	mu     sync.Mutex
	limits Limits
	open   int
	// pending has the number of pending connections of each client address
	// that has any, so it is never larger than the number of open ones.
	pending map[netip.Prefix]int
}

func (c *connCounter) setLimits(limits Limits) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.limits = limits
}

// pendingBuffer returns the PendingBuffer of the limits.
func (c *connCounter) pendingBuffer() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.limits.PendingBuffer
}

// admit counts a new, pending connection from client. If a limit refuses the
// connection, it is not counted, and admit returns the event that says why.
func (c *connCounter) admit(client netip.Prefix) (refusal *logging.Event) {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if limit := c.limits.MaxConnections; limit > 0 && c.open >= limit {
		return logging.NewEvent(logging.KindMaxConnections, strconv.Itoa(limit),
			fmt.Sprintf("closed: over the limit of %d open connections (%s.listeners.max_connections)", limit, advanced.Field))
	}
	if limit := c.limits.MaxPendingPerAddress; limit > 0 && c.pending[client] >= limit {
		return logging.NewEvent(logging.KindMaxPending, strconv.Itoa(limit),
			fmt.Sprintf("closed: over the limit of %d pending connections from one address (%s.listeners.max_pending_per_address)", limit, advanced.Field))
	}
	if c.pending == nil {
		c.pending = map[netip.Prefix]int{}
	}
	c.open++
	c.pending[client]++
	return nil
}

// endPending records that a connection from client is no longer pending,
// because it was accepted or is closing. It is called once for each admitted
// connection.
func (c *connCounter) endPending(client netip.Prefix) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending[client]--; c.pending[client] <= 0 {
		delete(c.pending, client)
	}
}

// release records that an admitted connection was closed. It is called once
// for each, after endPending.
func (c *connCounter) release() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.open--
}

// clientOf returns what the limits tell clients apart by. Connections whose
// address is unknown share the zero value.
func clientOf(conn net.Conn) netip.Prefix {
	if addr := conn.RemoteAddr(); addr != nil {
		return logging.ClientPrefix(addr.String())
	}
	return netip.Prefix{}
}

// SetLimits changes the limits for the connections accepted from now on.
// Connections that are open stay open, also when there are more than the new
// limits allow.
func (g *Group) SetLimits(limits Limits) {
	g.conLimits.setLimits(limits)
}

func (g *Group) logRefused(conn net.Conn, refusal *logging.Event) {
	var client string
	if addr := conn.RemoteAddr(); addr != nil {
		client = addr.String()
	}
	g.log.Access(logging.AccessRecord{Client: client, Route: g.opts.Route, Err: refusal})
}
