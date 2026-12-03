package listen

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"http-proxy/internal/logging"
)

// h2Preface is the 24-byte HTTP/2 client connection preface. net/http peeks
// the first 14 bytes and then all 24 bytes on unencrypted listeners with h2c
// enabled before arming ReadHeaderTimeout, so trackedConn enforces
// prefaceTimeout across those initial reads.
const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// trackedListener remembers the connections it accepted, so that they can be
// closed together with the listener. The connections are the raw ones, below
// TLS, and a hijacked connection stays one of them.
type trackedListener struct {
	net.Listener
	mu             sync.Mutex
	closed         bool
	prefaceTimeout time.Duration
	conns          map[*trackedConn]struct{}
	// authTimeout is the time a new connection has to make an accepted
	// request, shared by the listeners of a group and read on every accept so
	// that a reload applies to the next connection. Zero disables it.
	authTimeout *atomic.Int64
	// tcp holds the TCP settings of the connections, shared by the listeners
	// of a group and read on every accept so that a reload applies to the
	// next connection. It may be nil.
	tcp *atomic.Pointer[tcpState]
	// onTCPError runs when the settings could not be applied to a
	// connection.
	onTCPError func(*tcpState, error)
	// onAuthTimeout runs when a connection is closed for not being accepted
	// in time.
	onAuthTimeout func(*trackedConn, time.Duration)
	// counter counts the connections, shared by the listeners of a group, and
	// refuses the ones over its limits. It may be nil.
	counter *connCounter
	// onRefused runs when a connection is closed for being over a limit.
	onRefused func(net.Conn, *logging.Event)
	// pendingReadLimit is how many bytes may be read from a connection that
	// has made no accepted request. Zero means no limit. It does not change
	// once the listener serves.
	pendingReadLimit int
	// onPendingReadLimit runs when a connection is closed for being over
	// pendingReadLimit.
	onPendingReadLimit func(*trackedConn, int)
	// beforeAuthTimeout runs first in the auth timer's callback. Tests use
	// it to make the timer race with acceptance and closing.
	beforeAuthTimeout func(*trackedConn)
}

func newTrackedListener(ln net.Listener) *trackedListener {
	return &trackedListener{Listener: ln, conns: map[*trackedConn]struct{}{}}
}

func (l *trackedListener) setPrefaceTimeout(d time.Duration) {
	l.mu.Lock()
	l.prefaceTimeout = d
	l.mu.Unlock()
}

// Accept returns the next connection that is within the limits. It closes the
// others and goes on, because net/http would stop serving on an error.
func (l *trackedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		client := clientOf(conn)
		if refusal := l.counter.admit(client); refusal != nil {
			if l.onRefused != nil {
				l.onRefused(conn, refusal)
			}
			_ = conn.Close()
			continue
		}
		return l.track(conn, client)
	}
}

// track sets up a connection that was admitted.
func (l *trackedListener) track(conn net.Conn, client netip.Prefix) (net.Conn, error) {
	if l.tcp != nil {
		if st := l.tcp.Load(); st != nil {
			if err := st.cfg.Apply(conn); err != nil && l.onTCPError != nil {
				l.onTCPError(st, err)
			}
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		l.counter.endPending(client)
		l.counter.release()
		conn.Close()
		return nil, net.ErrClosed
	}
	c := &trackedConn{Conn: conn, owner: l, client: client, prefaceTimeout: l.prefaceTimeout}
	// A listener that closes a connection over a read limit never waits.
	if l.pendingReadLimit == 0 {
		c.pauseAt = l.counter.pendingBuffer()
	}
	l.conns[c] = struct{}{}
	if l.authTimeout != nil {
		if d := time.Duration(l.authTimeout.Load()); d > 0 {
			c.authTimer.Store(time.AfterFunc(d, func() {
				if l.beforeAuthTimeout != nil {
					l.beforeAuthTimeout(c)
				}
				// Only a connection that is still waiting times out, not one
				// that was accepted, closed, or left to drain.
				if !c.expire() {
					return
				}
				if l.onAuthTimeout != nil {
					l.onAuthTimeout(c, d)
				}
				_ = c.closeNow()
			}))
		}
	}
	return c, nil
}

// Close closes the listener and leaves the accepted connections open.
func (l *trackedListener) Close() error {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	return l.Listener.Close()
}

// closeAll closes the listener and every connection it accepted, and returns
// the number of connections.
func (l *trackedListener) closeAll() int {
	l.mu.Lock()
	l.closed = true
	conns := l.conns
	l.conns = map[*trackedConn]struct{}{}
	l.mu.Unlock()
	_ = l.Close()
	for c := range conns {
		// Closing stops the auth timer, so a reload that closes the connection
		// is not followed by a log line about the auth timeout.
		_ = c.closeNow()
	}
	return len(conns)
}

type trackedConn struct {
	net.Conn
	owner *trackedListener
	// client is what the limits count the connection under.
	client         netip.Prefix
	once           sync.Once
	prefaceTimeout time.Duration
	prefaceBuf     [len(h2Preface)]byte
	prefaceLen     int
	prefaceArmed   bool
	prefaceDone    atomic.Bool
	// authTimer closes the connection if it is not accepted in time. It is
	// nil if there is no such limit, and stopped once the connection is
	// accepted.
	authTimer atomic.Pointer[time.Timer]
	// pendingRead counts the bytes read while the connection was pending, if
	// they are limited.
	pendingRead atomic.Int64
	// pauseAt is how many bytes are read while the connection is pending
	// before reading waits for it to leave that state. Zero means reading
	// never waits. It does not change once the connection is tracked.
	pauseAt int
	// mu guards the fields below, which a waiting read and the closing of the
	// connection use, and the moves of state away from connPending. It is held
	// while a read deadline is set on the underlying connection, so that none
	// replaces the one of a drain.
	mu sync.Mutex
	// changed is closed, and set to nil, when a waiting read must look again.
	// It is nil while no read waits.
	changed      chan struct{}
	readDeadline time.Time
	// draining is set once Close has left the connection to drain.
	draining bool
	// state is connPending until the connection is accepted or closed, and
	// then never changes. The auth timer closes the connection only if it is
	// the one that moves it from connPending to connClosed.
	state atomic.Int32
}

const (
	// connPending is a connection that is waiting to be accepted.
	connPending int32 = iota
	// connAccepted is a connection that made an accepted request.
	connAccepted
	// connClosed is a connection that was closed before it was accepted.
	connClosed
)

// leavePending moves a pending connection to state, and reports whether it was
// pending. Only the call that moves it ends its count as pending.
func (c *trackedConn) leavePending(state int32) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.leavePendingLocked(state)
}

func (c *trackedConn) leavePendingLocked(state int32) bool {
	if !c.state.CompareAndSwap(connPending, state) {
		return false
	}
	c.owner.counter.endPending(c.client)
	c.wakeReadLocked()
	return true
}

// expire moves a pending connection that is not draining to connClosed, for the
// auth timer, and reports whether it did.
func (c *trackedConn) expire() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.draining && c.leavePendingLocked(connClosed)
}

// accept stops the authentication timer for good. If the timer's callback has
// already started, accepting still wins as long as the callback has not
// closed the connection yet.
func (c *trackedConn) accept() {
	c.leavePending(connAccepted)
	c.stopAuthTimer()
}

func (c *trackedConn) stopAuthTimer() {
	if t := c.authTimer.Load(); t != nil {
		t.Stop()
	}
}

// errPendingReadLimit is the error of the read that took a pending connection
// over its limit.
var errPendingReadLimit = errors.New("too much data without an accepted request")

// Read reads from the connection. While the connection is pending, it reads no
// more than pauseAt bytes in total and then waits, which leaves the rest with
// the sender. It also closes a pending connection that has sent more than the
// read limit of its listener. The data of the read that goes over is dropped,
// so the server never holds more than the limit for such a connection.
func (c *trackedConn) Read(p []byte) (int, error) {
	if c.pauseAt > 0 {
		return c.readPausing(p)
	}
	n, err := c.readPreface(p)
	if n > 0 && c.readLimited() {
		limit := c.owner.pendingReadLimit
		// leavePending fails if the connection was accepted or closed since.
		if c.pendingRead.Add(int64(n)) > int64(limit) && c.leavePending(connClosed) {
			if c.owner.onPendingReadLimit != nil {
				c.owner.onPendingReadLimit(c, limit)
			}
			_ = c.Close()
			return 0, errPendingReadLimit
		}
	}
	return n, err
}

// readLimited reports whether what is read from the connection now counts
// against a limit or the pause.
func (c *trackedConn) readLimited() bool {
	return c.owner != nil && (c.owner.pendingReadLimit > 0 || c.pauseAt > 0) && c.state.Load() == connPending
}

// readPausing is Read for a connection with a pauseAt.
func (c *trackedConn) readPausing(p []byte) (int, error) {
	room, err := c.waitForRoom()
	if err != nil {
		return 0, err
	}
	if room > 0 && len(p) > room {
		p = p[:room]
	}
	n, err := c.readPreface(p)
	if room > 0 {
		c.pendingRead.Add(int64(n))
	}
	return n, err
}

// waitForRoom returns how many bytes may be read, or zero if there is no bound.
// While a pending connection has none left, it waits until the connection is
// accepted, which lifts the bound, or is closing, or the read deadline passes.
func (c *trackedConn) waitForRoom() (int, error) {
	for {
		c.mu.Lock()
		if c.draining {
			c.mu.Unlock()
			return 0, c.readError(net.ErrClosed)
		}
		state := c.state.Load()
		if state == connAccepted {
			c.mu.Unlock()
			return 0, nil
		}
		if room := c.pauseAt - int(c.pendingRead.Load()); room > 0 {
			c.mu.Unlock()
			return room, nil
		}
		if state == connClosed {
			c.mu.Unlock()
			return 0, c.readError(net.ErrClosed)
		}
		var expired <-chan time.Time
		var timer *time.Timer
		if !c.readDeadline.IsZero() {
			left := time.Until(c.readDeadline)
			if left <= 0 {
				c.mu.Unlock()
				return 0, c.readError(os.ErrDeadlineExceeded)
			}
			timer = time.NewTimer(left)
			expired = timer.C
		}
		if c.changed == nil {
			c.changed = make(chan struct{})
		}
		changed := c.changed
		c.mu.Unlock()
		select {
		case <-changed:
		case <-expired:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// readError is the error of a read that waitForRoom ends, in the shape of the
// errors of the underlying connection.
func (c *trackedConn) readError(err error) error {
	return &net.OpError{Op: "read", Net: "tcp", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: err}
}

// wakeReadLocked makes a waiting read look again, with mu held.
func (c *trackedConn) wakeReadLocked() {
	if c.changed != nil {
		close(c.changed)
		c.changed = nil
	}
}

// setDeadline records the read deadline for a waiting read, and sets it with
// set on the underlying connection. It fails if the connection is draining,
// which has a deadline of its own.
func (c *trackedConn) setDeadline(t time.Time, set func(time.Time) error) error {
	c.prefaceDone.Store(true)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.draining {
		return net.ErrClosed
	}
	c.readDeadline = t
	c.wakeReadLocked()
	return set(t)
}

// readPreface reads from the connection, with the time limit for the HTTP/2
// preface while that is still to come.
func (c *trackedConn) readPreface(p []byte) (int, error) {
	if c.prefaceTimeout == 0 || c.prefaceDone.Load() {
		return c.Conn.Read(p)
	}
	if !c.prefaceArmed {
		c.prefaceArmed = true
		c.setPrefaceDeadline(time.Now().Add(c.prefaceTimeout))
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		copied := copy(c.prefaceBuf[c.prefaceLen:], p[:n])
		c.prefaceLen += copied
		if (c.prefaceLen >= 14 && string(c.prefaceBuf[:14]) != h2Preface[:14]) || c.prefaceLen == len(c.prefaceBuf) {
			if c.prefaceDone.CompareAndSwap(false, true) {
				c.setPrefaceDeadline(time.Time{})
			}
		}
	}
	if err != nil && c.prefaceDone.CompareAndSwap(false, true) {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			_ = c.Close()
		} else {
			c.setPrefaceDeadline(time.Time{})
		}
	}
	return n, err
}

// setPrefaceDeadline sets the read deadline of the HTTP/2 preface on the
// underlying connection, unless the connection is draining.
func (c *trackedConn) setPrefaceDeadline(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.draining {
		_ = c.Conn.SetReadDeadline(t)
	}
}

func (c *trackedConn) SetDeadline(t time.Time) error {
	return c.setDeadline(t, c.Conn.SetDeadline)
}

func (c *trackedConn) SetReadDeadline(t time.Time) error {
	return c.setDeadline(t, c.Conn.SetReadDeadline)
}

// Close closes the connection. A pending connection with a pauseAt that has
// sent something is drained first, in the background: closing a socket with
// unread data resets the connection, and the peer could lose the reply that
// says why it was rejected. It stays counted until it is closed.
func (c *trackedConn) Close() error {
	c.mu.Lock()
	if c.draining {
		c.mu.Unlock()
		return nil
	}
	cw, canDrain := c.Conn.(interface{ CloseWrite() error })
	if !canDrain || c.pauseAt == 0 || c.state.Load() != connPending || c.pendingRead.Load() == 0 {
		c.mu.Unlock()
		return c.closeNow()
	}
	c.draining = true
	c.wakeReadLocked()
	c.mu.Unlock()
	c.stopAuthTimer()
	// An error does not stop the drain: some systems report one when the write
	// side is closed already, and on a broken connection the drain ends at
	// once.
	_ = cw.CloseWrite()
	go c.drain()
	return nil
}

// drain discards what the peer still sends, until it closes its side or for
// drainGrace, and closes the connection. closeNow ends it early.
func (c *trackedConn) drain() {
	if err := c.Conn.SetReadDeadline(time.Now().Add(drainGrace)); err == nil {
		// The error is the end of the drain: the connection is closed anyway.
		_, _ = io.Copy(io.Discard, struct{ io.Reader }{c.Conn})
	}
	_ = c.closeNow()
}

// closeNow closes the connection without draining it.
func (c *trackedConn) closeNow() error {
	c.once.Do(func() {
		c.leavePending(connClosed)
		c.stopAuthTimer()
		c.owner.mu.Lock()
		delete(c.owner.conns, c)
		c.owner.mu.Unlock()
		c.owner.counter.release()
	})
	return c.Conn.Close()
}

// CloseWrite keeps the half-close of the underlying connection available to
// code that relays tunnels.
func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// ReadFrom and WriteTo keep the underlying connection's fast paths, such as
// splice on Linux, available to io.Copy.
func (c *trackedConn) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(struct{ io.Writer }{c.Conn}, r)
}

func (c *trackedConn) WriteTo(w io.Writer) (int64, error) {
	// A limited connection is copied through Read, which counts the bytes.
	if c.readLimited() {
		return io.Copy(w, struct{ io.Reader }{c})
	}
	if wt, ok := c.Conn.(io.WriterTo); ok {
		return wt.WriteTo(w)
	}
	return io.Copy(w, struct{ io.Reader }{c.Conn})
}
