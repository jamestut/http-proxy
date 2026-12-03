package listen

import (
	"errors"
	"io"
	"net"
	"net/netip"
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
	l.conns[c] = struct{}{}
	if l.authTimeout != nil {
		if d := time.Duration(l.authTimeout.Load()); d > 0 {
			c.authTimer.Store(time.AfterFunc(d, func() {
				if l.beforeAuthTimeout != nil {
					l.beforeAuthTimeout(c)
				}
				// Only a connection that is still waiting times out. Being
				// accepted, closing, and timing out exclude each other.
				if !c.leavePending(connClosed) {
					return
				}
				if l.onAuthTimeout != nil {
					l.onAuthTimeout(c, d)
				}
				_ = c.Close()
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
		// Close stops the auth timer, so a reload that closes the connection
		// is not followed by a log line about the auth timeout.
		_ = c.Close()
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
	if !c.state.CompareAndSwap(connPending, state) {
		return false
	}
	c.owner.counter.endPending(c.client)
	return true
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

// Read reads from the connection, and closes it if it is pending and has sent
// more than the limit. The data of the read that goes over is dropped, so the
// server never holds more than the limit for such a connection.
func (c *trackedConn) Read(p []byte) (int, error) {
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
// against a limit.
func (c *trackedConn) readLimited() bool {
	return c.owner != nil && c.owner.pendingReadLimit > 0 && c.state.Load() == connPending
}

// readPreface reads from the connection, with the time limit for the HTTP/2
// preface while that is still to come.
func (c *trackedConn) readPreface(p []byte) (int, error) {
	if c.prefaceTimeout == 0 || c.prefaceDone.Load() {
		return c.Conn.Read(p)
	}
	if !c.prefaceArmed {
		c.prefaceArmed = true
		_ = c.Conn.SetReadDeadline(time.Now().Add(c.prefaceTimeout))
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		copied := copy(c.prefaceBuf[c.prefaceLen:], p[:n])
		c.prefaceLen += copied
		if (c.prefaceLen >= 14 && string(c.prefaceBuf[:14]) != h2Preface[:14]) || c.prefaceLen == len(c.prefaceBuf) {
			if c.prefaceDone.CompareAndSwap(false, true) {
				_ = c.Conn.SetReadDeadline(time.Time{})
			}
		}
	}
	if err != nil && c.prefaceDone.CompareAndSwap(false, true) {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			_ = c.Close()
		} else {
			_ = c.Conn.SetReadDeadline(time.Time{})
		}
	}
	return n, err
}

func (c *trackedConn) SetDeadline(t time.Time) error {
	c.prefaceDone.Store(true)
	return c.Conn.SetDeadline(t)
}

func (c *trackedConn) SetReadDeadline(t time.Time) error {
	c.prefaceDone.Store(true)
	return c.Conn.SetReadDeadline(t)
}

func (c *trackedConn) Close() error {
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
