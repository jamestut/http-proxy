package listen

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"http-proxy/internal/advanced"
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
	tcp *atomic.Pointer[advanced.TCPConfig]
	// onTCPError runs when the settings could not be applied to a
	// connection.
	onTCPError func(net.Conn, error)
	// onAuthTimeout runs when a connection is closed for not being accepted
	// in time.
	onAuthTimeout func(*trackedConn, time.Duration)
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

func (l *trackedListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if l.tcp != nil {
		if cfg := l.tcp.Load(); cfg != nil {
			if err := cfg.Apply(conn); err != nil && l.onTCPError != nil {
				l.onTCPError(conn, err)
			}
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		conn.Close()
		return nil, net.ErrClosed
	}
	c := &trackedConn{Conn: conn, owner: l, prefaceTimeout: l.prefaceTimeout}
	l.conns[c] = struct{}{}
	if l.authTimeout != nil {
		if d := time.Duration(l.authTimeout.Load()); d > 0 {
			c.authTimer.Store(time.AfterFunc(d, func() {
				if l.beforeAuthTimeout != nil {
					l.beforeAuthTimeout(c)
				}
				// Only a connection that is still waiting times out. Being
				// accepted, closing, and timing out exclude each other.
				if !c.state.CompareAndSwap(connPending, connClosed) {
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
	owner          *trackedListener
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

// accept stops the authentication timer for good. If the timer's callback has
// already started, accepting still wins as long as the callback has not
// closed the connection yet.
func (c *trackedConn) accept() {
	c.state.CompareAndSwap(connPending, connAccepted)
	c.stopAuthTimer()
}

func (c *trackedConn) stopAuthTimer() {
	if t := c.authTimer.Load(); t != nil {
		t.Stop()
	}
}

func (c *trackedConn) Read(p []byte) (int, error) {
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
		c.state.CompareAndSwap(connPending, connClosed)
		c.stopAuthTimer()
		c.owner.mu.Lock()
		delete(c.owner.conns, c)
		c.owner.mu.Unlock()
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
	if wt, ok := c.Conn.(io.WriterTo); ok {
		return wt.WriteTo(w)
	}
	return io.Copy(w, struct{ io.Reader }{c.Conn})
}
