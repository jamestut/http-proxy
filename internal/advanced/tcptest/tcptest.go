// Package tcptest reads back the TCP socket options of a connection, so that
// tests can check that the settings of the "tcp" group reached the socket.
package tcptest

import (
	"errors"
	"net"
	"time"
)

// ErrUnsupported is returned by Read on an OS whose socket options it cannot
// read.
var ErrUnsupported = errors.New("reading TCP socket options is not supported on this OS")

// Options are the socket options of a TCP connection.
type Options struct {
	// KeepAlive is set if TCP keepalive is on.
	KeepAlive bool
	// KeepAliveIdle, KeepAliveInterval and KeepAliveCount are the keepalive
	// probe settings.
	KeepAliveIdle, KeepAliveInterval time.Duration
	KeepAliveCount                   int
	// Retransmit is the retransmit timeout, zero if the option is not set.
	Retransmit time.Duration
}

// Read returns the socket options of conn, which must be a *net.TCPConn.
func Read(conn net.Conn) (Options, error) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return Options{}, errors.New("not a TCP connection")
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return Options{}, err
	}
	var o Options
	var rerr error
	if err := rc.Control(func(fd uintptr) { o, rerr = read(int(fd)) }); err != nil {
		return Options{}, err
	}
	return o, rerr
}
