package listentest

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// defaultWindow is the HTTP/2 window that a server has unless it announces
// another one.
const defaultWindow = 65535

// The sizes of what HTTP2Conn sends: the preface with empty settings and one
// PING frame to open the connection, and then PING frames.
const (
	pingSize = 9 + 8
	openSize = len(http2.ClientPreface) + 9 + pingSize
)

// HTTP2Conn is a connection to an HTTP/2 server on which no request is made,
// so that it stays without an accepted request.
type HTTP2Conn struct {
	// StreamWindow and ConnectionWindow are the receive windows, in bytes,
	// that the server announced.
	StreamWindow, ConnectionWindow int
	conn                           net.Conn
	framer                         *http2.Framer
}

// DialHTTP2 connects to address, over TLS with ALPN "h2" if useTLS and with
// prior knowledge if not, and returns once the server has announced its
// windows.
func DialHTTP2(t testing.TB, address string, useTLS bool) *HTTP2Conn {
	t.Helper()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	var conn net.Conn
	var err error
	if useTLS {
		var tc *tls.Conn
		tc, err = tls.DialWithDialer(dialer, "tcp", address, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
		if err == nil {
			if p := tc.ConnectionState().NegotiatedProtocol; p != "h2" {
				tc.Close()
				t.Fatalf("negotiated %q, not h2", p)
			}
			conn = tc
		}
	} else {
		conn, err = dialer.Dial("tcp", address)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	c := &HTTP2Conn{StreamWindow: defaultWindow, ConnectionWindow: defaultWindow, conn: conn, framer: http2.NewFramer(nil, conn)}

	var opening bytes.Buffer
	opening.WriteString(http2.ClientPreface)
	w := http2.NewFramer(&opening, nil)
	if err := errors.Join(w.WriteSettings(), w.WritePing(false, [8]byte{})); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(opening.Bytes()); err != nil {
		t.Fatal(err)
	}
	// The reply to the PING comes after the settings of the server and the
	// update of its connection window.
	settings := false
	for {
		frame, err := c.framer.ReadFrame()
		if err != nil {
			t.Fatalf("reading the opening frames of the server: %v", err)
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if f.IsAck() {
				continue
			}
			settings = true
			if v, ok := f.Value(http2.SettingInitialWindowSize); ok {
				c.StreamWindow = int(v)
			}
		case *http2.WindowUpdateFrame:
			if f.StreamID == 0 {
				c.ConnectionWindow += int(f.Increment)
			}
		case *http2.GoAwayFrame:
			t.Fatalf("the server sent GOAWAY: %v", f.ErrCode)
		case *http2.PingFrame:
			if f.IsAck() {
				if !settings {
					t.Fatal("the server sent no settings")
				}
				_ = conn.SetDeadline(time.Time{})
				return c
			}
		}
	}
}

// PingsWithin returns how many of the frames that PingsAnswered sends a server
// can answer if it reads no more than limit bytes of an h2c connection.
func PingsWithin(limit int) int {
	return (limit - openSize) / pingSize
}

// PingsAnswered sends n PING frames and returns how many of them the server
// answers before it stays quiet for a second. It can be called once.
func (c *HTTP2Conn) PingsAnswered(t testing.TB, n int) int {
	t.Helper()
	var pings bytes.Buffer
	w := http2.NewFramer(&pings, nil)
	for range n {
		if err := w.WritePing(false, [8]byte{}); err != nil {
			t.Fatal(err)
		}
	}
	// A server that stops reading can leave the write waiting, until the
	// connection is closed.
	written := make(chan struct{})
	go func() {
		defer close(written)
		_, _ = io.Copy(c.conn, &pings)
	}()
	t.Cleanup(func() {
		c.conn.Close()
		<-written
	})
	answered := 0
	for answered < n {
		_ = c.conn.SetReadDeadline(time.Now().Add(time.Second))
		frame, err := c.framer.ReadFrame()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			t.Fatalf("after %d replies: %v", answered, err)
		}
		if f, ok := frame.(*http2.PingFrame); ok && f.IsAck() {
			answered++
		}
	}
	return answered
}
