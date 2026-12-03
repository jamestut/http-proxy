package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// holdConn is a connection to a destination that takes everything and never
// answers, until it is closed.
type holdConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func newHoldConn() *holdConn { return &holdConn{closed: make(chan struct{})} }

func (c *holdConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, io.EOF
}
func (c *holdConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *holdConn) Close() error                { c.once.Do(func() { close(c.closed) }); return nil }
func (c *holdConn) LocalAddr() net.Addr         { return tunnelAddr("local") }
func (c *holdConn) RemoteAddr() net.Addr        { return tunnelAddr("remote") }

func (c *holdConn) SetDeadline(time.Time) error      { return nil }
func (c *holdConn) SetReadDeadline(time.Time) error  { return nil }
func (c *holdConn) SetWriteDeadline(time.Time) error { return nil }

// bodyErrorServers returns, for the proxy and for the reverse proxy, which use
// the same handler, a server that takes HTTP/1.1, HTTP/2 without TLS, and
// HTTP/2 over TLS, with its address and the destination of the requests, and
// the buffer of its access log.
func bodyErrorServers(t *testing.T, reverse bool) (plain, secure *httptest.Server, destination string, out *logBuffer) {
	t.Helper()
	log, out := accessLogger(t, true)
	var handler http.Handler
	var current atomic.Pointer[Config]
	if reverse {
		cfg, err := ParseConfig([]byte(`{"upstreams":{"a":{"auth":{"type":"basic","username":"alice","password":"secret"}}},"defaults":{"ip":"a"}}`), "config.json", Reverse)
		if err != nil {
			t.Fatal(err)
		}
		current.Store(cfg)
		handler = NewReverseProxyHandler(&current, func(context.Context, string, string) (net.Conn, error) { return newHoldConn(), nil }, log)
		destination = "192.0.2.1"
	} else {
		current.Store(&Config{})
		handler = NewProxyHandler(&current, log)
		destination = holdingOrigin(t, "")
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	plain = httptest.NewUnstartedServer(handler)
	plain.Config.Protocols = protocols
	plain.Start()
	t.Cleanup(plain.Close)
	secure = httptest.NewUnstartedServer(handler)
	secure.EnableHTTP2 = true
	secure.StartTLS()
	t.Cleanup(secure.Close)
	return plain, secure, destination, out
}

// h2Post sends a POST with a body and then trailers with a name that is not
// valid, as an HTTP/2 client, and returns without waiting for the reply.
func h2Post(t *testing.T, conn net.Conn, authority string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(conn, conn)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	encode := func(fields ...hpack.HeaderField) []byte {
		var block bytes.Buffer
		enc := hpack.NewEncoder(&block)
		for _, f := range fields {
			if err := enc.WriteField(f); err != nil {
				t.Fatal(err)
			}
		}
		return block.Bytes()
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, BlockFragment: encode(
		hpack.HeaderField{Name: ":method", Value: "POST"}, hpack.HeaderField{Name: ":scheme", Value: "http"},
		hpack.HeaderField{Name: ":authority", Value: authority}, hpack.HeaderField{Name: ":path", Value: "/"},
		hpack.HeaderField{Name: "trailer", Value: "bad secret"},
	)}); err != nil {
		t.Fatal(err)
	}
	if err := fr.WriteData(1, false, []byte("abc")); err != nil {
		t.Fatal(err)
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndStream: true, EndHeaders: true, BlockFragment: encode(
		hpack.HeaderField{Name: "bad secret", Value: "SECRETBYTES"},
	)}); err != nil {
		t.Fatal(err)
	}
	// Read the replies, so that the server is not held up by what it sent.
	go io.Copy(io.Discard, conn)
}

// The body of a request is the client's, and the errors of reading it quote
// what the client sent, such as a trailer without a colon or a header name that
// is not valid. They are not in the access log, but errors that carry no such
// text are.
func TestRequestBodyErrorsHaveNothingTheClientSent(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		name := map[bool]string{false: "proxy", true: "reverse proxy"}[reverse]
		t.Run(name+"/HTTP/1.1 trailer", func(t *testing.T) {
			plain, _, destination, out := bodyErrorServers(t, reverse)
			target := destination
			if reverse {
				target += ":80"
			}
			request := "POST http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nSECRETBYTES no colon\r\n\r\n"
			conn, err := net.Dial("tcp", plain.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			io.WriteString(conn, request)
			out.waitFor(t, ` 502 sent=\d+ received=\d+ duration=\S+ route=\S+ error="[^"]*malformed[^"]*"`)
			if strings.Contains(out.String(), "SECRETBYTES") {
				t.Errorf("the log has what the client sent:\n%s", out)
			}
		})
		t.Run(name+"/HTTP/1.1 chunk length", func(t *testing.T) {
			plain, _, destination, out := bodyErrorServers(t, reverse)
			target := destination
			if reverse {
				target += ":80"
			}
			conn, err := net.Dial("tcp", plain.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			io.WriteString(conn, "POST http://"+target+"/ HTTP/1.1\r\nHost: "+target+"\r\nTransfer-Encoding: chunked\r\n\r\nZ\r\n")
			// A message with nothing in it that a client sent keeps its words.
			out.waitFor(t, ` 502 sent=\d+ received=\d+ duration=\S+ route=\S+ error="[^"]*invalid byte in chunk length"`)
		})
		for _, secure := range []bool{false, true} {
			proto := map[bool]string{false: "HTTP/2 trailer", true: "HTTP/2 over TLS trailer"}[secure]
			t.Run(name+"/"+proto, func(t *testing.T) {
				plain, tlsServer, destination, out := bodyErrorServers(t, reverse)
				authority := destination
				if reverse {
					authority += ":80"
				}
				var conn net.Conn
				var err error
				if secure {
					conn, err = tls.Dial("tcp", tlsServer.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}) // The test server has a self-signed certificate.
				} else {
					conn, err = net.Dial("tcp", plain.Listener.Addr().String())
				}
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				h2Post(t, conn, authority)
				out.waitFor(t, ` 502 sent=\d+ received=\d+ duration=\S+ route=\S+ error="[^"]+"`)
				if strings.Contains(out.String(), "SECRETBYTES") || strings.Contains(out.String(), "bad secret") {
					t.Errorf("the log has what the client sent:\n%s", out)
				}
			})
		}
	}
}
