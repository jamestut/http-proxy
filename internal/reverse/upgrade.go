package reverse

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/net/http/httpguts"

	"http-proxy/internal/peerhttp"
)

// An agent registers with an HTTP/1.1 request that upgrades its connection:
// a POST to registerPath with the upgrade token linkProtocol and the
// credentials of the agent. After the reply 101, the connection carries the
// link: HTTP/2 without TLS of its own, with the reverse proxy as the client.
const (
	registerPath = "/_reverse/register"
	linkProtocol = "reverse-agent-h2"
)

// IsAgentRequest reports whether r is the registration of an agent, for a
// listener that clients of the proxy use too. A client's request never is: the
// target of a proxy request is an absolute URL or, for CONNECT, a host and
// port.
func IsAgentRequest(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Scheme == "" && r.URL.Host == "" && r.URL.Path == registerPath &&
		httpguts.HeaderValuesContainsToken(r.Header["Upgrade"], linkProtocol)
}

// canUpgrade reports whether r is a registration whose connection can become
// a link.
func canUpgrade(r *http.Request) bool {
	return IsAgentRequest(r) && r.ProtoMajor == 1 && r.ProtoMinor >= 1 &&
		httpguts.HeaderValuesContainsToken(r.Header["Connection"], "Upgrade")
}

// acceptUpgrade is the reply to a registration. What follows it is the link.
const acceptUpgrade = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + linkProtocol + "\r\n\r\n"

// register asks the reverse proxy at the other end of c to make the connection
// a link, and returns the status of its reply. The connection is a link only if
// that is 101. It closes c if ctx ends first, and then returns the error of
// ctx. The errors have nothing that the reverse proxy sent.
func register(ctx context.Context, c *linkConn, host, username, password string) (status int, err error) {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer func() {
		if !stop() {
			status, err = 0, ctx.Err()
		}
	}()
	req := &http.Request{Method: http.MethodPost, URL: &url.URL{Path: registerPath}, Host: host, Header: http.Header{
		"Connection": {"Upgrade"},
		"Upgrade":    {linkProtocol},
	}}
	req.SetBasicAuth(username, password)
	if err := req.Write(c); err != nil {
		return 0, err
	}
	resp, br, err := peerhttp.ReadResponse(c, req)
	if errors.Is(err, peerhttp.ErrHeadersTooLarge) || errors.Is(err, peerhttp.ErrMalformedResponse) {
		return 0, fmt.Errorf("registration failed: %w", err)
	}
	if err != nil {
		return 0, err
	}
	// The body of another reply is not read: the caller closes the connection.
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return resp.StatusCode, nil
	}
	if !httpguts.HeaderValuesContainsToken(resp.Header["Upgrade"], linkProtocol) {
		return 0, errors.New("registration failed: the server switched to another protocol")
	}
	// The start of the link can arrive together with the reply.
	return resp.StatusCode, c.unread(br)
}

// linkConn is a connection that was upgraded to a link. It tells when it has
// ended, and it hides that the connection may be a TLS one, whose state
// would otherwise appear in the requests on the link.
type linkConn struct {
	net.Conn
	// buffered is what was read past the HTTP/1.1 message before the link. It
	// is read first.
	buffered bytes.Reader
	// done is closed when the connection is closed, or a read from it or a
	// write to it failed.
	done chan struct{}
	once sync.Once
}

func newLinkConn(conn net.Conn) *linkConn {
	return &linkConn{Conn: conn, done: make(chan struct{})}
}

// unread makes the link start with what br has buffered. It is called before
// the link is used.
func (c *linkConn) unread(br *bufio.Reader) error {
	data, err := br.Peek(br.Buffered())
	if err != nil {
		return err
	}
	c.buffered.Reset(bytes.Clone(data))
	return nil
}

func (c *linkConn) Read(p []byte) (int, error) {
	if c.buffered.Len() > 0 {
		return c.buffered.Read(p)
	}
	n, err := c.Conn.Read(p)
	if err != nil {
		_ = c.Close()
	}
	return n, err
}

func (c *linkConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		_ = c.Close()
	}
	return n, err
}

// tlsCloseLimit is how long closing a TLS connection may take to tell the
// peer, which waits while the peer does not read.
const tlsCloseLimit = 250 * time.Millisecond

func (c *linkConn) Close() (err error) {
	c.once.Do(func() {
		close(c.done)
		if tc, ok := c.Conn.(*tls.Conn); ok {
			force := time.AfterFunc(tlsCloseLimit, func() { _ = tc.NetConn().Close() })
			defer force.Stop()
		}
		err = c.Conn.Close()
	})
	return err
}
