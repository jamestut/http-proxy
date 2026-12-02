package reverse

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"http-proxy/internal/advanced"
	"http-proxy/internal/advanced/tcptest"
)

// TestDialReverseAppliesTCPSettings checks the connection of the agent to the
// reverse proxy, direct and through a CONNECT proxy.
func TestDialReverseAppliesTCPSettings(t *testing.T) {
	tcp := advanced.TCPConfig{KeepAliveIdle: 21 * time.Second, KeepAliveInterval: 7 * time.Second, KeepAliveCount: 4}
	if advanced.RetransmitSupported() {
		tcp.RetransmitTimeout = 33 * time.Second
	}
	want := tcptest.Options{KeepAlive: true, KeepAliveIdle: tcp.KeepAliveIdle, KeepAliveInterval: tcp.KeepAliveInterval, KeepAliveCount: tcp.KeepAliveCount, Retransmit: tcp.RetransmitTimeout}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				// Answer a CONNECT like a proxy; a direct connection sends
				// nothing, so the read ends when the dialer closes it.
				r := bufio.NewReader(c)
				if req, err := http.ReadRequest(r); err == nil && req.Method == http.MethodConnect {
					io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
				}
				io.Copy(io.Discard, r)
			}()
		}
	}()
	address := ln.Addr().String()
	proxyURL, err := url.Parse("http://" + address)
	if err != nil {
		t.Fatal(err)
	}
	for name, proxy := range map[string]*url.URL{"direct": nil, "through a proxy": proxyURL} {
		conn, err := dialReverse(context.Background(), "tcp", address, nil, false, proxy, 5*time.Second, tcp)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := tcptest.Read(conn)
		conn.Close()
		if err != nil {
			t.Skipf("cannot read the socket options: %v", err)
		}
		if got != want {
			t.Errorf("%s: options = %+v, want %+v", name, got, want)
		}
	}
}
