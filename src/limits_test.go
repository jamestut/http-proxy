package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"http-proxy/internal/listen/listentest"
)

// loginStatus sends a request with the password on a new connection to the
// proxy, and returns the status. The destination is invalid, so that a login
// that passes is answered with 400.
func loginStatus(t *testing.T, address, password string) int {
	t.Helper()
	conn, r := runtimeConn(t, address)
	defer conn.Close()
	request := &http.Request{Header: http.Header{}}
	request.SetBasicAuth("client", password)
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, "GET http://a..example/ HTTP/1.1\r\nHost: a..example\r\nProxy-Authorization: "+request.Header.Get("Authorization")+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// closedAtOnce reports whether the proxy closes a new connection that sends
// nothing.
func closedAtOnce(t *testing.T, address string) (net.Conn, bool) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, err = bufio.NewReader(conn).ReadByte()
	ne, ok := err.(net.Error)
	return conn, !(ok && ne.Timeout())
}

func TestRuntimeReloadChangesLimits(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	address := local(listentest.FreePort(t))
	write := func(listeners string) {
		runtimeWrite(t, path, fmt.Sprintf(`{"listen":%s,"proxy":{"auth":{"type":"basic","credentials":[{"username":"client","password":"first"}]}},"advanced":{"listeners":%s}}`, runtimeListen(address), listeners))
	}
	write(`{"max_pending_per_address":1}`)
	runtimeStart(t, path)
	held, closed := closedAtOnce(t, address)
	if closed {
		t.Fatal("the first connection was closed")
	}
	if _, closed := closedAtOnce(t, address); !closed {
		t.Fatal("a connection over max_pending_per_address stayed open")
	}
	write(`{"max_connections":1}`)
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	if _, closed := closedAtOnce(t, address); !closed {
		t.Fatal("a connection over max_connections stayed open")
	}
	held.Close()
	write(`{}`)
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	// The proxy may take a moment to see that the held connection closed, which
	// no longer matters under the default limits.
	for i := range 10 {
		if got := loginStatus(t, address, "wrong"); got != http.StatusProxyAuthRequired {
			t.Fatalf("failure %d: status %d", i+1, got)
		}
	}
	if got := loginStatus(t, address, "first"); got != http.StatusTooManyRequests {
		t.Fatalf("after 10 failures: status %d, want 429", got)
	}
	write(`{"limit_auth_failures":false}`)
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	if got := loginStatus(t, address, "first"); got != http.StatusBadRequest {
		t.Fatalf("with the limit off: status %d", got)
	}
	for range 15 {
		if got := loginStatus(t, address, "wrong"); got != http.StatusProxyAuthRequired {
			t.Fatalf("with the limit off: status %d", got)
		}
	}
}
