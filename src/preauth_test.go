package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// preauthConfig is a configuration with credentials and the given "listeners"
// group of "advanced".
func preauthConfig(addr, listeners string) string {
	return fmt.Sprintf(`{"listen":%s,"proxy":{"auth":{"type":"basic","credentials":[{"username":"client","password":"secret"}]}},"advanced":{"listeners":%s}}`, runtimeListen(addr), listeners)
}

func startPreauth(t *testing.T, listeners string) string {
	t.Helper()
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	addr := runtimeTestAddress(t)
	runtimeWrite(t, path, preauthConfig(addr, listeners))
	runtimeStart(t, path)
	return addr
}

func dialProxy(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn, bufio.NewReader(conn)
}

// serverClosed reports whether the server closes the connection within max.
func serverClosed(conn net.Conn, r *bufio.Reader, max time.Duration) bool {
	conn.SetReadDeadline(time.Now().Add(max))
	_, err := r.ReadByte()
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

const basicSecret = "Basic " + "Y2xpZW50OnNlY3JldA==" // client:secret

func TestPreauthRejectionClosesConnection(t *testing.T) {
	// The auth timeout is long, so only the reply can close the connection.
	addr := startPreauth(t, `{"auth_timeout": 30}`)

	t.Run("unauthenticated GET", func(t *testing.T) {
		conn, r := dialProxy(t, addr)
		io.WriteString(conn, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		// ReadResponse removes the header and reports it as Close.
		if resp.StatusCode != http.StatusProxyAuthRequired || !resp.Close {
			t.Fatalf("status %d, Connection: close %v", resp.StatusCode, resp.Close)
		}
		if !serverClosed(conn, r, 3*time.Second) {
			t.Error("connection stayed open after the 407")
		}
	})

	t.Run("chunked POST without a body", func(t *testing.T) {
		conn, r := dialProxy(t, addr)
		io.WriteString(conn, "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n")
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired || !resp.Close {
			t.Fatalf("status %d, Connection: close %v", resp.StatusCode, resp.Close)
		}
		if !serverClosed(conn, r, 3*time.Second) {
			t.Error("connection stayed open although the body never arrived")
		}
	})

	t.Run("wrong credentials", func(t *testing.T) {
		conn, r := dialProxy(t, addr)
		io.WriteString(conn, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic "+base64.StdEncoding.EncodeToString([]byte("client:wrong"))+"\r\n\r\n")
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired || !serverClosed(conn, r, 3*time.Second) {
			t.Errorf("status %d, or the connection stayed open", resp.StatusCode)
		}
	})

	t.Run("h2c sends GOAWAY", func(t *testing.T) {
		var dials atomic.Int32
		tr := &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, a string, _ *tls.Config) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, a)
		}}
		defer tr.CloseIdleConnections()
		hc := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		for i := range 2 {
			resp, err := hc.Get("http://" + addr + "/")
			if err != nil {
				t.Fatalf("request %d: %v", i, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusProxyAuthRequired {
				t.Fatalf("request %d: status %d", i, resp.StatusCode)
			}
		}
		if got := dials.Load(); got != 2 {
			t.Errorf("dialed %d connections, want one per rejected request", got)
		}
	})
}

func TestPreauthAuthTimeoutClosesIdleH2C(t *testing.T) {
	addr := startPreauth(t, `{"auth_timeout": 1}`)
	conn, r := dialProxy(t, addr)
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	if err := http2.NewFramer(conn, conn).WriteSettings(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	conn.SetReadDeadline(start.Add(5 * time.Second))
	_, err := io.Copy(io.Discard, r)
	if took := time.Since(start); err != nil || took < 500*time.Millisecond || took > 3*time.Second {
		t.Errorf("connection closed after %v with %v, want a clean close after about 1s", took, err)
	}
}

func TestPreauthAcceptedConnectionsKeepTheirLifetime(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "origin ok") }))
	defer origin.Close()
	echo := testEchoServer(t)
	addr := startPreauth(t, `{"auth_timeout": 1, "idle_timeout": 3}`)

	get := func(conn net.Conn, r *bufio.Reader) string {
		t.Helper()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprintf(conn, "GET %s/ HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", origin.URL, strings.TrimPrefix(origin.URL, "http://"), basicSecret)
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return fmt.Sprintf("%d %s", resp.StatusCode, body)
	}

	// A CONNECT tunnel is not closed by the auth timeout or the idle timeout.
	tunnel, tr := dialProxy(t, addr)
	fmt.Fprintf(tunnel, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", echo, echo, basicSecret)
	resp, err := http.ReadResponse(tr, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v, %v", resp, err)
	}

	conn, r := dialProxy(t, addr)
	if got := get(conn, r); got != "200 origin ok" {
		t.Fatalf("first request = %q", got)
	}
	// The connection outlives the auth timeout.
	time.Sleep(1500 * time.Millisecond)
	if got := get(conn, r); got != "200 origin ok" {
		t.Fatalf("request after the auth timeout = %q", got)
	}
	// It is still closed once it has been idle for the idle timeout.
	start := time.Now()
	if !serverClosed(conn, r, 6*time.Second) {
		t.Fatal("idle connection stayed open")
	}
	if took := time.Since(start); took < 2*time.Second {
		t.Errorf("closed after %v of idling, want about 3s", took)
	}

	// By now the tunnel is older than both timeouts, and quiet for longer
	// than the idle timeout, and still works.
	tunnel.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(tunnel, "hello"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(tr, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("echo through the tunnel = %q, %v", buf, err)
	}
}

func testEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

func TestAdvancedListenersConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	runtimeWrite(t, path, `{"proxy":{}}`)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if l := cfg.advanced.Listeners; l.AuthTimeout != 10*time.Second || l.HeaderTimeout != 10*time.Second || l.IdleTimeout != 120*time.Second || l.PingIdle != 30*time.Second || l.PingTimeout != 15*time.Second {
		t.Errorf("defaults = %+v", l)
	}
	for body, want := range map[string]string{
		`{"proxy":{},"advanced":{"listeners":{"auth_timeout":0}}}`: "advanced.listeners.auth_timeout: must be a number of seconds greater than 0, not 0",
		`{"proxy":{},"advanced":{"listeners":{"idle":5}}}`:         `advanced.listeners: unknown field "idle"`,
		`{"proxy":{},"advanced":{"agent_link":{}}}`:                `advanced: unknown field "agent_link"`,
	} {
		runtimeWrite(t, path, body)
		if _, err := loadConfig(path); err == nil || err.Error() != "config "+path+": "+want {
			t.Errorf("%s: error = %v, want %q", body, err, want)
		}
	}
}

func TestAdvancedListenersReload(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	mainLog := filepath.Join(dir, "main.log")
	addr := runtimeTestAddress(t)
	write := func(listeners string) {
		runtimeWrite(t, path, fmt.Sprintf(`{"listen":%s,"log":{"file":%q},"proxy":{},"advanced":{"listeners":%s}}`, runtimeListen(addr), mainLog, listeners))
	}
	write(`{"auth_timeout": 5, "header_timeout": 6, "idle_timeout": 7, "ping_idle": 8, "ping_timeout": 9}`)
	s := runtimeStart(t, path)

	// Keys that need a restart reject the reload and change nothing.
	before := s.current.Load()
	for key, change := range map[string]string{
		"header_timeout": `{"auth_timeout": 5, "header_timeout": 60, "idle_timeout": 7, "ping_idle": 8, "ping_timeout": 9}`,
		"idle_timeout":   `{"auth_timeout": 5, "header_timeout": 6, "idle_timeout": 70, "ping_idle": 8, "ping_timeout": 9}`,
		"ping_idle":      `{"auth_timeout": 5, "header_timeout": 6, "idle_timeout": 7, "ping_idle": 80, "ping_timeout": 9}`,
		"ping_timeout":   `{"auth_timeout": 5, "header_timeout": 6, "idle_timeout": 7, "ping_idle": 8, "ping_timeout": 90}`,
	} {
		write(change)
		err := runtimeReload(t, path)
		if err == nil || !strings.Contains(err.Error(), "advanced.listeners."+key+": changing ") || !strings.Contains(err.Error(), " requires a restart") {
			t.Errorf("%s: reload error = %v", key, err)
		}
		if s.current.Load() != before {
			t.Fatalf("%s: a rejected reload changed the configuration", key)
		}
	}

	// auth_timeout applies to later connections and says so.
	write(`{"auth_timeout": 1, "header_timeout": 6, "idle_timeout": 7, "ping_idle": 8, "ping_timeout": 9}`)
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	waitLog(t, mainLog, " [warn] advanced.listeners.auth_timeout changed; the new value applies to connections accepted afterwards\n")
	conn, r := dialProxy(t, addr)
	if !serverClosed(conn, r, 4*time.Second) {
		t.Error("a connection made after the reload was not closed by the new auth timeout")
	}
	if strings.Count(readLog(t, mainLog), "advanced.listeners.") != 1 {
		t.Errorf("unexpected warnings:\n%s", readLog(t, mainLog))
	}
}

func TestAdvancedTargetsConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	runtimeWrite(t, path, `{"proxy":{}}`)
	cfg, err := loadConfig(path)
	if err != nil || cfg.proxy.ConnectTimeout != 30*time.Second {
		t.Fatalf("default: %v, %v", cfg, err)
	}
	runtimeWrite(t, path, `{"proxy":{},"advanced":{"targets":{"connect_timeout":4}}}`)
	if cfg, err = loadConfig(path); err != nil || cfg.proxy.ConnectTimeout != 4*time.Second {
		t.Fatalf("config = %+v, %v", cfg, err)
	}
	runtimeWrite(t, path, `{"proxy":{},"advanced":{"targets":{"connect_timeout":0}}}`)
	want := "config " + path + ": advanced.targets.connect_timeout: must be a number of seconds greater than 0, not 0"
	if _, err := loadConfig(path); err == nil || err.Error() != want {
		t.Errorf("error = %v, want %q", err, want)
	}
}
