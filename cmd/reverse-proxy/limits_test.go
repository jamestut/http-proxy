package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func TestReloadChangesLimitsOfBothListenSettings(t *testing.T) {
	e := newLogTestEnv(t)
	e.cert, e.key = "", ""
	e.proxy = map[string]any{
		"auth":      map[string]any{"type": "basic", "credentials": []any{map[string]any{"username": "client", "password": "first"}}},
		"upstreams": map[string]any{"remote": map[string]any{"auth": map[string]any{"type": "basic", "username": "agent", "password": "second"}}},
	}
	logObject := map[string]any{"file": e.mainLog}
	listeners := func(v map[string]any) { e.advanced = map[string]any{"listeners": v} }
	listeners(map[string]any{"max_connections": 1})
	e.write(nil, logObject)
	s := e.start()
	e.serve(s)

	// Each listen setting has its own count.
	for _, address := range []string{e.clients, e.agents} {
		first := dialClient(t, address)
		if !connAlive(first) {
			t.Fatalf("%s: the first connection was closed", address)
		}
		if !connClosed(dialClient(t, address)) {
			t.Fatalf("%s: a connection over max_connections stayed open", address)
		}
	}
	listeners(map[string]any{"max_connections": 3})
	e.write(nil, logObject)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{e.clients, e.agents} {
		if !connAlive(dialClient(t, address)) {
			t.Fatalf("%s: the higher limit did not apply", address)
		}
	}

	listeners(map[string]any{})
	e.write(nil, logObject)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	h2c := &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, a string, _ *tls.Config) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, a)
	}}
	defer h2c.CloseIdleConnections()
	plain := &http.Transport{DisableKeepAlives: true}
	status := func(transport http.RoundTripper, method, url, header string) int {
		t.Helper()
		req, _ := http.NewRequest(method, url, nil)
		req.SetBasicAuth("someone", "wrong")
		if header != "Authorization" {
			req.Header.Set(header, req.Header.Get("Authorization"))
			req.Header.Del("Authorization")
		}
		resp, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	client := func() int {
		return status(plain, http.MethodGet, "http://"+e.clients+"/", "Proxy-Authorization")
	}
	agent := func() int { return status(h2c, http.MethodPost, "http://"+e.agents+"/", "Authorization") }
	for range 10 {
		if got := client(); got != http.StatusProxyAuthRequired {
			t.Fatalf("client: status %d", got)
		}
	}
	if got := client(); got != http.StatusTooManyRequests {
		t.Fatalf("client: status %d, want 429", got)
	}
	// Agent logins are counted separately from client logins.
	for range 10 {
		if got := agent(); got != http.StatusUnauthorized {
			t.Fatalf("agent: status %d", got)
		}
	}
	if got := agent(); got != http.StatusTooManyRequests {
		t.Fatalf("agent: status %d, want 429", got)
	}
	listeners(map[string]any{"limit_auth_failures": false})
	e.write(nil, logObject)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if c, a := client(), agent(); c != http.StatusProxyAuthRequired || a != http.StatusUnauthorized {
		t.Fatalf("with the limit off: client %d, agent %d", c, a)
	}
}
