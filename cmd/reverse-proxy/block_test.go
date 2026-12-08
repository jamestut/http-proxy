package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"http-proxy/internal/advanced"
	"http-proxy/internal/logging"
	"http-proxy/internal/proxy"
	"http-proxy/internal/reverse"
)

// readLog returns the log at path, or "" while it does not exist.
func readLog(path string) string {
	data, _ := os.ReadFile(path)
	return string(data)
}

func waitForLog(t *testing.T, path, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(readLog(path), want) {
		if time.Now().After(deadline) {
			t.Fatalf("%s has no %q:\n%s", filepath.Base(path), want, readLog(path))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestBlockedByAnAgentIsForbiddenToTheClient(t *testing.T) {
	e := newLogTestEnv(t)
	e.cert, e.key = "", ""
	e.proxy = map[string]any{
		"upstreams": map[string]any{"edge": map[string]any{"auth": map[string]string{"type": "basic", "username": "edge", "password": "secret"}}},
		"defaults":  map[string]any{"ip": "edge"},
		"ip":        map[string]any{"203.0.113.0/24": false},
	}
	e.write(nil, e.logWithAccess())
	s := e.start()
	e.serve(s)
	accessLog := filepath.Join(e.dir, "access.log")
	agentLog := filepath.Join(e.dir, "agent-access.log")

	// The agent blocks 198.51.100.0/24 and connects directly otherwise.
	agentCfg, err := proxy.ParseConfig([]byte(`{"ip":{"198.51.100.0/24":false}}`), e.path, proxy.Agent)
	if err != nil {
		t.Fatal(err)
	}
	agentLogger, err := logging.Open(logging.Config{Access: logging.AccessConfig{Enabled: true, File: agentLog}}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer agentLogger.Close()
	var agentCurrent atomic.Pointer[proxy.Config]
	agentCurrent.Store(agentCfg)
	ctx, cancel := context.WithCancel(context.Background())
	agentDone := make(chan error, 1)
	go func() {
		agentDone <- reverse.Run(ctx, func() reverse.ClientOptions {
			return reverse.ClientOptions{
				Address:        "http://" + s.agentListener.Addrs()[0].String(),
				Username:       "edge",
				Password:       "secret",
				ConnectTimeout: time.Second,
				RetryDelay:     50 * time.Millisecond,
				AgentLink:      advanced.AgentLinkConfig{PingIdle: time.Second, PingTimeout: time.Second},
				Handler:        proxy.NewProxyHandler(&agentCurrent, agentLogger),
				Log:            agentLogger,
			}
		})
	}()
	defer func() {
		cancel()
		<-agentDone
	}()

	proxyAddr := s.clientListener.Addrs()[0].String()
	connect := func(target string) int {
		t.Helper()
		conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// Before the agent has connected, the reverse proxy has no tunnel for it.
	deadline := time.Now().Add(5 * time.Second)
	for connect("198.51.100.7:443") != http.StatusForbidden {
		if time.Now().After(deadline) {
			t.Fatalf("the agent never answered 403 for a blocked destination:\n%s", readLog(accessLog))
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := connect("198.51.100.8:443"); got != http.StatusForbidden {
		t.Fatalf("CONNECT status = %d, want 403", got)
	}
	// The reverse proxy records the agent as the route, and why.
	waitForLog(t, accessLog, `"CONNECT 198.51.100.8:443 HTTP/1.1" 403 `)
	waitForLog(t, accessLog, ` route=edge error="reverse agent \"edge\": blocked by routing rule"`)
	waitForLog(t, agentLog, `"CONNECT 198.51.100.8:443 HTTP/2.0" 403 `)
	waitForLog(t, agentLog, ` route=(blocked) error="blocked by routing rule"`)

	// Plain HTTP requests get the same answer.
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddr})}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	resp, err := client.Get("http://198.51.100.9/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "blocked by routing rule") {
		t.Fatalf("GET status = %d, body = %q; want 403 blocked by routing rule", resp.StatusCode, body)
	}

	// Another failure of the agent stays a 502: nothing listens at the address.
	closed := freeAddress(t)
	if got := connect(closed); got != http.StatusBadGateway {
		t.Fatalf("CONNECT to a refused address: status = %d, want 502", got)
	}
	waitForLog(t, accessLog, `"CONNECT `+closed+` HTTP/1.1" 502 `)

	// A rule of the reverse proxy itself blocks without asking the agent.
	before := strings.Count(readLog(agentLog), "203.0.113.5")
	if got := connect("203.0.113.5:443"); got != http.StatusForbidden {
		t.Fatalf("CONNECT status for a destination blocked by the reverse proxy = %d, want 403", got)
	}
	waitForLog(t, accessLog, `"CONNECT 203.0.113.5:443 HTTP/1.1" 403 `)
	waitForLog(t, accessLog, ` route=(blocked) error="blocked by routing rule"`)
	if after := strings.Count(readLog(agentLog), "203.0.113.5"); after != before {
		t.Fatalf("the agent saw a destination that the reverse proxy blocks:\n%s", readLog(agentLog))
	}
}
