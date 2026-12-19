package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/listen/listentest"
	"http-proxy/internal/logging"
	"http-proxy/internal/proxy"
	"http-proxy/internal/reverse"
)

// newAgentEnv returns an environment with the upstream "edge", for an agent
// with the password "secret", and the client "client" with the password
// "secret". Every listener of it serves HTTPS if useTLS is true, and none
// otherwise. Without shared, the agents have their own listener.
func newAgentEnv(t *testing.T, shared, useTLS bool) *logTestEnv {
	t.Helper()
	e := newLogTestEnv(t)
	e.shared = shared
	e.proxy = map[string]any{
		"auth":      map[string]any{"type": "basic", "credentials": []any{map[string]any{"username": "client", "password": "secret"}}},
		"upstreams": map[string]any{"edge": map[string]any{"auth": map[string]any{"type": "basic", "username": "edge", "password": "secret"}}},
		"defaults":  map[string]any{"ip": "edge"},
	}
	if useTLS {
		e.proxy["tls"] = []any{map[string]any{"cert": e.cert, "key": e.key}}
	} else {
		e.cert, e.key = "", ""
	}
	if shared {
		e.agents = e.clients
	}
	return e
}

func (e *logTestEnv) roots() *x509.CertPool {
	e.t.Helper()
	data, err := os.ReadFile(e.cert)
	if err != nil {
		e.t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(data)
	return roots
}

// runAgent runs an agent that connects to address until the test ends.
func (e *logTestEnv) runAgent(address string) (result <-chan error) {
	e.t.Helper()
	cfg, err := proxy.ParseConfig([]byte(`{}`), e.path, proxy.Agent)
	if err != nil {
		e.t.Fatal(err)
	}
	var current atomic.Pointer[proxy.Config]
	current.Store(cfg)
	log, err := logging.Open(logging.Config{File: filepath.Join(e.dir, "agent.log")}, io.Discard)
	if err != nil {
		e.t.Fatal(err)
	}
	opts := reverse.ClientOptions{Address: "http://" + address, Username: "edge", Password: "secret", ConnectTimeout: 2 * time.Second, RetryDelay: 50 * time.Millisecond, Handler: proxy.NewProxyHandler(&current, log), Log: log}
	if e.cert != "" {
		opts.Address, opts.Roots = "https://"+address, e.roots()
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		done <- reverse.Run(ctx, func() reverse.ClientOptions { return opts })
	}()
	e.t.Cleanup(func() {
		cancel()
		<-stopped
		log.Close()
	})
	return done
}

// Clients of every protocol and an agent use the same addresses, or, with a
// listener for agents, each their own.
func TestClientsAndAgentEndToEnd(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "backend") }))
	defer backend.Close()
	echo := testEchoServer(t)
	credentials := "Basic " + base64.StdEncoding.EncodeToString([]byte("client:secret"))
	for _, shared := range []bool{true, false} {
		for _, useTLS := range []bool{false, true} {
			t.Run(fmt.Sprintf("shared=%t/tls=%t", shared, useTLS), func(t *testing.T) {
				e := newAgentEnv(t, shared, useTLS)
				e.write(nil, e.logWithAccess())
				e.serve(e.start())
				e.runAgent(e.agents)
				waitForLog(t, e.mainLog, `[info] agent "edge" connected from 127.0.0.1:`)

				proxyURL := &url.URL{Scheme: "http", Host: e.clients, User: url.UserPassword("client", "secret")}
				tlsConfig := &tls.Config{}
				scheme := "HTTP"
				if useTLS {
					proxyURL.Scheme, scheme = "https", "HTTPS"
					tlsConfig.RootCAs = e.roots()
				}

				// HTTP/1.1: a plain request and a tunnel.
				client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: tlsConfig}, Timeout: 5 * time.Second}
				defer client.CloseIdleConnections()
				resp, err := client.Get(backend.URL)
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 1 || string(body) != "backend" {
					t.Errorf("HTTP/1.1 request: %s %d %q", resp.Proto, resp.StatusCode, body)
				}
				dialProxy := func(protocol string) net.Conn {
					conn := dialClient(t, e.clients)
					_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
					if !useTLS {
						return conn
					}
					cfg := tlsConfig.Clone()
					cfg.ServerName, cfg.NextProtos = "127.0.0.1", []string{protocol}
					tc := tls.Client(conn, cfg)
					if err := tc.Handshake(); err != nil {
						t.Fatal(err)
					}
					if got := tc.ConnectionState().NegotiatedProtocol; got != protocol {
						t.Fatalf("negotiated %q, want %q", got, protocol)
					}
					return tc
				}
				conn := dialProxy("http/1.1")
				fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\nhello", echo, echo, credentials)
				br := bufio.NewReader(conn)
				if resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err != nil || resp.StatusCode != http.StatusOK {
					t.Fatalf("HTTP/1.1 tunnel: %v, %v", resp, err)
				}
				got := make([]byte, 5)
				if _, err := io.ReadFull(br, got); err != nil || string(got) != "hello" {
					t.Errorf("HTTP/1.1 tunnel: %q, %v", got, err)
				}

				// HTTP/2, with and without TLS: a tunnel, next to the agent.
				cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(dialProxy("h2"))
				if err != nil {
					t.Fatal(err)
				}
				defer cc.Close()
				pr, pw := io.Pipe()
				defer pw.Close()
				req, _ := http.NewRequest(http.MethodConnect, "http://"+echo, pr)
				req.Header.Set("Proxy-Authorization", credentials)
				resp, err = cc.RoundTrip(req)
				if err != nil || resp.StatusCode != http.StatusOK {
					t.Fatalf("HTTP/2 tunnel: %v, %v", resp, err)
				}
				defer resp.Body.Close()
				go func() { _, _ = io.WriteString(pw, "world") }()
				if _, err := io.ReadFull(resp.Body, got); err != nil || string(got) != "world" {
					t.Errorf("HTTP/2 tunnel: %q, %v", got, err)
				}

				// All of it went through the agent.
				accessLog := filepath.Join(e.dir, "access.log")
				waitForLog(t, accessLog, `client "GET `+backend.URL+`/ HTTP/1.1" 200 sent=7 `)
				waitForLog(t, accessLog, `client "CONNECT `+echo+` HTTP/1.1" 200 open route=edge`)
				waitForLog(t, accessLog, `client "CONNECT `+echo+` HTTP/2.0" 200 open route=edge`)

				log := e.log()
				peers, field := "clients and agents", "proxy.tls"
				if !shared {
					peers, field = "clients", "agent_listener.tls"
					if !strings.Contains(log, " [info] listening for agents on "+e.agents+" ("+scheme+")\n") {
						t.Errorf("no line for the agent listener:\n%s", log)
					}
				}
				if !strings.Contains(log, " [info] listening for "+peers+" on "+e.clients+" ("+scheme+")\n") {
					t.Errorf("no line for the listener:\n%s", log)
				}
				warnings := strings.Count(log, " [warn] "+field+" is not set, so agent credentials and traffic are not encrypted\n")
				if useTLS && strings.Contains(log, "not encrypted") || !useTLS && warnings != 1 {
					t.Errorf("warnings about encryption:\n%s", log)
				}
			})
		}
	}
}

func TestReloadRejectsAddingOrRemovingTheAgentListener(t *testing.T) {
	for _, shared := range []bool{true, false} {
		t.Run(fmt.Sprintf("shared=%t", shared), func(t *testing.T) {
			e := newAgentEnv(t, shared, true)
			e.write(nil, e.logWithAccess())
			s := e.start()
			before := s.current.Load()
			e.shared, e.agents = !shared, freeAddress(t)
			e.write(map[string]any{"ping_idle": 10}, e.logWithAccess())
			if err := s.Reload(); err == nil || err.Error() != "config "+e.path+": agent_listener: adding or removing the agent listener requires a restart" {
				t.Errorf("error = %v", err)
			}
			if s.current.Load() != before || strings.Contains(e.log(), "[warn]") {
				t.Errorf("a rejected reload changed something:\n%s", e.log())
			}
		})
	}
}

// registerSilently registers the agent "edge" on a plain listener, and returns
// the connection, on which nothing answers.
func registerSilently(t *testing.T, address string) net.Conn {
	t.Helper()
	conn := dialClient(t, address)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if status, _ := sendRegistration(t, conn, "edge:secret"); status != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d", status)
	}
	return conn
}

func sendRegistration(t *testing.T, conn net.Conn, credentials string) (int, http.Header) {
	t.Helper()
	fmt.Fprintf(conn, "POST /_reverse/register HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: reverse-agent-h2\r\nAuthorization: Basic %s\r\n\r\n", base64.StdEncoding.EncodeToString([]byte(credentials)))
	// The reader may take bytes of the link, which the tests do not need.
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header
}

// A reload of shared addresses acts on the agents too: removing an address
// closes their connections, and a new certificate is for both.
func TestSharedReload(t *testing.T) {
	e := newAgentEnv(t, true, true)
	ports := listentest.FreePorts(t, 2)
	first, second := localAddr(ports[0]), localAddr(ports[1])
	e.clientAddrs = []string{first, second}
	e.write(nil, e.logWithAccess())
	s := e.start()
	e.serve(s)
	e.runAgent(first)
	waitForLog(t, e.mainLog, `[info] agent "edge" connected from `)

	testCertificate(t, e.dir)
	e.clientAddrs = []string{second}
	e.write(nil, e.logWithAccess())
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	waitForLog(t, e.mainLog, " disconnected\n")
	for _, want := range []string{
		" [warn] proxy.tls changed; the new certificates apply to clients and agents that connect afterwards, and connections already open keep the one they have\n",
		" [info] stopped listening for clients and agents on " + first + " (HTTPS) because it was removed from the config; closed 1 open connection\n",
	} {
		if strings.Count(e.log(), want) != 1 {
			t.Errorf("log lacks %q:\n%s", want, e.log())
		}
	}

	// Switching between HTTP and HTTPS is rejected here as well.
	delete(e.proxy, "tls")
	e.write(nil, e.logWithAccess())
	if err := s.Reload(); err == nil || !strings.HasSuffix(err.Error(), ": proxy.tls: switching the client listener between HTTP and HTTPS requires a restart") {
		t.Errorf("error = %v", err)
	}
}

// An agent whose upstream is removed has shutdown_timeout to disconnect, as the
// last reload set it.
func TestReloadAppliesTheShutdownTimeoutToLaterExits(t *testing.T) {
	e := newAgentEnv(t, true, false)
	e.write(map[string]any{"shutdown_timeout": 600}, e.logWithAccess())
	s := e.start()
	e.serve(s)
	conn := registerSilently(t, e.clients)
	waitForLog(t, e.mainLog, `[info] agent "edge" connected from `)

	e.proxy = map[string]any{}
	e.write(map[string]any{"shutdown_timeout": 1}, e.logWithAccess())
	start := time.Now()
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(e.log(), "shutdown_timeout") {
		t.Errorf("the reload logged the shutdown timeout:\n%s", e.log())
	}
	_, _ = io.Copy(io.Discard, conn)
	if took := time.Since(start); took < 900*time.Millisecond || took > 4*time.Second {
		t.Errorf("the agent had %v to disconnect, want about 1s", took)
	}
}

// Stopping the program closes the connections of agents, which the HTTP server
// no longer knows, and logs it.
func TestShutdownClosesTheConnectionsOfAgents(t *testing.T) {
	for _, shared := range []bool{true, false} {
		t.Run(fmt.Sprintf("shared=%t", shared), func(t *testing.T) {
			e := newAgentEnv(t, shared, false)
			e.write(nil, e.logWithAccess())
			s := e.start()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- s.Serve(ctx) }()
			conn := registerSilently(t, e.agents)
			waitForLog(t, e.mainLog, `[info] agent "edge" connected from `)
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Serve: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("Serve did not return")
			}
			if log := e.log(); !strings.Contains(log, " disconnected\n") || strings.Contains(log, "still running") {
				t.Errorf("log when Serve returned:\n%s", log)
			}
			if !connClosed(conn) {
				t.Error("the connection of the agent stayed open")
			}
		})
	}
}

func TestAgentsBeforeTheyLogIn(t *testing.T) {
	for _, shared := range []bool{true, false} {
		t.Run(fmt.Sprintf("shared=%t", shared), func(t *testing.T) {
			e := newAgentEnv(t, shared, false)
			e.advanced = map[string]any{"listeners": map[string]any{"auth_timeout": 1}}
			e.write(nil, e.logWithAccess())
			e.serve(e.start())
			accessLog := filepath.Join(e.dir, "access.log")

			// A connection that does not finish its registration.
			slow := dialClient(t, e.agents)
			_, _ = io.WriteString(slow, "POST /_reverse/register HTTP/1.1\r\nHost: h\r\n")

			// A request that is not a registration goes to the proxy on shared
			// addresses, which asks for the credentials of a client.
			want, wantLog := http.StatusProxyAuthRequired, ` 407 sent=\d+ received=0 duration=\S+ route=\(undef\) error="no credentials"`
			if !shared {
				want, wantLog = http.StatusUpgradeRequired, ` 426 sent=\d+ received=0 duration=\S+ route=\(agent\) error="agent upgrade required"`
			}
			resp, err := http.Post("http://"+e.agents+"/_reverse/register", "", bytes.NewReader(nil))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != want || !resp.Close {
				t.Errorf("without an upgrade: status %d, close %v, want %d and a closed connection", resp.StatusCode, resp.Close, want)
			}

			for i := range 12 {
				conn := dialClient(t, e.agents)
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				want := http.StatusUnauthorized
				if i >= 10 {
					want = http.StatusTooManyRequests
				}
				status, header := sendRegistration(t, conn, "edge:wrong")
				if status != want || (status == http.StatusTooManyRequests) != (header.Get("Retry-After") != "") {
					t.Errorf("login %d: status %d, headers %v, want %d", i, status, header, want)
				}
				if !connClosed(conn) {
					t.Errorf("login %d: the connection stayed open", i)
				}
			}
			if !connClosed(slow) {
				t.Error("auth_timeout did not close the connection")
			}
			route := "(undef)"
			if !shared {
				route = "(agent)"
			}
			waitForLog(t, accessLog, `"POST /_reverse/register HTTP/1.1" 401 sent=13 `)
			waitForLog(t, accessLog, `route=(agent) error="authentication failed as \"edge\""`)
			waitForLog(t, accessLog, `route=(agent) error="too many failed logins"`)
			waitForLog(t, accessLog, ` route=`+route+` error="closed: no accepted request within 1s"`)
			if log := readLog(accessLog); !regexp.MustCompile(wantLog).MatchString(log) || strings.Contains(log, "wrong") {
				t.Errorf("access log lacks %s, or has a password:\n%s", wantLog, log)
			}

			// The failures of agents do not count against clients.
			req := fmt.Sprintf("GET http://h/ HTTP/1.1\r\nHost: h\r\nProxy-Authorization: Basic %s\r\n\r\n", base64.StdEncoding.EncodeToString([]byte("client:wrong")))
			conn := dialClient(t, e.clients)
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.WriteString(conn, req)
			if resp, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil || resp.StatusCode != http.StatusProxyAuthRequired {
				t.Errorf("login of a client: %v, %v", resp, err)
			}
		})
	}
}
