package reverse

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/advanced"
	"http-proxy/internal/logging"
)

func TestRejectionsCloseTheConnection(t *testing.T) {
	var closed bool
	s := NewServer(func(u, p string) (string, bool) { return "agent", closed }, time.Second, nil)
	defer s.Close()
	for _, tc := range []struct {
		name   string
		build  func() *http.Request
		status int
	}{
		{"no upgrade", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "https://example/", nil)
			r.SetBasicAuth("agent", "secret")
			return r
		}, http.StatusUpgradeRequired},
		{"no credentials", func() *http.Request { return agentRequest("") }, http.StatusUnauthorized},
		{"wrong credentials", func() *http.Request {
			r := agentRequest("")
			r.SetBasicAuth("agent", "wrong")
			return r
		}, http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, tc.build())
			if w.Code != tc.status || w.Header().Get("Connection") != "close" {
				t.Errorf("status %d, Connection %q; want %d and close", w.Code, w.Header().Get("Connection"), tc.status)
			}
		})
	}

	t.Run("server closed", func(t *testing.T) {
		closed = true
		s.Close()
		w := httptest.NewRecorder()
		r := agentRequest("")
		r.SetBasicAuth("agent", "secret")
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Connection") != "close" {
			t.Errorf("status %d, Connection %q; want 503 and close", w.Code, w.Header().Get("Connection"))
		}
	})
}

func TestFailedLoginsGoToAccessLog(t *testing.T) {
	out := new(safeBuffer)
	log, err := logging.Open(logging.Config{Level: logging.DefaultLevel, Access: logging.AccessConfig{Enabled: true}}, out)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	s := NewServer(func(u, p string) (string, bool) { return "agent", false }, time.Second, log)
	defer s.Close()

	attempt := func(user string) {
		w := httptest.NewRecorder()
		r := agentRequest("")
		if user != "" {
			r.SetBasicAuth(user, "wrong")
		}
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("status %d", w.Code)
		}
	}
	attempt("one")
	attempt("")

	// The rejection of another request also goes to the access log.
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "https://example/", nil)
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusUpgradeRequired {
		t.Fatalf("status %d", w.Code)
	}

	lines := strings.Split(strings.TrimSpace(fixedDurations(out.String())), "\n")
	if len(lines) != 3 {
		t.Fatalf("logged %d lines, want 3:\n%s", len(lines), out)
	}
	if strings.Contains(out.String(), "[warn]") || strings.Contains(out.String(), "wrong") {
		t.Fatalf("unexpected main log or secret in output:\n%s", out)
	}
	for i, line := range lines {
		if !strings.Contains(line, "route=(agent)") {
			t.Errorf("line %d = %q, want route=(agent)", i, line)
		}
	}
	if !strings.HasSuffix(lines[0], ` 192.0.2.1:1234 - "POST /_reverse/register HTTP/1.1" 401 sent=13 received=0 duration=0s route=(agent) error="authentication failed as \"one\""`) {
		t.Errorf("first line = %q", lines[0])
	}
	if !strings.HasSuffix(lines[1], ` 192.0.2.1:1234 - "POST /_reverse/register HTTP/1.1" 401 sent=13 received=0 duration=0s route=(agent) error="no credentials"`) {
		t.Errorf("second line = %q", lines[1])
	}
	if !strings.HasSuffix(lines[2], ` 192.0.2.1:1234 - "GET https://example/ HTTP/1.1" 426 sent=23 received=0 duration=0s route=(agent) error="agent upgrade required"`) {
		t.Errorf("third line = %q", lines[2])
	}
}

func TestAgentMaxTunnelsRejectionGoesToAccessLog(t *testing.T) {
	var password atomic.Value
	password.Store("secret")
	s, ts, roots := registrationServer(t, &password, nil)
	agentOut := new(safeBuffer)
	agentLog, err := logging.Open(logging.Config{Level: logging.DefaultLevel, Access: logging.AccessConfig{Enabled: true}}, agentOut)
	if err != nil {
		t.Fatal(err)
	}
	defer agentLog.Close()

	hold := make(chan struct{})
	defer close(hold)
	held := make(chan struct{}, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case held <- struct{}{}:
		default:
		}
		<-hold
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, func() ClientOptions {
			return ClientOptions{
				Address: ts.URL, Username: "agent", Password: "secret", Roots: roots,
				RetryDelay: 10 * time.Millisecond,
				AgentLink:  advanced.AgentLinkConfig{MaxTunnels: 1, TunnelBuffer: 64, PingIdle: 30 * time.Second, PingTimeout: 15 * time.Second},
				Handler:    handler,
				Log:        agentLog,
			}
		})
	}()
	defer func() {
		cancel()
		<-done
	}()

	// Wait until connected and open 1 tunnel to saturate MaxTunnels=1.
	var first net.Conn
	deadline := time.Now().Add(5 * time.Second)
	for {
		cctx, ccancel := context.WithTimeout(context.Background(), time.Second)
		first, err = s.Dial(cctx, "agent", "example.com:80")
		ccancel()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("first tunnel failed: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer first.Close()
	<-held

	// Force a second stream directly against the agent's inner session to hit the agent's max_tunnels check.
	s.mu.Lock()
	sess := s.sessions["agent"]
	s.mu.Unlock()
	req, _ := http.NewRequest(http.MethodConnect, "http://example.com:443", nil)
	req.Host = "example.com:443"
	resp, err := sess.cc.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
	waitForLog(t, agentOut, ` - - "CONNECT example.com:443 HTTP/2.0" 503 sent=22 received=0 duration=0s route=(undef) error="too many open tunnels"`, 1)
}

func TestAgentPortAuthTimeout(t *testing.T) {
	log, _ := testLogger(t)
	s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, log)
	defer s.Close()
	address, _ := serveAgents(t, s, log, func(l *advanced.ListenersConfig) { l.AuthTimeout = 300 * time.Millisecond })

	t.Run("a rejected login closes the connection", func(t *testing.T) {
		var dials atomic.Int32
		tr := &http.Transport{DialContext: func(ctx context.Context, network, a string) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, a)
		}}
		defer tr.CloseIdleConnections()
		for i := range 2 {
			req := agentRequest("http://" + address)
			req.SetBasicAuth("agent", "wrong")
			resp, err := (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Do(req)
			if err != nil {
				t.Fatalf("attempt %d: %v", i, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("attempt %d: status %d", i, resp.StatusCode)
			}
		}
		if got := dials.Load(); got != 2 {
			t.Errorf("dialed %d connections, want one per rejected login", got)
		}
	})

	t.Run("a connection that never logs in is closed", func(t *testing.T) {
		for name, start := range map[string]string{
			"nothing":         "",
			"part of request": "POST /_reverse/register HTTP/1.1\r\nHost: h\r\n",
			"HTTP/2 preface":  http2.ClientPreface,
		} {
			conn, err := net.Dial("tcp", address)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_, _ = io.WriteString(conn, start)
			began := time.Now()
			conn.SetReadDeadline(began.Add(3 * time.Second))
			if _, err := io.Copy(io.Discard, conn); err != nil || time.Since(began) > 2*time.Second {
				t.Errorf("%s: closed after %v with %v", name, time.Since(began), err)
			}
		}
	})

	t.Run("an agent that logged in stays connected past the auth timeout", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- Run(ctx, func() ClientOptions {
				return ClientOptions{Address: "http://" + address, Username: "agent", Password: "secret", RetryDelay: 10 * time.Millisecond, Handler: echoConnectHandler(t)}
			})
		}()
		defer func() {
			cancel()
			<-done
		}()
		waitConnected(t, s)
		time.Sleep(time.Second)
		verifyEchoDial(t, s, "agent")
	})
}

// The log of the agent listener does not have a password that is in the target
// of a request either.
func TestAgentListenerLogsNoPasswordFromTheTarget(t *testing.T) {
	logger, logs, _ := testLoggerClock(t)
	s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, logger)
	defer s.Close()
	for _, target := range []string{"//alice:s3cret@example.com/", "alice:s3cret@example.com:80", "http:alice:s3cret@example.com/"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "https://example/", nil)
		r.RequestURI = target
		s.Handler().ServeHTTP(w, r)
	}
	if strings.Contains(logs.String(), "s3cret") || !strings.Contains(logs.String(), `"GET //alice:xxxxx@example.com/ HTTP/1.1"`) {
		t.Errorf("log:\n%s", logs)
	}
}
