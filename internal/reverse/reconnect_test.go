package reverse

import (
	"context"
	"crypto/x509"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"http-proxy/internal/logging"
	"http-proxy/internal/logging/logtest"
)

// tunnelHandler accepts every CONNECT and holds the stream open.
var tunnelHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	<-r.Context().Done()
})

func testLogger(t *testing.T) (*logging.Logger, *safeBuffer) {
	t.Helper()
	l, out, _ := testLoggerClock(t)
	return l, out
}

// testLoggerClock is testLogger with a clock that only moves when the test
// advances it, which ends the windows of the aggregated log lines.
func testLoggerClock(t *testing.T) (*logging.Logger, *safeBuffer, *logtest.Clock) {
	t.Helper()
	out := new(safeBuffer)
	clock := logtest.NewClock(time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC))
	l, err := logging.OpenWithClock(logging.Config{Level: slog.LevelDebug, Access: logging.AccessConfig{Enabled: true}}, out, clock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, out, clock
}

// advanceUntilLogged moves the clock of a logger forward, a window at a time
// and with time for the events to repeat in between, until out has want, so
// that the summaries of the counted events are written.
func advanceUntilLogged(t *testing.T, clock *logtest.Clock, out *safeBuffer, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("log lacks %q:\n%s", want, out)
		}
		time.Sleep(200 * time.Millisecond)
		clock.Advance(time.Minute)
	}
}

// fixedDurations returns log text with every duration as 0s. Access log
// durations are measured on the real clock and rounded to milliseconds, so a
// test cannot expect a particular one.
func fixedDurations(s string) string {
	return durationField.ReplaceAllString(s, "duration=0s")
}

var durationField = regexp.MustCompile(`duration=\S+`)

func waitForLog(t *testing.T, out *safeBuffer, want string, count int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for strings.Count(fixedDurations(out.String()), want) < count {
		if time.Now().After(deadline) {
			t.Fatalf("log lacks %d of %q:\n%s", count, want, out)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// registrationServer starts a reverse server that accepts the agent
// "agent" with the password in password.
func registrationServer(t *testing.T, password *atomic.Value, log *logging.Logger) (*Server, *httptest.Server, *x509.CertPool) {
	t.Helper()
	s := NewServer(func(u, p string) (string, bool) { return "agent", u == "agent" && p == password.Load().(string) }, time.Second, log)
	t.Cleanup(s.Close)
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	return s, ts, roots
}

func waitConnected(t *testing.T, s *Server) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		c, err := s.Dial(ctx, "agent", "example.com:80")
		cancel()
		if err == nil {
			c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("agent did not connect: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitRegistered waits until the agent is connected, without opening a tunnel.
func waitRegistered(t *testing.T, s *Server) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		s.mu.Lock()
		connected := s.sessions["agent"] != nil
		s.mu.Unlock()
		if connected {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the agent did not connect")
		}
	}
}

func TestRevalidateForcesAuthenticationAgain(t *testing.T) {
	var serverPassword, agentPassword atomic.Value
	serverPassword.Store("secret")
	agentPassword.Store("secret")
	serverLog, serverOut, serverClock := testLoggerClock(t)
	agentLog, agentOut := testLogger(t)
	s, ts, roots := registrationServer(t, &serverPassword, serverLog)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, func() ClientOptions {
			return ClientOptions{Address: ts.URL, Username: "agent", Password: agentPassword.Load().(string), Roots: roots, RetryDelay: 20 * time.Millisecond, Handler: tunnelHandler, Log: agentLog}
		})
	}()
	defer func() {
		cancel()
		<-done
	}()
	waitConnected(t, s)

	serverPassword.Store("rotated")
	s.Revalidate("credentials changed")
	if _, err := s.Dial(context.Background(), "agent", "example.com:80"); err == nil {
		t.Fatal("agent still connected after Revalidate")
	}
	waitForLog(t, serverOut, `[info] disconnecting agent "agent" from `, 1)
	waitForLog(t, serverOut, ": credentials changed\n", 1)
	// The agent is not told to exit. It keeps trying with the credentials it has.
	// The agent fails again and again, which the log counts.
	waitForLog(t, serverOut, `route=(agent) error="authentication failed as \"agent\""`, 1)
	advanceUntilLogged(t, serverClock, serverOut, `route=(agent) error="authentication failed as \"agent\"" (`)
	if !regexp.MustCompile(`401 route=\(agent\) error="authentication failed as \\"agent\\"" \(\d+ more events happened\)`).MatchString(serverOut.String()) {
		t.Errorf("no summary of the failed logins:\n%s", serverOut)
	}
	if strings.Contains(serverOut.String(), "[warn]") {
		t.Errorf("failed agent auth warned in main log:\n%s", serverOut)
	}
	waitForLog(t, agentOut, "[warn] connection to "+ts.URL+" lost: ", 1)
	waitForLog(t, agentOut, "rejected the credentials", 1)
	select {
	case err := <-done:
		t.Fatalf("agent stopped after Revalidate: %v", err)
	default:
	}
	if strings.Contains(agentOut.String(), "asked this agent to exit") {
		t.Errorf("agent was asked to exit:\n%s", agentOut)
	}

	agentPassword.Store("rotated")
	waitConnected(t, s)
	// An agent that logged in with the current credentials is kept, even if
	// Revalidate runs after it connected.
	s.Revalidate("credentials changed")
	time.Sleep(100 * time.Millisecond)
	if _, err := s.Dial(context.Background(), "agent", "example.com:80"); err != nil {
		t.Fatalf("agent with current credentials was dropped: %v", err)
	}
	if n := strings.Count(serverOut.String(), "disconnecting agent"); n != 1 {
		t.Errorf("%d agents disconnected, want 1:\n%s", n, serverOut)
	}
	if strings.Contains(serverOut.String(), "rotated") || strings.Contains(agentOut.String(), "rotated") {
		t.Errorf("password in the logs:\n%s\n%s", serverOut, agentOut)
	}
}

func TestRevalidateKeepsAgentsWithValidCredentials(t *testing.T) {
	var password atomic.Value
	password.Store("secret")
	log, out := testLogger(t)
	s, ts, roots := registrationServer(t, &password, log)
	s.Revalidate("nothing connected")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, func() ClientOptions {
			return ClientOptions{Address: ts.URL, Username: "agent", Password: "secret", Roots: roots, RetryDelay: time.Hour, Handler: tunnelHandler}
		})
	}()
	defer func() {
		cancel()
		<-done
	}()
	waitConnected(t, s)
	s.Revalidate("unchanged")
	if _, err := s.Dial(context.Background(), "agent", "example.com:80"); err != nil {
		t.Fatalf("agent dropped although nothing changed: %v", err)
	}
	if strings.Contains(out.String(), "disconnecting") {
		t.Errorf("logged a disconnect:\n%s", out)
	}
}

func TestChangeReconnectsImmediately(t *testing.T) {
	var password atomic.Value
	password.Store("secret")
	serverLog, serverOut := testLogger(t)
	agentLog, agentOut := testLogger(t)
	s, ts, roots := registrationServer(t, &password, serverLog)
	var current atomic.Pointer[ClientOptions]
	first := &ClientOptions{Address: ts.URL, Username: "agent", Password: "secret", Roots: roots, RetryDelay: time.Hour, Handler: tunnelHandler, Log: agentLog, Change: NewChange()}
	current.Store(first)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, func() ClientOptions { return *current.Load() }) }()
	defer func() {
		cancel()
		<-done
	}()
	waitConnected(t, s)
	waitForLog(t, agentOut, "[info] connected to "+ts.URL+` as "agent"`+"\n", 1)

	second := *first
	second.Change = NewChange()
	current.Store(&second)
	first.Change.Trigger("agent.address, agent.auth")
	waitForLog(t, agentOut, "[info] reconnecting to "+ts.URL+": configuration changed (agent.address, agent.auth)\n", 1)
	waitForLog(t, agentOut, "[info] connected to "+ts.URL+` as "agent"`+"\n", 2)
	waitConnected(t, s)
	waitForLog(t, serverOut, `agent "agent" connected from `, 2)
	if strings.Contains(agentOut.String(), "[warn]") {
		t.Errorf("a configuration change should reconnect without a retry delay:\n%s", agentOut)
	}

	// An options set that was not replaced never reconnects on its own.
	time.Sleep(100 * time.Millisecond)
	if strings.Count(agentOut.String(), "connected to") != 2 {
		t.Errorf("unexpected reconnect:\n%s", agentOut)
	}
}

func TestChangeInterruptsRetryDelay(t *testing.T) {
	var password atomic.Value
	password.Store("secret")
	agentLog, agentOut := testLogger(t)
	s, ts, roots := registrationServer(t, &password, nil)
	dead := "https://127.0.0.1:1"
	var current atomic.Pointer[ClientOptions]
	first := &ClientOptions{Address: dead, Username: "agent", Password: "secret", Roots: roots, ConnectTimeout: time.Second, RetryDelay: time.Hour, Handler: tunnelHandler, Log: agentLog, Change: NewChange()}
	current.Store(first)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, func() ClientOptions { return *current.Load() }) }()
	defer func() {
		cancel()
		<-done
	}()
	waitForLog(t, agentOut, "[warn] connection to "+dead+" failed: ", 1)

	second := *first
	second.Address = ts.URL
	second.Change = NewChange()
	current.Store(&second)
	first.Change.Trigger("agent.address")
	waitConnected(t, s)
	waitForLog(t, agentOut, "[info] reconnecting to "+ts.URL+": configuration changed (agent.address)\n", 1)
}

func TestChangeInterruptsConnecting(t *testing.T) {
	// A server that accepts the TCP connection but never answers.
	stalled := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	stalled.EnableHTTP2 = true
	stalled.StartTLS()
	defer stalled.Close()
	var password atomic.Value
	password.Store("secret")
	agentLog, agentOut := testLogger(t)
	s, ts, roots := registrationServer(t, &password, nil)
	stalledRoots := x509.NewCertPool()
	stalledRoots.AddCert(stalled.Certificate())
	var current atomic.Pointer[ClientOptions]
	first := &ClientOptions{Address: stalled.URL, Username: "agent", Password: "secret", Roots: stalledRoots, ConnectTimeout: time.Hour, RetryDelay: time.Hour, Handler: tunnelHandler, Log: agentLog, Change: NewChange()}
	current.Store(first)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, func() ClientOptions { return *current.Load() }) }()
	defer func() {
		cancel()
		<-done
	}()
	time.Sleep(100 * time.Millisecond)

	second := *first
	second.Address, second.Roots = ts.URL, roots
	second.Change = NewChange()
	current.Store(&second)
	first.Change.Trigger("agent.address")
	waitConnected(t, s)
	waitForLog(t, agentOut, "[info] reconnecting to "+ts.URL+": configuration changed (agent.address)\n", 1)
}

func TestNilChangeNeverTriggers(t *testing.T) {
	var c *Change
	if reason, ok := c.triggered(); ok || reason != "" {
		t.Fatalf("nil change triggered: %q, %v", reason, ok)
	}
	if c.channel() != nil {
		t.Fatal("nil change has a channel")
	}
	c = NewChange()
	c.Trigger("first")
	c.Trigger("second")
	if reason, ok := c.triggered(); !ok || reason != "first" {
		t.Fatalf("triggered = %q, %v", reason, ok)
	}
}

func TestAgentHandlerSeesNoClientAddress(t *testing.T) {
	var password atomic.Value
	password.Store("secret")
	s, ts, roots := registrationServer(t, &password, nil)
	remote := make(chan string, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remote <- r.RemoteAddr
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, func() ClientOptions {
			return ClientOptions{Address: ts.URL, Username: "agent", Password: "secret", Roots: roots, RetryDelay: 10 * time.Millisecond, Handler: handler}
		})
	}()
	defer func() {
		cancel()
		<-done
	}()
	waitConnected(t, s)
	if got := <-remote; got != "" {
		t.Errorf("RemoteAddr = %q, want none", got)
	}
}
