package reverse

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/advanced"
	"http-proxy/internal/deadline"
)

// serverWithAgent returns a server that has an agent connected over a pipe,
// whose handler serves the tunnels, and counts the requests that reach it.
func serverWithAgent(t *testing.T, connectTimeout time.Duration, handler http.Handler) (*Server, *atomic.Int32) {
	t.Helper()
	s := NewServer(nil, time.Second, nil)
	s.SetConnectTimeout(connectTimeout)
	client, server := net.Pipe()
	c := newCarrier(client, client)
	var requests atomic.Int32
	done := make(chan struct{})
	go func() {
		(&http2.Server{}).ServeConn(server, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			handler.ServeHTTP(w, r)
		})})
		close(done)
	}()
	cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close(); c.Close(); <-done })
	s.sessions["agent"] = &session{cc: cc, conn: c, done: done}
	return s, &requests
}

func openTunnels(s *Server) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions["agent"].tunnels
}

func setDialHook(t *testing.T, hook func()) {
	t.Helper()
	dialHook.Store(&hook)
	t.Cleanup(func() { dialHook.Store(nil) })
}

func holdHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		_, _ = io.Copy(io.Discard, r.Body)
	})
}

func TestDialExpiredDeadlineSendsNothing(t *testing.T) {
	s, requests := serverWithAgent(t, time.Minute, holdHandler())
	ctx := deadline.With(context.Background(), time.Now().Add(-time.Second))
	conn, err := s.Dial(ctx, "agent", "example.com:80")
	if conn != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("conn=%v err=%v, want a deadline error", conn, err)
	}
	time.Sleep(50 * time.Millisecond)
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the agent", got)
	}
	if n := openTunnels(s); n != 0 {
		t.Fatalf("%d tunnel slots are taken", n)
	}
}

func TestDialTimeoutIsADeadlineError(t *testing.T) {
	s, _ := serverWithAgent(t, 150*time.Millisecond, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done() // Never answers.
	}))
	start := time.Now()
	conn, err := s.Dial(context.Background(), "agent", "example.com:80")
	if conn != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("conn=%v err=%v, want a deadline error", conn, err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("took %v", d)
	}
	if n := openTunnels(s); n != 0 {
		t.Fatalf("%d tunnel slots are taken", n)
	}
}

func TestDialClientLeavingIsNotADeadlineError(t *testing.T) {
	s, _ := serverWithAgent(t, time.Minute, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	_, err := s.Dial(ctx, "agent", "example.com:80")
	if !errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the client's cancellation", err)
	}
	if n := openTunnels(s); n != 0 {
		t.Fatalf("%d tunnel slots are taken", n)
	}
}

func TestDialTimerFiringAsTheReplyArrivesFailsTheTunnel(t *testing.T) {
	s, _ := serverWithAgent(t, 300*time.Millisecond, holdHandler())
	end := time.Now().Add(300 * time.Millisecond)
	// The reply comes in time, and the timer fires before Dial looks.
	setDialHook(t, func() { time.Sleep(time.Until(end) + 100*time.Millisecond) })
	conn, err := s.Dial(context.Background(), "agent", "example.com:80")
	if conn != nil {
		conn.Close()
		t.Fatal("a tunnel with a canceled context was returned")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want a deadline error", err)
	}
	if n := openTunnels(s); n != 0 {
		t.Fatalf("%d tunnel slots are taken", n)
	}
}

func TestRegistrationTimeoutIsADeadlineError(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	connected, _, err := runOnce(context.Background(), ClientOptions{Address: ts.URL, Roots: roots, ConnectTimeout: 100 * time.Millisecond})
	if connected || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("connected=%v err=%v, want a deadline error", connected, err)
	}
}

func TestRegistrationClientLeavingIsNotADeadlineError(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	_, _, err := runOnce(ctx, ClientOptions{Address: ts.URL, Roots: roots, ConnectTimeout: time.Minute})
	if !errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the cancellation", err)
	}
}

func TestRegistrationTimerFiringAsTheReplyArrivesFails(t *testing.T) {
	address := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	end := time.Now().Add(300 * time.Millisecond)
	hook := func() { time.Sleep(time.Until(end) + 100*time.Millisecond) }
	registerHook.Store(&hook)
	defer registerHook.Store(nil)
	connected, stopped, err := runOnce(context.Background(), ClientOptions{Address: address, Username: "agent", Password: "secret", ConnectTimeout: 300 * time.Millisecond})
	if connected || stopped || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("connected=%v stopped=%v err=%v, want a deadline error", connected, stopped, err)
	}
}

// TestRemoveReachesAnAgentThatHasAllItsTunnelsOpen checks that the request to
// exit finds a stream on a link whose tunnels are all open, so that the agent
// exits at once and does not keep reconnecting.
func TestRemoveReachesAnAgentThatHasAllItsTunnelsOpen(t *testing.T) {
	s, exited := startLinkAgent(t, linkOptions{Agent: advanced.AgentLinkConfig{MaxTunnels: 2}}, holdHandler())
	_ = dial(t, s, "example.com:80")
	_ = dial(t, s, "example.com:80")
	// The agent's limit holds: a third tunnel is refused.
	if _, err := s.Dial(context.Background(), "agent", "example.com:80"); err == nil {
		t.Fatal("a third tunnel opened")
	}
	start := time.Now()
	s.Remove("agent")
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("the agent exited with %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the agent did not exit")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the agent took %v to exit", d)
	}
}
