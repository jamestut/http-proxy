package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// h2cClient connects to the h2c server at address and returns the HTTP/2
// client connection.
func h2cClient(t *testing.T, address string) *http2.ClientConn {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close() })
	return cc
}

func setConnectH2Hook(t *testing.T, hook func()) {
	t.Helper()
	connectH2Hook.Store(&hook)
	t.Cleanup(func() { connectH2Hook.Store(nil) })
}

func TestConnectH2ExpiredDeadlineSendsNothing(t *testing.T) {
	var requests atomic.Int32
	address := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1) }), false, nil)
	cc := h2cClient(t, address)
	conn, err := connectH2(context.Background(), cc, nil, "example.com:80", time.Now().Add(-time.Second))
	if conn != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("conn=%v err=%v, want a deadline error", conn, err)
	}
	time.Sleep(50 * time.Millisecond)
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the upstream", got)
	}
}

func TestConnectH2TimeoutIsADeadlineError(t *testing.T) {
	address := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done() // Never answers.
	}), false, nil)
	cc := h2cClient(t, address)
	start := time.Now()
	conn, err := connectH2(context.Background(), cc, nil, "example.com:80", time.Now().Add(150*time.Millisecond))
	if conn != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("conn=%v err=%v, want a deadline error", conn, err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestConnectH2ClientLeavingIsNotADeadlineError(t *testing.T) {
	address := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}), false, nil)
	cc := h2cClient(t, address)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	_, err := connectH2(ctx, cc, nil, "example.com:80", time.Now().Add(time.Minute))
	if !errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the client's cancellation", err)
	}
}

func TestConnectH2TimerFiringAsTheReplyArrivesFailsTheTunnel(t *testing.T) {
	address := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		_, _ = io.Copy(io.Discard, r.Body)
	}), false, nil)
	cc := h2cClient(t, address)
	end := time.Now().Add(300 * time.Millisecond)
	// The reply comes in time, and the timer fires before the caller looks.
	setConnectH2Hook(t, func() { time.Sleep(time.Until(end) + 100*time.Millisecond) })
	conn, err := connectH2(context.Background(), cc, nil, "example.com:80", end)
	if conn != nil {
		conn.Close()
		t.Fatal("a tunnel with a canceled context was returned")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want a deadline error", err)
	}
}
