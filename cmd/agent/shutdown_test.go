package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"http-proxy/internal/logging"
	"http-proxy/internal/proxy"
	"http-proxy/internal/reverse"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// A tunnel that is open on the link when the agent stops is closed, and its
// access log line is written before the agent returns.
func TestShutdownWritesTheLineOfAnOpenTunnel(t *testing.T) {
	out := new(lockedBuffer)
	log, err := logging.Open(logging.Config{Level: slog.LevelInfo, Access: logging.AccessConfig{Enabled: true}}, out)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()

	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	target := echo.Addr().String()

	server := reverse.NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, log)
	defer server.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: server.Handler(), Protocols: protocols}
	go srv.Serve(ln)
	defer srv.Close()

	var current atomic.Pointer[proxy.Config]
	current.Store(&proxy.Config{})
	handler := proxy.NewProxyHandler(&current, log)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- reverse.Run(ctx, func() reverse.ClientOptions {
			return reverse.ClientOptions{Address: "http://" + ln.Addr().String(), Username: "agent", Password: "secret", RetryDelay: 10 * time.Millisecond, Handler: handler, Log: log}
		})
	}()

	var tunnel net.Conn
	for deadline := time.Now().Add(5 * time.Second); tunnel == nil; time.Sleep(10 * time.Millisecond) {
		dialCtx, dialCancel := context.WithTimeout(context.Background(), time.Second)
		tunnel, _ = server.Dial(dialCtx, "agent", target)
		dialCancel()
		if tunnel == nil && time.Now().After(deadline) {
			t.Fatal("the agent did not connect")
		}
	}
	defer tunnel.Close()
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(out.String(), ` 200 open route=(direct)`); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no open line:\n%s", out)
		}
	}

	cancel()
	select {
	case err := <-done:
		if err != nil && err != context.Canceled {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
	// No waiting: the line is there when Run returns.
	if got := out.String(); !strings.Contains(got, ` 200 sent=0 received=0 duration=`) {
		t.Errorf("no close line when Run returned:\n%s", got)
	}
	if strings.Contains(out.String(), "[warn]") && strings.Contains(out.String(), "still running") {
		t.Errorf("warned about a running request:\n%s", out)
	}
}
