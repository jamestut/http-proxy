package reverse

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"http-proxy/internal/advanced"
)

// A peer that has not logged in cannot make the server hold what it sends: the
// server stops reading at pending_buffer, and closes the connection.
func TestUnauthenticatedPeerCannotParkData(t *testing.T) {
	log, _ := testLogger(t)
	s := NewServer(func(u, p string) (string, bool) { return "agent", false }, time.Second, log)
	defer s.Close()
	address, _ := serveAgents(t, s, log, func(l *advanced.ListenersConfig) { l.AuthTimeout, l.PendingBuffer = 500*time.Millisecond, 96 })
	const registration = "POST /_reverse/register HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: reverse-agent-h2\r\n"
	for _, tc := range []struct {
		name, request string
		status        int
	}{
		{"no credentials", registration + "\r\n", http.StatusUnauthorized},
		{"endless body", registration + "Transfer-Encoding: chunked\r\n\r\nffffffff\r\n", http.StatusUnauthorized},
		{"no upgrade", "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4294967296\r\n\r\n", http.StatusUpgradeRequired},
		{"endless headers", registration + "X-Padding: ", http.StatusRequestHeaderFieldsTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.Dial("tcp", address)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.WriteString(conn, tc.request); err != nil {
				t.Fatal(err)
			}
			closed := make(chan struct{})
			go func() {
				defer close(closed)
				data := bytes.Repeat([]byte("a"), 16<<10)
				for {
					if _, err := conn.Write(data); err != nil {
						return
					}
				}
			}()
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil || resp.StatusCode != tc.status {
				t.Errorf("reply = %v, %v, want %d", resp, err, tc.status)
			}
			select {
			case <-closed:
			case <-time.After(5 * time.Second):
				t.Error("the connection stayed open")
			}
		})
	}
}

// pending_buffer ends when the agent logs in, so its tunnels carry any amount.
func TestAgentTunnelCarriesMoreThanThePendingBuffer(t *testing.T) {
	log, out := testLogger(t)
	s := NewServer(func(u, p string) (string, bool) { return "agent", u == "agent" && p == "secret" }, time.Second, log)
	s.SetConnectTimeout(3 * time.Second)
	address, _ := serveAgents(t, s, log, func(l *advanced.ListenersConfig) { l.PendingBuffer = 96 })
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		f := w.(http.Flusher)
		f.Flush()
		_, _ = io.Copy(flushWriter{w, f}, r.Body)
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, func() ClientOptions {
			return ClientOptions{Address: "http://" + address, Username: "agent", Password: "secret", RetryDelay: 10 * time.Millisecond, Handler: echo}
		})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		s.Close()
	})
	waitConnected(t, s)
	conn, err := s.Dial(context.Background(), "agent", "destination.example:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	want := bytes.Repeat([]byte("0123456789abcdef"), 4<<20/16)
	go func() { _, _ = conn.Write(want) }()
	got := make([]byte, len(want))
	read := make(chan error, 1)
	go func() { _, err := io.ReadFull(conn, got); read <- err }()
	select {
	case err := <-read:
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("echo: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the echo stalled:\n%s", out)
	}
	if strings.Contains(out.String(), "closed:") {
		t.Errorf("the log has a closed connection:\n%s", out)
	}
}
