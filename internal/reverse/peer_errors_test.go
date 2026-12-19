package reverse

import (
	"context"
	"strings"
	"testing"
	"time"

	"http-proxy/internal/peerhttp/peertest"
)

// The errors of an HTTP/2 connection quote what the peer sent, such as the debug
// data of a GOAWAY and a header that is not valid. None of it may be in what is
// logged.

// The agent registers with a reverse proxy that misbehaves. The warning that
// the agent logs for each failed attempt has none of it, and the attempts are
// still counted as one failure.
func TestRegistrationErrorsHaveNothingTheReverseProxySent(t *testing.T) {
	for name, tc := range map[string]struct{ reply, want string }{
		"reason":           {"HTTP/1.1 503 secret bytes\r\nContent-Length: 6\r\n\r\nsecret", "registration failed: 503 Service Unavailable"},
		"not HTTP":         {"secret bytes\r\n\r\n", "registration failed: malformed HTTP response"},
		"bad header":       {"HTTP/1.1 101 OK\r\nsecret bytes\r\n\r\n", "registration failed: malformed HTTP response"},
		"long header":      {"HTTP/1.1 101 OK\r\nX: " + strings.Repeat("secret", 20<<10) + "\r\n\r\n", "registration failed: response headers larger than 64 KiB"},
		"another protocol": {"HTTP/1.1 101 OK\r\nConnection: Upgrade\r\nUpgrade: secret\r\n\r\n", "registration failed: the server switched to another protocol"},
		"another server":   {"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", "registration failed: 404 Not Found"},
	} {
		t.Run(name, func(t *testing.T) {
			address := connectProxy(t, tc.reply).String()
			connected, stopped, err := runOnce(context.Background(), ClientOptions{Address: address, Username: "agent", Password: "secret", ConnectTimeout: 5 * time.Second})
			if err == nil || err.Error() != tc.want || connected || stopped {
				t.Fatalf("runOnce = %v, %v, %v, want %q", connected, stopped, err, tc.want)
			}

			logger, logs, clock := testLoggerClock(t)
			ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
			defer cancel()
			_ = Run(ctx, func() ClientOptions {
				return ClientOptions{Address: address, Username: "agent", Password: "secret", ConnectTimeout: 5 * time.Second, RetryDelay: 20 * time.Millisecond, Log: logger}
			})
			if strings.Contains(logs.String(), "secret") {
				t.Errorf("the log has what the reverse proxy sent:\n%s", logs)
			}
			// One warning in full, and the others counted.
			if n := strings.Count(logs.String(), "[warn]"); n != 1 {
				t.Errorf("%d warnings, want 1:\n%s", n, logs)
			}
			clock.Advance(time.Minute)
			if !strings.Contains(logs.String(), " more events happened)") {
				t.Errorf("no count of the later warnings:\n%s", logs)
			}
		})
	}
}

// The reverse proxy opens a tunnel through an agent that misbehaves.
func TestDialErrorsHaveNothingTheAgentSent(t *testing.T) {
	for _, mode := range peertest.Modes {
		t.Run(mode.String(), func(t *testing.T) {
			s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, nil)
			defer s.Close()
			address := startH2CServer(t, s.Handler())

			// The agent: registers, and then serves HTTP/2 on the stream.
			c := registerRaw(t, address)
			go func() {
				_ = peertest.Serve(c, mode)
				// The agent is gone after its answer, as a peer that closes
				// the link would be.
				if mode == peertest.GoAway {
					c.Close()
				}
			}()
			waitRegistered(t, s)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := s.Dial(ctx, "agent", "example.com:80")
			if err == nil {
				conn.Close()
				t.Fatal("Dial worked")
			}
			if strings.Contains(err.Error(), "secret") {
				t.Errorf("the error has what the agent sent: %v", err)
			}
		})
	}
}
