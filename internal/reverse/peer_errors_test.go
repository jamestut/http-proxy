package reverse

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/peerhttp/peertest"
)

// The errors of an HTTP/2 connection quote what the peer sent, such as the debug
// data of a GOAWAY and a header that is not valid. None of it may be in what is
// logged.

// The agent registers with a reverse proxy that misbehaves. The warning that
// the agent logs for each failed attempt has none of it, and the attempts are
// still counted as one failure.
func TestRegistrationErrorsHaveNothingTheReverseProxySent(t *testing.T) {
	for _, mode := range peertest.Modes {
		t.Run(mode.String(), func(t *testing.T) {
			address := "http://" + peertest.Listen(t, mode)
			connected, stopped, err := runOnce(context.Background(), ClientOptions{Address: address, Username: "agent", Password: "secret", ConnectTimeout: 5 * time.Second})
			if err == nil || connected || stopped {
				t.Fatalf("runOnce = %v, %v, %v", connected, stopped, err)
			}
			if strings.Contains(err.Error(), "secret") {
				t.Errorf("the error has what the reverse proxy sent: %v", err)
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
			tr := &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}}
			defer tr.CloseIdleConnections()
			pr, pw := io.Pipe()
			defer pw.Close()
			req, err := http.NewRequest(http.MethodPost, address, pr)
			if err != nil {
				t.Fatal(err)
			}
			req.SetBasicAuth("agent", "secret")
			resp, err := tr.RoundTrip(req)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("registration: %v %v", resp, err)
			}
			defer resp.Body.Close()
			go func() {
				_ = peertest.Serve(struct {
					io.Reader
					io.Writer
				}{resp.Body, pw}, mode)
				// The agent is gone after its answer, as a peer that closes
				// the link would be.
				if mode == peertest.GoAway {
					pw.Close()
				}
			}()
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				s.mu.Lock()
				connected := s.sessions["agent"] != nil
				s.mu.Unlock()
				if connected {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("the agent did not connect")
				}
			}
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

// The carrier of the link gives the HTTP/2 server on it, which logs what it
// gets, the errors of the stream without what the peer put in them.
func TestCarrierReadErrorsHaveNothingThePeerSent(t *testing.T) {
	goAway := http2.GoAwayError{LastStreamID: 1, ErrCode: http2.ErrCodeNo, DebugData: "secret"}
	c := newCarrier(errReader{goAway}, io.Discard)
	_, err := c.Read(make([]byte, 1))
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("Read error = %v", err)
	}
	c = newCarrier(errReader{io.EOF}, io.Discard)
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("Read error = %v, want io.EOF", err)
	}
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }
func (r errReader) Close() error             { return nil }
