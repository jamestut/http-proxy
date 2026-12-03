package reverse

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"http-proxy/internal/advanced"
	"http-proxy/internal/configfile"
	"http-proxy/internal/listen"
	"http-proxy/internal/listen/listentest"
	"http-proxy/internal/logging"
)

// cappedAgentServer serves s on a plain listener that is set up as the reverse
// proxy program sets up the one for agents.
func cappedAgentServer(t *testing.T, s *Server, log *logging.Logger) string {
	t.Helper()
	addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(listentest.FreePort(t)))
	settings := advanced.ListenersConfig{
		AuthTimeout: time.Minute, HeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute,
		PingIdle: 30 * time.Second, PingTimeout: 15 * time.Second,
	}
	g, err := listen.Open(listen.Options{Field: "agent_listener.listen", Scheme: "HTTP", Route: agentRoute, AuthTimeout: settings.AuthTimeout, PendingReadLimit: AgentPendingReadLimit}, configfile.Listen{Addrs: []netip.AddrPort{addr}}, log)
	if err != nil {
		t.Fatal(err)
	}
	srv := listen.NewServer(s.Handler(), settings, log)
	TuneAgentServer(srv)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.Serve(ctx, srv, false) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	for range 100 {
		if c, err := net.Dial("tcp", addr.String()); err == nil {
			c.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return addr.String()
}

// A peer that never reads the reply and keeps sending the body of its request
// is closed at the limit, whether the reply is the handler's or one that
// net/http writes without calling it.
func TestUnreadRejectionCannotParkData(t *testing.T) {
	large := strings.Repeat("a", 3000)
	for _, tc := range []struct {
		name   string
		fields []hpack.HeaderField
	}{
		{"unauthorized", nil},
		{"headers too large", func() (fields []hpack.HeaderField) {
			// Repeats of one field take little to send.
			for range 30 {
				fields = append(fields, hpack.HeaderField{Name: "x-large", Value: large})
			}
			return fields
		}()},
		{"invalid headers", []hpack.HeaderField{{Name: "connection", Value: "keep-alive"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log, out := testLogger(t)
			s := NewServer(func(u, p string) (string, bool) { return "agent", false }, time.Second, log)
			defer s.Close()
			conn, err := net.Dial("tcp", cappedAgentServer(t, s, log))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			var block bytes.Buffer
			enc := hpack.NewEncoder(&block)
			for _, f := range append([]hpack.HeaderField{
				{Name: ":method", Value: "POST"}, {Name: ":scheme", Value: "http"},
				{Name: ":authority", Value: "agents"}, {Name: ":path", Value: "/"},
			}, tc.fields...) {
				if err := enc.WriteField(f); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
				t.Fatal(err)
			}
			framer := http2.NewFramer(conn, conn)
			// A window of zero keeps the server from sending the reply's body.
			if err := framer.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}); err != nil {
				t.Fatal(err)
			}
			if err := framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true}); err != nil {
				t.Fatal(err)
			}
			data := make([]byte, 16<<10)
			sent := 0
			for ; sent < 16<<20; sent += len(data) {
				if err = framer.WriteData(1, false, data); err != nil {
					break
				}
			}
			if err == nil {
				t.Fatalf("the server took %d bytes and left the connection open", sent)
			}
			waitForLog(t, out, `route=(agent) error="closed: sent more than 128 KiB without an accepted request"`, 1)
		})
	}
}

// The limit ends when the agent logs in, so its tunnels carry any amount.
func TestAgentTunnelCarriesMoreThanThePendingLimit(t *testing.T) {
	log, out := testLogger(t)
	s := NewServer(func(u, p string) (string, bool) { return "agent", u == "agent" && p == "secret" }, time.Second, log)
	s.SetConnectTimeout(3 * time.Second)
	address := cappedAgentServer(t, s, log)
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
}
