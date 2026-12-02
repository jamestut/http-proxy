package reverse

import (
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/advanced"
)

// linkOptions are the settings of a test that runs a reverse proxy and an
// agent against each other.
type linkOptions struct {
	// Reverse and Agent are the settings of each side. A zero value stands for
	// the defaults.
	Reverse, Agent advanced.AgentLinkConfig
}

// startLink runs a reverse proxy, with the agent port set up as the reverse
// proxy program sets it up, and an agent that serves handler. It returns once
// the agent is connected.
func startLink(t *testing.T, o linkOptions, handler http.Handler) *Server {
	t.Helper()
	s, _ := startLinkAgent(t, o, handler)
	return s
}

// startLinkAgent is startLink, and also returns the channel that receives the
// result of Run when the agent stops.
func startLinkAgent(t *testing.T, o linkOptions, handler http.Handler) (*Server, <-chan error) {
	t.Helper()
	s := NewServer(func(u, p string) (string, bool) { return "agent", u == "agent" && p == "secret" }, time.Second, nil)
	s.SetAgentLink(o.Reverse)
	s.SetConnectTimeout(3 * time.Second)
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.EnableHTTP2 = true
	TuneAgentServer(ts.Config)
	ts.StartTLS()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, func() ClientOptions {
			return ClientOptions{Address: ts.URL, Username: "agent", Password: "secret", Roots: roots, RetryDelay: 10 * time.Millisecond, AgentLink: o.Agent, Handler: handler}
		})
	}()
	exited := make(chan error, 1)
	go func() {
		err := <-done
		exited <- err
		close(exited)
	}()
	t.Cleanup(func() {
		cancel()
		<-exited
		s.Close()
		ts.Close()
	})
	waitConnected(t, s)
	return s, exited
}

// dialHandler serves CONNECT requests by connecting to the destination over
// TCP, as the agent's proxy handler does.
func dialHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dst, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		f := w.(http.Flusher)
		f.Flush()
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(flushWriter{w, f}, dst); done <- struct{}{} }()
		go func() { _, _ = io.Copy(dst, r.Body); done <- struct{}{} }()
		<-done
		dst.Close()
		<-done
	})
}

// listenTCP serves each connection of a new listener with serve until the
// test ends, and returns the listener's address.
func listenTCP(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			go serve(c)
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
	return ln.Addr().String()
}

// stallingDestination accepts connections and never reads from them or writes
// to them.
func stallingDestination(t *testing.T) string {
	return listenTCP(t, func(net.Conn) {})
}

// sink accepts connections, reads all they send, and counts it.
func sink(t *testing.T) (string, *atomic.Int64) {
	var n atomic.Int64
	return listenTCP(t, func(c net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			m, err := c.Read(buf)
			n.Add(int64(m))
			if err != nil {
				return
			}
		}
	}), &n
}

// source sends size bytes to each connection that it accepts. A size of zero
// sends without end.
func source(t *testing.T, size int64) string {
	return listenTCP(t, func(c net.Conn) {
		chunk := make([]byte, 32<<10)
		for sent := int64(0); size == 0 || sent < size; sent += int64(len(chunk)) {
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	})
}

func dial(t *testing.T, s *Server, target string) net.Conn {
	t.Helper()
	// The context ends the tunnel, so it lasts until the test is over.
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	c, err := s.Dial(ctx, "agent", target)
	if err != nil {
		t.Fatalf("dial %s: %v", target, err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// writeCounting writes total bytes to c in small chunks from another goroutine
// and returns the number of bytes that the writes have handed over.
func writeCounting(c net.Conn, total int) *atomic.Int64 {
	var n atomic.Int64
	go func() {
		chunk := make([]byte, 4<<10)
		for sent := 0; sent < total; sent += len(chunk) {
			m, err := c.Write(chunk)
			n.Add(int64(m))
			if err != nil {
				return
			}
		}
	}()
	return &n
}

// settle waits until n stops growing.
func settle(t *testing.T, n *atomic.Int64) int64 {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	last := int64(-1)
	for time.Now().Before(deadline) {
		time.Sleep(400 * time.Millisecond)
		if cur := n.Load(); cur == last {
			return cur
		} else {
			last = cur
		}
	}
	t.Fatal("transfer never stalled")
	return 0
}

// TestStalledTunnelDoesNotBlockOthers checks that a tunnel whose destination
// stops reading, or whose client stops reading, does not stop other tunnels of
// the same agent. Without a connection window that has room for every tunnel,
// the data that the stalled tunnel holds unread uses up the window that all
// tunnels share.
func TestStalledTunnelDoesNotBlockOthers(t *testing.T) {
	const transfer = 8 << 20
	t.Run("upload", func(t *testing.T) {
		s := startLink(t, linkOptions{}, dialHandler())
		stalled := dial(t, s, stallingDestination(t))
		sinkAddr, received := sink(t)
		// More than any buffer between the client and the destination holds.
		sent := writeCounting(stalled, 64<<20)
		if got := settle(t, sent); got < 1<<20 {
			t.Fatalf("the stalled tunnel took only %d bytes", got)
		}
		other := dial(t, s, sinkAddr)
		go func() { _, _ = io.CopyN(other, zeroReader{}, transfer) }()
		deadline := time.Now().Add(10 * time.Second)
		for received.Load() < transfer {
			if time.Now().After(deadline) {
				t.Fatalf("another tunnel moved %d of %d bytes while one tunnel was stalled", received.Load(), transfer)
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	t.Run("download", func(t *testing.T) {
		s := startLink(t, linkOptions{}, dialHandler())
		// This client never reads what its destination sends.
		_ = dial(t, s, source(t, 0))
		time.Sleep(time.Second)
		other := dial(t, s, source(t, transfer))
		n, err := io.Copy(io.Discard, io.LimitReader(other, transfer))
		if err != nil || n != transfer {
			t.Fatalf("another tunnel moved %d of %d bytes while one tunnel was stalled: %v", n, transfer, err)
		}
	})
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// TestTunnelBufferLimitsBufferedData checks that a tunnel whose destination
// does not read takes only about tunnel_buffer of data, and so does a tunnel
// whose client does not read.
func TestTunnelBufferLimitsBufferedData(t *testing.T) {
	const slack = 64 << 10
	for _, kib := range []int{64, 256} {
		link := advanced.AgentLinkConfig{MaxTunnels: 4, TunnelBuffer: kib}
		window := int64(kib) << 10
		t.Run("destination does not read", func(t *testing.T) {
			// The agent reads nothing from the tunnel.
			s := startLink(t, linkOptions{Reverse: link, Agent: link}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			c := dial(t, s, "example.com:80")
			got := settle(t, writeCounting(c, 4<<20))
			if got < window || got > window+slack {
				t.Errorf("tunnel_buffer %d KiB: the client could send %d bytes, want about %d", kib, got, window)
			}
		})
		t.Run("client does not read", func(t *testing.T) {
			var written atomic.Int64
			s := startLink(t, linkOptions{Reverse: link, Agent: link}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				f := w.(http.Flusher)
				f.Flush()
				// The tunnel that startLink opens to see the agent connected
				// is not the one that is measured.
				if r.Host != "unread.test:80" {
					return
				}
				chunk := make([]byte, 4<<10)
				for range 1024 {
					n, err := w.Write(chunk)
					f.Flush()
					written.Add(int64(n))
					if err != nil {
						return
					}
				}
			}))
			_ = dial(t, s, "unread.test:80")
			got := settle(t, &written)
			if got < window || got > window+slack {
				t.Errorf("tunnel_buffer %d KiB: the agent could send %d bytes, want about %d", kib, got, window)
			}
		})
	}
}

// TestMaxTunnelsLowerLimitWins checks that the reverse proxy and the agent each
// limit the open tunnels, and that the lower limit applies.
func TestMaxTunnelsLowerLimitWins(t *testing.T) {
	hold := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		_, _ = io.Copy(io.Discard, r.Body)
	})
	for _, tc := range []struct {
		name           string
		reverse, agent int
		want           string
	}{
		{"reverse proxy lower", 2, 250, "already has 2 open tunnels, the limit of advanced.agent_link.max_tunnels"},
		{"agent lower", 250, 2, "refused the tunnel: it has reached the limit of its advanced.agent_link.max_tunnels"},
		{"reverse proxy lower than agent", 2, 3, "already has 2 open tunnels, the limit of advanced.agent_link.max_tunnels"},
		{"agent lower than reverse proxy", 3, 2, "refused the tunnel: it has reached the limit of its advanced.agent_link.max_tunnels"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startLink(t, linkOptions{
				Reverse: advanced.AgentLinkConfig{MaxTunnels: tc.reverse},
				Agent:   advanced.AgentLinkConfig{MaxTunnels: tc.agent},
			}, hold)
			first := dial(t, s, "example.com:80")
			_ = dial(t, s, "example.com:80")
			start := time.Now()
			_, err := s.Dial(context.Background(), "agent", "example.com:80")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("third tunnel: error = %v, want one containing %q", err, tc.want)
			}
			if took := time.Since(start); took > time.Second {
				t.Errorf("the limit took %v to apply", took)
			}
			// Closing a tunnel frees its slot. The agent frees its own a moment
			// later.
			first.Close()
			deadline := time.Now().Add(3 * time.Second)
			for {
				c, err := s.Dial(context.Background(), "agent", "example.com:80")
				if err == nil {
					c.Close()
					return
				}
				if time.Now().After(deadline) {
					t.Fatalf("tunnel after a close: %v", err)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

// TestTunnelSlotIsFreeWhenStreamEnds checks that a tunnel that the agent ends
// frees its slot although nobody closes the connection.
func TestTunnelSlotIsFreeWhenStreamEnds(t *testing.T) {
	var ends atomic.Bool
	s := startLink(t, linkOptions{Reverse: advanced.AgentLinkConfig{MaxTunnels: 1}}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		if ends.Load() {
			return
		}
		<-r.Context().Done()
	}))
	first := dial(t, s, "example.com:80")
	if _, err := s.Dial(context.Background(), "agent", "example.com:80"); err == nil {
		t.Fatal("a second tunnel opened at the limit")
	}
	// The agent ends the first tunnel, which the caller leaves open.
	first.Close()
	ends.Store(true)
	second, err := s.Dial(context.Background(), "agent", "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	// The agent ends this one.
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err := s.Dial(context.Background(), "agent", "example.com:80")
		if err == nil {
			c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the slot of an ended tunnel stays taken: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestMaxTunnelsAppliesToNewRequestsOnReload checks that a changed limit
// applies to the connection that already exists.
func TestMaxTunnelsAppliesToNewRequestsOnReload(t *testing.T) {
	s := startLink(t, linkOptions{Reverse: advanced.AgentLinkConfig{MaxTunnels: 1}}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	_ = dial(t, s, "example.com:80")
	if _, err := s.Dial(context.Background(), "agent", "example.com:80"); err == nil {
		t.Fatal("a second tunnel opened at the limit")
	}
	s.SetAgentLink(advanced.AgentLinkConfig{MaxTunnels: 2})
	_ = dial(t, s, "example.com:80")
	s.SetAgentLink(advanced.AgentLinkConfig{MaxTunnels: 1})
	if _, err := s.Dial(context.Background(), "agent", "example.com:80"); err == nil {
		t.Fatal("a third tunnel opened above the lowered limit")
	}
}

// clientSettings reads the HTTP/2 frames that a client sends, up to its first
// request, and returns the initial stream window it announces and the increase
// of the connection window.
func clientSettings(t *testing.T, conn net.Conn) (initialWindow, connUpdate uint32) {
	t.Helper()
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(conn, preface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(io.Discard, conn)
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if v, ok := f.Value(http2.SettingInitialWindowSize); ok {
				initialWindow = v
			}
		case *http2.WindowUpdateFrame:
			if f.StreamID == 0 {
				connUpdate = f.Increment
			}
		case *http2.HeadersFrame:
			return initialWindow, connUpdate
		}
	}
}

// TestAgentOuterWindowsAreLargest checks the receive windows that the agent
// announces on the connection that carries its registration.
func TestAgentOuterWindowsAreLargest(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = Run(ctx, func() ClientOptions {
			return ClientOptions{Address: "http://" + ln.Addr().String(), Username: "agent", Password: "secret", ConnectTimeout: time.Second, RetryDelay: time.Second}
		})
	}()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	window, update := clientSettings(t, conn)
	// The stream window is the setting, and the connection window is the
	// initial window plus the update.
	if window != 1<<31-1 || update+65535 != 1<<31-1 {
		t.Errorf("stream window %d, connection update %d; want the HTTP/2 maximum", window, update)
	}
}

// TestAgentServerWindowsAreLargest checks the receive windows that the agent
// port announces to an agent.
func TestAgentServerWindowsAreLargest(t *testing.T) {
	s := NewServer(func(string, string) (string, bool) { return "", false }, time.Second, nil)
	defer s.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: s.Handler(), Protocols: protocols, HTTP2: &http.HTTP2Config{}}
	TuneAgentServer(srv)
	go srv.Serve(ln)
	defer srv.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	var out bytes.Buffer
	out.WriteString(http2.ClientPreface)
	fr := http2.NewFramer(&out, nil)
	fr.WriteSettings()
	conn.Write(out.Bytes())
	in := http2.NewFramer(io.Discard, conn)
	var window, update uint32
	for window == 0 || update == 0 {
		f, err := in.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if v, ok := f.Value(http2.SettingInitialWindowSize); ok {
				window = v
			}
		case *http2.WindowUpdateFrame:
			if f.StreamID == 0 {
				update = f.Increment
			}
		}
	}
	if window != 1<<31-1 || update+65535 != 1<<31-1 {
		t.Errorf("stream window %d, connection update %d; want the HTTP/2 maximum", window, update)
	}
}
