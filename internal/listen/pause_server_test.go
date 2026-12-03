package listen

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"http-proxy/internal/advanced"
	"http-proxy/internal/listen/listentest"
)

// Tests of the servers that NewServer and a group with a pending buffer make,
// over plain HTTP/1.1, h2c, and HTTP/1.1 and HTTP/2 over TLS.

const pauseSmallest = advanced.MinPendingBuffer << 10

type pauseProtocol struct {
	name    string
	tls, h2 bool
}

var pauseProtocols = []pauseProtocol{
	{"http1", false, false},
	{"http1-tls", true, false},
	{"h2c", false, true},
	{"h2-tls", true, true},
}

func (p pauseProtocol) transport() http.RoundTripper {
	insecure := &tls.Config{InsecureSkipVerify: true} // Test certificate.
	switch {
	case p.h2 && p.tls:
		return &http2.Transport{TLSClientConfig: insecure}
	case p.h2:
		return &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, address string, _ *tls.Config) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}}
	case p.tls:
		return &http.Transport{TLSClientConfig: insecure, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}
	}
	return &http.Transport{}
}

func (p pauseProtocol) url(address, path string) string {
	if p.tls {
		return "https://" + address + path
	}
	return "http://" + address + path
}

// dial opens a connection that speaks the protocol, and returns the TCP
// connection below it too.
func (p pauseProtocol) dial(t *testing.T, address string) (net.Conn, *net.TCPConn) {
	t.Helper()
	raw, err := net.Dial("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	tcp := raw.(*net.TCPConn)
	if !p.tls {
		return tcp, tcp
	}
	next := "http/1.1"
	if p.h2 {
		next = "h2"
	}
	conn := tls.Client(tcp, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{next}}) // Test certificate.
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, tcp
}

type pauseListener struct {
	net.Listener
	conns *sync.Map
}

func (l pauseListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	counted := &rawCounter{TCPConn: conn.(*net.TCPConn)}
	l.conns.Store(conn.RemoteAddr().String(), counted)
	return counted, nil
}

type pauseGroup struct {
	g       *Group
	address string
	logged  func() string
	conns   sync.Map
	cancel  context.CancelFunc
	done    chan struct{}
}

// raw returns the socket of the connection from client, which counts what is
// read from it.
func (s *pauseGroup) raw(t *testing.T, client string) *rawCounter {
	t.Helper()
	for range 300 {
		if c, ok := s.conns.Load(client); ok {
			return c.(*rawCounter)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no connection from %s was accepted", client)
	return nil
}

func (s *pauseGroup) idle(t *testing.T) {
	t.Helper()
	pauseWaitCounts(t, &s.g.conLimits, 0, 0, 5*time.Second)
}

// pauseSettings has the smallest pending buffer's server settings, with the
// default HTTP/2 windows.
func pauseSettings() advanced.ListenersConfig {
	cfg := authLimits()
	cfg.AuthTimeout = 20 * time.Second
	cfg.StreamBuffer, cfg.ConnectionBuffer = advanced.DefaultStreamBuffer, advanced.DefaultConnectionBuffer
	return cfg
}

func pauseServe(t *testing.T, useTLS bool, cfg advanced.ListenersConfig, limits Limits, handler http.HandlerFunc) *pauseGroup {
	t.Helper()
	log, logged := debugLogger(t)
	s := &pauseGroup{logged: logged, address: local(listentest.FreePort(t)), done: make(chan struct{})}
	g, err := open(Options{Field: "listen", Scheme: "HTTP", AuthTimeout: cfg.AuthTimeout, Limits: limits}, listed(t, s.address), log, func(network, address string) (net.Listener, error) {
		ln, err := net.Listen(network, address)
		if err != nil {
			return nil, err
		}
		return pauseListener{ln, &s.conns}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	s.g = g
	srv := NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/settle" {
			if r.Header.Get("X-Accept") != "" {
				MarkAccepted(r.Context())
			} else {
				CloseAfterReply(w)
			}
			io.WriteString(w, "ok")
			return
		}
		handler(w, r)
	}), cfg, log)
	if useTLS {
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}}
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	go func() {
		defer close(s.done)
		_ = g.Serve(ctx, srv, useTLS)
	}()
	t.Cleanup(func() {
		cancel()
		<-s.done
		pauseNoGoroutines(t)
	})
	waitDialable(t, s.address)
	s.settle(t, s.address)
	return s
}

// settle waits until the connections that found address open are gone, like the
// function of the same name, with a request that no test handler sees.
func (s *pauseGroup) settle(t *testing.T, address string) {
	t.Helper()
	last := dialLimited(t, address)
	if !last.get("/settle") {
		t.Fatal("no reply")
	}
	last.conn.Close()
	s.idle(t)
}

// pauseStable waits until raw has read want bytes, and checks that it reads no
// more for a while.
func pauseStable(t *testing.T, raw *rawCounter, want int) {
	t.Helper()
	for range 500 {
		if raw.read.Load() >= int64(want) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if got := raw.read.Load(); got != int64(want) {
		t.Fatalf("read %d bytes from a pending connection, want %d", got, want)
	}
}

// The handler reads the body of a request that it has not accepted yet, as the
// HTTP/2 servers do on their own. Reading stops at the buffer, and the upload
// arrives intact once the request is accepted.
func TestPauseServerReadsNoMoreThanTheBufferWhileARequestIsPending(t *testing.T) {
	body := pauseData(3 << 20)
	want := fmt.Sprintf("%d %x <nil>", len(body), sha256.Sum256(body))
	for _, p := range pauseProtocols {
		for _, buffers := range []struct{ pending, window int }{{96, 64}, {96, 1024}, {128, 1024}, {512, 2097151}} {
			t.Run(fmt.Sprintf("%s/pending=%d/window=%d", p.name, buffers.pending, buffers.window), func(t *testing.T) {
				client := make(chan string, 1)
				accept := make(chan struct{})
				cfg := pauseSettings()
				cfg.StreamBuffer, cfg.ConnectionBuffer = buffers.window, buffers.window
				s := pauseServe(t, p.tls, cfg, Limits{PendingBuffer: buffers.pending << 10}, func(w http.ResponseWriter, r *http.Request) {
					result := make(chan string, 1)
					go func() {
						h := sha256.New()
						n, err := io.Copy(h, r.Body)
						result <- fmt.Sprintf("%d %x %v", n, h.Sum(nil), err)
					}()
					client <- r.RemoteAddr
					select {
					case <-accept:
					case <-time.After(10 * time.Second):
					}
					MarkAccepted(r.Context())
					io.WriteString(w, <-result)
				})
				transport := p.transport()
				answer := make(chan string, 1)
				go func() {
					hc := &http.Client{Transport: transport, Timeout: 15 * time.Second}
					resp, err := hc.Post(p.url(s.address, "/"), "application/octet-stream", bytes.NewReader(body))
					if err != nil {
						answer <- err.Error()
						return
					}
					defer resp.Body.Close()
					if (resp.ProtoMajor == 2) != p.h2 {
						answer <- resp.Proto
						return
					}
					data, err := io.ReadAll(resp.Body)
					if err != nil {
						answer <- err.Error()
						return
					}
					answer <- string(data)
				}()
				var raw *rawCounter
				select {
				case addr := <-client:
					raw = s.raw(t, addr)
				case got := <-answer:
					t.Fatalf("answered %q before the request reached the handler", got)
				}
				pauseStable(t, raw, buffers.pending<<10)
				close(accept)
				select {
				case got := <-answer:
					if got != want {
						t.Errorf("answer = %q, want %q", got, want)
					}
				case <-time.After(15 * time.Second):
					t.Fatal("the upload did not finish after acceptance")
				}
				transport.(interface{ CloseIdleConnections() }).CloseIdleConnections()
			})
		}
	}
}

// The largest headers that the servers take fit in the smallest buffers, so a
// request that has them can still log in.
func TestPauseLargestHeadersFitTheSmallestBuffers(t *testing.T) {
	for _, p := range pauseProtocols {
		t.Run(p.name, func(t *testing.T) {
			read := make(chan int64, 1)
			var s *pauseGroup
			cfg := pauseSettings()
			cfg.AuthTimeout = 5 * time.Second
			cfg.StreamBuffer, cfg.ConnectionBuffer = advanced.MinStreamBuffer, advanced.MinConnectionBuffer
			s = pauseServe(t, p.tls, cfg, Limits{PendingBuffer: pauseSmallest}, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Proxy-Authorization") != "Basic dXNlcjpwYXNz" {
					CloseAfterReply(w)
					WriteError(w, "login", http.StatusProxyAuthRequired)
					return
				}
				c, _ := s.conns.Load(r.RemoteAddr)
				read <- c.(*rawCounter).read.Load()
				MarkAccepted(r.Context())
				io.WriteString(w, "ok")
			})
			// The largest padding that is accepted, found from above.
			try := func(padding int) bool {
				if p.h2 {
					transport := p.transport()
					defer transport.(interface{ CloseIdleConnections() }).CloseIdleConnections()
					req, _ := http.NewRequest(http.MethodGet, p.url(s.address, "/"), nil)
					// Huffman coding would make "~" longer, so it is sent as it is.
					req.Header.Set("X-Padding", strings.Repeat("~", padding))
					req.Header.Set("Proxy-Authorization", "Basic dXNlcjpwYXNz")
					resp, err := (&http.Client{Transport: transport, Timeout: 10 * time.Second}).Do(req)
					if err != nil {
						// The client refuses to send more than the server
						// announced, if it has seen that, and the server
						// refuses a longer field otherwise.
						if strings.Contains(err.Error(), "larger than peer's advertised limit") || strings.Contains(err.Error(), "COMPRESSION_ERROR") {
							return false
						}
						t.Fatalf("padding %d: %v", padding, err)
					}
					defer resp.Body.Close()
					if resp.StatusCode == http.StatusRequestHeaderFieldsTooLarge {
						return false
					}
					if resp.StatusCode != http.StatusOK {
						t.Fatalf("padding %d: status %d", padding, resp.StatusCode)
					}
					return true
				}
				conn, _ := p.dial(t, s.address)
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				go func() {
					// A body follows at once, so that the server has more to read
					// than the header.
					_, _ = conn.Write([]byte("POST / HTTP/1.1\r\nHost: x\r\nX-Padding: " + strings.Repeat("~", padding) + "\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\nContent-Length: 65536\r\n\r\n" + strings.Repeat("b", 64<<10)))
				}()
				resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
				if err != nil {
					t.Fatalf("padding %d: %v", padding, err)
				}
				defer resp.Body.Close()
				if resp.StatusCode == http.StatusRequestHeaderFieldsTooLarge {
					return false
				}
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("padding %d: status %d", padding, resp.StatusCode)
				}
				return true
			}
			padding := 70 << 10
			if p.h2 {
				// The header list limit of the server.
				padding = 64<<10 + 320
			}
			for !try(padding) {
				padding -= 32
				if padding < 60<<10 {
					t.Fatal("headers of 60 KiB are refused")
				}
			}
			got := <-read
			t.Logf("%d bytes of padding: %d bytes read from the socket at acceptance, of %d", padding, got, pauseSmallest)
			if got > pauseSmallest {
				t.Errorf("read %d bytes before acceptance", got)
			}
			s.idle(t)
		})
	}
}

// pauseStall opens a connection that sends without end and is never accepted,
// and waits until the server has stopped reading it. closed is closed when the
// server closes the connection.
func pauseStall(t *testing.T, s *pauseGroup, p pauseProtocol, address string) (closed chan struct{}) {
	t.Helper()
	conn, tcp := p.dial(t, address)
	go func() {
		if p.h2 {
			if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
				return
			}
			framer := http2.NewFramer(conn, nil)
			if framer.WriteSettings() != nil {
				return
			}
			// Frames of an unknown type, which a server ignores.
			for framer.WriteRawFrame(0xff, 0, 0, make([]byte, 16<<10)) == nil {
			}
			return
		}
		if _, err := io.WriteString(conn, "POST /stall HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"); err != nil {
			return
		}
		chunk := []byte("4000\r\n" + strings.Repeat("a", 0x4000) + "\r\n")
		for {
			if _, err := conn.Write(chunk); err != nil {
				return
			}
		}
	}()
	closed = make(chan struct{})
	go func() {
		defer close(closed)
		_, _ = io.Copy(io.Discard, conn)
	}()
	raw := s.raw(t, tcp.LocalAddr().String())
	pauseStable(t, raw, pauseSmallest)
	buf := make([]byte, 1<<20)
	if stacks := string(buf[:runtime.Stack(buf, true)]); !strings.Contains(stacks, "(*trackedConn).waitForRoom(") {
		t.Fatalf("no read waits:\n%s", stacks)
	}
	return closed
}

// pauseStallHandler reads the body of a request without accepting it.
func pauseStallHandler(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/stall":
		_, _ = io.Copy(io.Discard, r.Body)
	case "/accept":
		MarkAccepted(r.Context())
	default:
		CloseAfterReply(w)
		WriteError(w, "login", http.StatusProxyAuthRequired)
		return
	}
	io.WriteString(w, "ok")
}

func pauseClosed(t *testing.T, closed chan struct{}, within time.Duration) {
	t.Helper()
	select {
	case <-closed:
	case <-time.After(within):
		t.Fatalf("the connection is still open after %v", within)
	}
}

func TestPauseAuthTimeoutClosesAStalledConnection(t *testing.T) {
	const timeout = time.Second
	// The protocols wait for their timeouts together.
	type stalled struct {
		name  string
		s     *pauseGroup
		ended chan time.Duration
	}
	var all []stalled
	for _, p := range pauseProtocols {
		s := pauseServe(t, p.tls, pauseSettings(), Limits{PendingBuffer: pauseSmallest}, pauseStallHandler)
		s.g.SetAuthTimeout(timeout)
		start := time.Now()
		closed := pauseStall(t, s, p, s.address)
		ended := make(chan time.Duration, 1)
		go func() {
			<-closed
			ended <- time.Since(start)
		}()
		all = append(all, stalled{p.name, s, ended})
	}
	for _, c := range all {
		select {
		case took := <-c.ended:
			if took < timeout || took > timeout+1500*time.Millisecond {
				t.Errorf("%s: closed after %v, want the auth timeout of %v", c.name, took, timeout)
			}
		case <-time.After(4 * time.Second):
			t.Fatalf("%s: the connection is still open", c.name)
		}
		pauseWaitCounts(t, &c.s.g.conLimits, 0, 0, 500*time.Millisecond)
		waitLogged(t, c.s.logged, "closed: no accepted request within 1s")
	}
	pauseNoGoroutines(t)
}

func TestPauseReloadRemovingAnAddressClosesAStalledConnection(t *testing.T) {
	for _, p := range pauseProtocols {
		t.Run(p.name, func(t *testing.T) {
			s := pauseServe(t, p.tls, pauseSettings(), Limits{PendingBuffer: pauseSmallest}, pauseStallHandler)
			second := local(listentest.FreePort(t))
			s.g.Reload(listed(t, s.address, second))
			waitDialable(t, second)
			s.settle(t, second)
			closed := pauseStall(t, s, p, second)
			start := time.Now()
			s.g.Reload(listed(t, s.address))
			if took := time.Since(start); took > 500*time.Millisecond {
				t.Errorf("the reload took %v", took)
			}
			pauseClosed(t, closed, time.Second)
			pauseWaitCounts(t, &s.g.conLimits, 0, 0, 500*time.Millisecond)
			pauseNoGoroutines(t)
		})
	}
}

func TestPauseShutdownClosesAStalledConnection(t *testing.T) {
	for _, p := range pauseProtocols {
		t.Run(p.name, func(t *testing.T) {
			s := pauseServe(t, p.tls, pauseSettings(), Limits{PendingBuffer: pauseSmallest}, pauseStallHandler)
			closed := pauseStall(t, s, p, s.address)
			start := time.Now()
			s.cancel()
			select {
			case <-s.done:
			case <-time.After(7 * time.Second):
				t.Fatal("Serve did not return")
			}
			if took := time.Since(start); took > 700*time.Millisecond {
				t.Errorf("shutting down took %v", took)
			}
			pauseClosed(t, closed, time.Second)
			if open, pending := pauseCounts(&s.g.conLimits); open != 0 || pending != 0 {
				t.Errorf("after Serve: %d open and %d pending", open, pending)
			}
			pauseNoGoroutines(t)
		})
	}
}

// pauseDraining makes a rejected upload and waits until the server has closed
// its side of the connection.
func pauseDraining(t *testing.T, s *pauseGroup) {
	t.Helper()
	conn, _ := pauseProtocols[0].dial(t, s.address)
	chunk := []byte("4000\r\n" + strings.Repeat("a", 0x4000) + "\r\n")
	go func() {
		_, err := io.WriteString(conn, "POST /reject HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n")
		for err == nil {
			_, err = conn.Write(chunk)
		}
	}()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	// The end of the stream is the start of the close.
	if _, err := r.ReadByte(); err != io.EOF {
		t.Fatalf("after the reply: %v", err)
	}
}

// httpClosePause is how long net/http waits between closing its side of a
// connection with an unread request body and closing the connection.
const httpClosePause = 500 * time.Millisecond

// pauseWaitDrain waits until a connection of the group is draining.
func pauseWaitDrain(t *testing.T, s *pauseGroup) {
	t.Helper()
	draining := func() bool {
		s.g.mu.Lock()
		defer s.g.mu.Unlock()
		for _, l := range s.g.listeners {
			l.trackedListener.mu.Lock()
			defer l.trackedListener.mu.Unlock()
			for c := range l.conns {
				c.mu.Lock()
				found := c.draining
				c.mu.Unlock()
				if found {
					return true
				}
			}
		}
		return false
	}
	for start := time.Now(); !draining(); time.Sleep(2 * time.Millisecond) {
		if time.Since(start) > httpClosePause+time.Second {
			t.Fatal("no connection started to drain")
		}
	}
}

// A shutdown or reload closes a rejected upload at once, both while net/http
// pauses before it closes the connection and while the connection drains. A
// shutdown during the pause waits for it to end.
func TestPauseShutdownAndReloadEndADrain(t *testing.T) {
	for _, tc := range []struct {
		name, how string
		drain     bool
		within    time.Duration
	}{
		{"shutdown during the pause", "shutdown", false, httpClosePause + drainGrace/2},
		{"reload during the pause", "reload", false, drainGrace / 2},
		{"shutdown during the drain", "shutdown", true, drainGrace / 2},
		{"reload during the drain", "reload", true, drainGrace / 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := pauseServe(t, false, pauseSettings(), Limits{PendingBuffer: pauseSmallest}, pauseStallHandler)
			pauseDraining(t, s)
			if tc.drain {
				pauseWaitDrain(t, s)
			}
			if open, pending := pauseCounts(&s.g.conLimits); open != 1 || pending != 1 {
				t.Fatalf("while closing: %d open and %d pending", open, pending)
			}
			start := time.Now()
			if tc.how == "shutdown" {
				s.cancel()
				<-s.done
			} else {
				s.g.Reload(listed(t, local(listentest.FreePort(t))))
			}
			pauseWaitCounts(t, &s.g.conLimits, 0, 0, 200*time.Millisecond)
			if took := time.Since(start); took > tc.within {
				t.Errorf("the %s took %v", tc.how, took)
			}
			pauseNoGoroutines(t)
		})
	}
}

// pauseDrainingSmall makes a rejected request without a body, and keeps its
// side of the connection open, which then drains.
func pauseDrainingSmall(t *testing.T, s *pauseGroup) {
	t.Helper()
	c := dialLimited(t, s.address)
	_ = c.conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c.conn, "GET /reject HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(c.r, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	// The end of the stream is the start of the drain.
	if _, err := c.r.ReadByte(); err != io.EOF {
		t.Fatalf("after the reply: %v", err)
	}
}

// A draining connection counts against both limits until it is closed, and not
// after.
func TestPauseDrainingConnectionsCountAgainstTheLimits(t *testing.T) {
	for name, limits := range map[string]Limits{
		"max_connections":         {PendingBuffer: pauseSmallest, MaxConnections: 1},
		"max_pending_per_address": {PendingBuffer: pauseSmallest, MaxPendingPerAddress: 1},
	} {
		t.Run(name, func(t *testing.T) {
			s := pauseServe(t, false, pauseSettings(), Limits{PendingBuffer: pauseSmallest}, pauseStallHandler)
			s.g.SetLimits(limits)
			pauseDrainingSmall(t, s)
			closedWithin(t, dialLimited(t, s.address).conn, 500*time.Millisecond)
			if open, pending := pauseCounts(&s.g.conLimits); open != 1 || pending != 1 {
				t.Fatalf("while draining: %d open and %d pending", open, pending)
			}
			s.idle(t)
			next := dialLimited(t, s.address)
			if !next.get("/accept") {
				t.Fatal("a connection after the drain was refused")
			}
			pauseWaitCounts(t, &s.g.conLimits, 1, 0, time.Second)
			next.conn.Close()
			s.idle(t)
			waitLogged(t, s.logged, name+")")
		})
	}
}

// A connection that its client closes first, whatever it has sent, stops
// counting at once, and so does one that sent nothing when the server gives up
// on it.
func TestPauseConnectionsClosedByTheClientAreReleasedPromptly(t *testing.T) {
	for _, p := range pauseProtocols {
		t.Run(p.name, func(t *testing.T) {
			cfg := pauseSettings()
			cfg.HeaderTimeout = 700 * time.Millisecond
			s := pauseServe(t, p.tls, cfg, Limits{PendingBuffer: pauseSmallest}, pauseStallHandler)
			released := func(what string, client *net.TCPConn, close func()) {
				t.Helper()
				s.raw(t, client.LocalAddr().String())
				close()
				start := time.Now()
				pauseWaitCounts(t, &s.g.conLimits, 0, 0, 3*time.Second)
				if took := time.Since(start); took > drainGrace/2 {
					t.Errorf("%s: released after %v", what, took)
				}
			}

			// Nothing sent, not even a TLS handshake.
			raw := dialLimited(t, s.address).conn.(*net.TCPConn)
			released("nothing sent", raw, func() { raw.Close() })

			// Only the TLS handshake, if any, and then part of a request.
			for _, part := range []string{"", "GET /acc", http2.ClientPreface[:16]} {
				conn, tcp := p.dial(t, s.address)
				if _, err := io.WriteString(conn, part); err != nil {
					t.Fatal(err)
				}
				time.Sleep(20 * time.Millisecond)
				released(fmt.Sprintf("closed after %q", part), tcp, func() { conn.Close() })
				conn, tcp = p.dial(t, s.address)
				if _, err := io.WriteString(conn, part); err != nil {
					t.Fatal(err)
				}
				time.Sleep(20 * time.Millisecond)
				released(fmt.Sprintf("reset after %q", part), tcp, func() {
					_ = tcp.SetLinger(0)
					tcp.Close()
				})
			}

			// A rejected request, whose client closes when it has the reply.
			transport := p.transport()
			resp, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get(p.url(s.address, "/reject"))
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusProxyAuthRequired {
				t.Fatalf("status %d", resp.StatusCode)
			}
			transport.(interface{ CloseIdleConnections() }).CloseIdleConnections()
			if took := pauseWaitCounts(t, &s.g.conLimits, 0, 0, 3*time.Second); took > drainGrace/2 {
				t.Errorf("rejected request: released after %v", took)
			}

			// A client that sends nothing is closed at the header timeout, with
			// nothing to drain.
			quiet := dialLimited(t, s.address)
			start := time.Now()
			closedWithin(t, quiet.conn, 3*time.Second)
			s.idle(t)
			if took := time.Since(start); took > cfg.HeaderTimeout+drainGrace/2 {
				t.Errorf("a quiet client was released after %v, want the header timeout of %v", took, cfg.HeaderTimeout)
			}
		})
	}
}

// pauseRejected checks what a client gets that sends its whole upload before it
// reads, although the request is rejected.
func pauseRejected(t *testing.T, s *pauseGroup, p pauseProtocol, header string, body []byte) {
	t.Helper()
	conn, _ := p.dial(t, s.address)
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	sent := make(chan error, 1)
	go func() {
		_, err := conn.Write(append([]byte("POST /reject HTTP/1.1\r\nHost: x\r\n"+header+"\r\n\r\n"), body...))
		sent <- err
	}()
	if err := <-sent; err != nil {
		t.Errorf("sending the upload: %v", err)
	}
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatalf("reading the reply: %v", err)
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil || resp.StatusCode != http.StatusProxyAuthRequired {
		t.Errorf("status %d, %v", resp.StatusCode, err)
	}
	if _, err := r.ReadByte(); err != io.EOF {
		t.Errorf("after the reply: %v, want a clean close", err)
	}
	conn.Close()
	s.idle(t)
}

func pauseChunked(size int) []byte {
	var b bytes.Buffer
	for sent := 0; sent < size; sent += 0x4000 {
		b.WriteString("4000\r\n")
		b.Write(make([]byte, 0x4000))
		b.WriteString("\r\n")
	}
	b.WriteString("0\r\n\r\n")
	return b.Bytes()
}

func TestPauseRejectedHTTP1UploadGetsTheReplyAndACleanClose(t *testing.T) {
	for _, p := range pauseProtocols[:2] {
		t.Run(p.name, func(t *testing.T) {
			s := pauseServe(t, p.tls, pauseSettings(), Limits{PendingBuffer: pauseSmallest}, pauseStallHandler)
			t.Run("chunked", func(t *testing.T) {
				pauseRejected(t, s, p, "Transfer-Encoding: chunked", pauseChunked(8<<20))
			})
			// net/http reads up to 256 KiB of a body with a declared length.
			t.Run("200 KiB declared", func(t *testing.T) {
				pauseRejected(t, s, p, "Content-Length: 204800", make([]byte, 200<<10))
			})
			// It reads nothing of a longer one, so that reading stays far from
			// the pending buffer, and the connection drains all the same.
			t.Run("8 MiB declared", func(t *testing.T) {
				pauseRejected(t, s, p, "Content-Length: 8388608", make([]byte, 8<<20))
			})
			// With a buffer over the 256 KiB that net/http reads of a chunked
			// body, reading does not reach it either.
			t.Run("chunked with a 1 MiB buffer", func(t *testing.T) {
				large := pauseServe(t, p.tls, pauseSettings(), Limits{PendingBuffer: 1 << 20}, pauseStallHandler)
				pauseRejected(t, large, p, "Transfer-Encoding: chunked", pauseChunked(8<<20))
			})
		})
	}
}

func TestPauseRejectedHTTP2UploadGetsTheReplyAndACleanClose(t *testing.T) {
	for _, p := range pauseProtocols[2:] {
		t.Run(p.name, func(t *testing.T) {
			s := pauseServe(t, p.tls, pauseSettings(), Limits{PendingBuffer: pauseSmallest}, pauseStallHandler)
			conn, _ := p.dial(t, s.address)
			_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
			var headers bytes.Buffer
			encoder := hpack.NewEncoder(&headers)
			scheme := "http"
			if p.tls {
				scheme = "https"
			}
			for _, f := range [][2]string{{":method", "POST"}, {":scheme", scheme}, {":authority", s.address}, {":path", "/reject"}} {
				if err := encoder.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]}); err != nil {
					t.Fatal(err)
				}
			}
			var upload bytes.Buffer
			upload.WriteString(http2.ClientPreface)
			framer := http2.NewFramer(&upload, nil)
			_ = framer.WriteSettings()
			_ = framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: headers.Bytes(), EndHeaders: true})
			// Within the windows of the default buffers.
			for range 60 {
				_ = framer.WriteData(1, false, make([]byte, 16<<10))
			}
			sent := make(chan error, 1)
			go func() {
				_, err := conn.Write(upload.Bytes())
				sent <- err
			}()
			if err := <-sent; err != nil {
				t.Errorf("sending the upload: %v", err)
			}
			reader := http2.NewFramer(nil, conn)
			reader.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
			var status string
			var goAway bool
			for {
				frame, err := reader.ReadFrame()
				if err != nil {
					if !errors.Is(err, io.EOF) {
						t.Errorf("the connection ended with %v, want a clean close", err)
					}
					break
				}
				switch f := frame.(type) {
				case *http2.MetaHeadersFrame:
					status = f.PseudoValue("status")
				case *http2.GoAwayFrame:
					goAway = true
				}
			}
			if status != "407" || !goAway {
				t.Errorf("status %q, GOAWAY %v", status, goAway)
			}
			conn.Close()
			s.idle(t)
		})
	}
}

// With the budget used up by the request itself, the background read that
// net/http starts for the next request of an HTTP/1.1 connection waits while
// the handler runs.
func TestPauseHTTP1BackgroundRead(t *testing.T) {
	request := func(path string) string { return "GET " + path + " HTTP/1.1\r\nHost: x\r\n\r\n" }
	for _, path := range []string{"/accept", "/reject", "/leave", "/hijk4k"} {
		t.Run(strings.TrimPrefix(path, "/"), func(t *testing.T) {
			proceed := make(chan struct{})
			cancelled := make(chan error, 1)
			cfg := pauseSettings()
			cfg.IdleTimeout = 500 * time.Millisecond
			s := pauseServe(t, false, cfg, Limits{}, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/next" {
					io.WriteString(w, "ok")
					return
				}
				select {
				case <-proceed:
				case <-time.After(5 * time.Second):
				}
				cancelled <- r.Context().Err()
				switch r.URL.Path {
				case "/accept":
					MarkAccepted(r.Context())
				case "/reject":
					CloseAfterReply(w)
					WriteError(w, "login", http.StatusProxyAuthRequired)
					return
				case "/hijk4k":
					MarkAccepted(r.Context())
					conn, rw, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
					io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
					line, _ := rw.ReadString('\n')
					io.WriteString(conn, line)
					return
				}
				io.WriteString(w, "ok")
			})
			s.g.SetLimits(Limits{PendingBuffer: len(request(path))})
			c := dialLimited(t, s.address)
			_ = c.conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.WriteString(c.conn, request(path)); err != nil {
				t.Fatal(err)
			}
			raw := s.raw(t, c.conn.LocalAddr().String())
			pauseStable(t, raw, len(request(path)))
			buf := make([]byte, 1<<20)
			stacks := string(buf[:runtime.Stack(buf, true)])
			if !strings.Contains(stacks, "(*connReader).backgroundRead") || !strings.Contains(stacks, "(*trackedConn).waitForRoom(") {
				t.Fatalf("the background read does not wait:\n%s", stacks)
			}
			start := time.Now()
			close(proceed)
			resp, err := http.ReadResponse(c.r, nil)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if err := <-cancelled; err != nil {
				t.Errorf("the context of the request was cancelled: %v", err)
			}
			if took := time.Since(start); took > time.Second {
				t.Errorf("the reply took %v", took)
			}
			switch path {
			case "/accept":
				if string(body) != "ok" || !c.get("/next") {
					t.Fatalf("body %q, or the next request failed", body)
				}
				c.conn.Close()
			case "/reject":
				if resp.StatusCode != http.StatusProxyAuthRequired {
					t.Errorf("status %d", resp.StatusCode)
				}
				closedWithin(t, c.conn, 3*time.Second)
			case "/leave":
				// The next request is read only up to the budget, so the
				// connection stays quiet until the idle timeout closes it.
				_, _ = io.WriteString(c.conn, request("/next"))
				if took := closedWithin(t, c.conn, 3*time.Second); took < cfg.IdleTimeout/2 {
					t.Errorf("closed after %v", took)
				}
				c.conn.Close()
			case "/hijk4k":
				_, _ = io.WriteString(c.conn, "ping\n")
				echo, err := c.r.ReadString('\n')
				if string(body) != "ok" || echo != "ping\n" {
					t.Fatalf("body %q, echo %q, %v", body, echo, err)
				}
				c.conn.Close()
			}
			s.idle(t)
			pauseNoGoroutines(t)
		})
	}
}

// A read that waits at the buffer ends with the header timeout of the server,
// without waiting for the auth timeout.
func TestPauseHeaderTimeoutEndsAStalledRead(t *testing.T) {
	cfg := pauseSettings()
	cfg.HeaderTimeout = time.Second
	s := pauseServe(t, false, cfg, Limits{}, pauseStallHandler)
	s.g.SetLimits(Limits{PendingBuffer: 1024})
	c := dialLimited(t, s.address)
	// Headers that are longer than the buffer, which only a test can set.
	_, _ = io.WriteString(c.conn, "GET /accept HTTP/1.1\r\nHost: x\r\nX-Padding: "+strings.Repeat("a", 4096)+"\r\n\r\n")
	// What the drain reads later is counted too, so the budget is checked first.
	pauseStable(t, s.raw(t, c.conn.LocalAddr().String()), 1024)
	if took := closedWithin(t, c.conn, 5*time.Second); took > 3*time.Second {
		t.Errorf("closed after %v, want the header timeout and the drain", took)
	}
	c.conn.Close()
	s.idle(t)
}
