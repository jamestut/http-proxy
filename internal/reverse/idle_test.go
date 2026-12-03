package reverse

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"http-proxy/internal/inflight"
	"http-proxy/internal/proxy"
)

// idleRecorder is a handler that records the events it is asked to wait for.
type idleRecorder struct {
	http.Handler
	events    chan string
	deadlines chan time.Time
}

func (h *idleRecorder) WaitIdle(eventFunc func() string, deadline time.Time) {
	event := eventFunc()
	select {
	case h.events <- event:
		h.deadlines <- deadline
	default:
	}
}

func TestRunWaitsForRunningRequestsWhenTheLinkEnds(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(s *Server, cancel context.CancelFunc, trigger func())
		want func(address string) string
	}{
		{"shutdown", func(_ *Server, cancel context.CancelFunc, _ func()) { cancel() }, func(string) string { return "at shutdown" }},
		{"exit requested", func(s *Server, _ context.CancelFunc, _ func()) { s.Remove("agent") }, func(string) string { return "at shutdown" }},
		{"reconnect", func(_ *Server, _ context.CancelFunc, trigger func()) { trigger() }, func(address string) string {
			return "when the connection to " + address + " ended"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, nil)
			defer s.Close()
			address := startH2CServer(t, s.Handler())
			handler := &idleRecorder{Handler: echoConnectHandler(t), events: make(chan string, 16), deadlines: make(chan time.Time, 16)}
			// A change is used once, so the options carry a new one after it.
			var mu sync.Mutex
			change := NewChange()
			trigger := func() {
				mu.Lock()
				old := change
				change = NewChange()
				mu.Unlock()
				old.Trigger("agent.address")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- Run(ctx, func() ClientOptions {
					mu.Lock()
					defer mu.Unlock()
					return ClientOptions{Address: address, Username: "agent", Password: "secret", RetryDelay: time.Hour, Handler: handler, Change: change}
				})
			}()
			waitConnected(t, s)
			tc.end(s, cancel, trigger)
			select {
			case event := <-handler.events:
				if want := tc.want(address); event != want {
					t.Errorf("event = %q, want %q", event, want)
				}
				// The requests get five seconds from the end of the link.
				if left := time.Until(<-handler.deadlines); left <= 0 || left > inflight.ShutdownLimit {
					t.Errorf("the requests have %v, want up to %v", left, inflight.ShutdownLimit)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("WaitIdle was not called when the link ended")
			}
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Run did not return")
			}
		})
	}
}

// The link is the agent's own connection to the reverse proxy, not a client's
// connection, so what the HTTP/2 server of the link reports about it is not an
// access event.
func TestLinkServerErrorsGoToTheMainLogOnly(t *testing.T) {
	address := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		// Not the HTTP/2 connection preface.
		_, _ = w.Write([]byte("this is not an HTTP/2 preface, not at all"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	logger, logs, _ := testLoggerClock(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, func() ClientOptions {
			return ClientOptions{Address: address, Username: "agent", Password: "secret", RetryDelay: time.Hour, Log: logger}
		})
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "[debug] http2: server: error reading preface from client ") {
		if time.Now().After(deadline) {
			t.Fatalf("no preface error in the main log:\n%s", logs)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	if strings.Contains(logs.String(), "route=") || strings.Contains(logs.String(), "sent=") {
		t.Errorf("the log has an access line:\n%s", logs)
	}
	// The preface that the reverse proxy sent is quoted by the library, and is
	// not in the log.
	if strings.Contains(logs.String(), "this is not") || !strings.Contains(logs.String(), `bogus greeting "..."`) {
		t.Errorf("the log has the preface or no placeholder for it:\n%s", logs)
	}
}

// Requests that outlast the link are given the time of the shutdown again when
// Run returns, so that an agent that is told to stop after the link was lost
// still reports them.
func TestRunWaitsForRunningRequestsWhenItReturns(t *testing.T) {
	handler := &idleRecorder{Handler: echoConnectHandler(t), events: make(chan string, 16), deadlines: make(chan time.Time, 16)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, func() ClientOptions {
			return ClientOptions{Address: "http://127.0.0.1:1", Username: "agent", Password: "secret", RetryDelay: time.Hour, Handler: handler}
		})
	}()
	// The first attempt fails before a link exists, and Run waits to retry.
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	select {
	case event := <-handler.events:
		if event != inflight.AtShutdown {
			t.Errorf("event = %q, want %q", event, inflight.AtShutdown)
		}
	default:
		t.Error("WaitIdle was not called when Run returned")
	}
}

// The handler of an agent's connection logs that it ended after the HTTP/2
// server has stopped without waiting for it. WaitIdle gives it the time to do
// that before the log is closed.
func TestWaitIdleWaitsForTheHandlersOfAgents(t *testing.T) {
	logger, logs, _ := testLoggerClock(t)
	s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, logger)
	defer s.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: s.Handler(), Protocols: protocols}
	go srv.Serve(ln)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, func() ClientOptions {
			return ClientOptions{Address: "http://" + ln.Addr().String(), Username: "agent", Password: "secret", RetryDelay: time.Hour, Handler: echoConnectHandler(t)}
		})
	}()
	waitConnected(t, s)

	srv.Close()
	s.WaitIdle(inflight.ShutdownEvent, time.Now().Add(5*time.Second))
	if !strings.Contains(logs.String(), `agent "agent" from `) || !strings.Contains(logs.String(), " disconnected\n") {
		t.Errorf("no line about the agent's connection ending when WaitIdle returned:\n%s", logs)
	}
	if strings.Contains(logs.String(), "[warn]") {
		t.Errorf("warned although the handler returned:\n%s", logs)
	}
	cancel()
	<-done
}

func TestWaitIdleWarnsAboutHandlersThatOutlastTheDeadline(t *testing.T) {
	logger, logs, _ := testLoggerClock(t)
	s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, logger)
	defer s.Close()
	s.handlers.Begin()
	s.handlers.Begin()
	s.WaitIdle(inflight.ShutdownEvent, time.Now().Add(20*time.Millisecond))
	if !strings.Contains(logs.String(), "[warn] 2 requests of agents were still running at shutdown; their log lines are lost\n") {
		t.Errorf("logs:\n%s", logs)
	}
	s.handlers.End()
	s.handlers.End()
}

// A plain HTTP request that goes through an agent can fail because the agent
// resets the stream of the tunnel or disconnects while the reply is read. The
// log says what happened to the tunnel, and not that the reply was malformed.
func TestPlainHTTPThroughAnAgentThatFailsKeepsTheTunnelsError(t *testing.T) {
	const header = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n"
	for _, tc := range []struct {
		name  string
		ends  func(cancel context.CancelFunc, release chan struct{})
		abort bool
	}{
		{"stream reset", func(context.CancelFunc, chan struct{}) {}, true},
		{"agent disconnected", func(cancel context.CancelFunc, _ chan struct{}) { cancel() }, false},
	} {
		for _, stage := range []struct{ name, reply, status, prefix string }{
			{"in the headers", header + "X-A: b", "502", ""},
			{"in the body", header + "\r\nabc", "200", "read upstream response: "},
		} {
			t.Run(tc.name+"/"+stage.name, func(t *testing.T) {
				logger, logs, _ := testLoggerClock(t)
				s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, logger)
				defer s.Close()
				address := startH2CServer(t, s.Handler())
				release := make(chan struct{})
				defer close(release)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				agentHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush()
					// The reply follows the request.
					_, _ = bufio.NewReader(r.Body).ReadString('\n')
					_, _ = io.WriteString(w, stage.reply)
					w.(http.Flusher).Flush()
					if tc.abort {
						panic(http.ErrAbortHandler)
					}
					<-release
				})
				go Run(ctx, func() ClientOptions {
					return ClientOptions{Address: address, Username: "agent", Password: "secret", RetryDelay: time.Hour, Handler: agentHandler}
				})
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

				cfg, err := proxy.ParseConfig([]byte(`{"upstreams":{"agent":{"auth":{"type":"basic","username":"agent","password":"secret"}}},"defaults":{"ip":"agent"}}`), "config.json", proxy.Reverse)
				if err != nil {
					t.Fatal(err)
				}
				var current atomic.Pointer[proxy.Config]
				current.Store(cfg)
				front := httptest.NewServer(proxy.NewReverseProxyHandler(&current, s.Dial, logger))
				defer front.Close()
				proxyURL, _ := url.Parse(front.URL)
				client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
				defer client.CloseIdleConnections()
				done := make(chan struct{})
				go func() {
					defer close(done)
					resp, err := client.Get("http://192.0.2.1/")
					if err == nil {
						_, _ = io.Copy(io.Discard, resp.Body)
						resp.Body.Close()
					}
				}()
				if !tc.abort {
					// Let the reply start, then lose the agent.
					time.Sleep(300 * time.Millisecond)
					tc.ends(cancel, release)
				}
				select {
				case <-done:
				case <-time.After(10 * time.Second):
					t.Fatal("the request did not end")
				}
				deadline := time.Now().Add(5 * time.Second)
				for !regexp.MustCompile(` ` + stage.status + ` sent=\d+ received=0 duration=\S+ route=agent error="[^"]+"`).MatchString(logs.String()) {
					if time.Now().After(deadline) {
						t.Fatalf("no access line with an error:\n%s", logs)
					}
					time.Sleep(10 * time.Millisecond)
				}
				if strings.Contains(logs.String(), "malformed HTTP response") {
					t.Errorf("the failure of the tunnel was taken for a malformed reply:\n%s", logs)
				}
			})
		}
	}
}

// slowWaiter is a handler whose WaitIdle takes a while, as when requests are
// still running, and then asks for the event, as proxy.Handler does when it
// warns.
type slowWaiter struct {
	http.Handler
	wait   time.Duration
	events chan string
	calls  atomic.Int32
}

func (h *slowWaiter) WaitIdle(event func() string, deadline time.Time) {
	if h.calls.Add(1) == 1 {
		time.Sleep(h.wait)
	}
	h.events <- event()
}

// A reload ends the link, and the agent is told to stop while the requests
// that were on the link are waited for. They are then lost at shutdown, not
// written when they end, and the agent does not wait for them again.
func TestStopDuringTheWaitAfterAReloadIsShutdown(t *testing.T) {
	s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, nil)
	defer s.Close()
	address := startH2CServer(t, s.Handler())
	handler := &slowWaiter{Handler: echoConnectHandler(t), wait: 500 * time.Millisecond, events: make(chan string, 8)}
	var mu sync.Mutex
	change := NewChange()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, func() ClientOptions {
			mu.Lock()
			defer mu.Unlock()
			return ClientOptions{Address: address, Username: "agent", Password: "secret", RetryDelay: time.Hour, Handler: handler, Change: change}
		})
	}()
	waitConnected(t, s)
	mu.Lock()
	old := change
	change = NewChange()
	mu.Unlock()
	old.Trigger("agent.address")
	// The link ends and the wait starts. The agent is told to stop in the middle of it.
	time.Sleep(150 * time.Millisecond)
	stopped := time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	if took := time.Since(stopped); took > 2*time.Second {
		t.Errorf("Run took %v to return after the stop", took)
	}
	select {
	case event := <-handler.events:
		if event != inflight.AtShutdown {
			t.Errorf("event of the wait the reload began = %q, want %q", event, inflight.AtShutdown)
		}
	default:
		t.Fatal("no event")
	}
	// The wait at the end of Run asks for the event too, and has nothing more
	// to wait for in this handler.
	if n := handler.calls.Load(); n != 2 {
		t.Errorf("WaitIdle was called %d times, want 2", n)
	}
}
