package proxy

import (
	"fmt"
	"io"
	"log/slog"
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
	"http-proxy/internal/logging"
)

// openTimer is a timer of the open line that the test fires by hand.
type openTimer struct {
	d       time.Duration
	fire    func()
	stopped atomic.Bool
}

// openTimers replaces the timer of the open line of a handler.
type openTimers struct{ started chan *openTimer }

func newOpenTimers(p *proxyHandler) *openTimers {
	t := &openTimers{started: make(chan *openTimer, 100)}
	p.afterFunc = func(d time.Duration, f func()) (stop func()) {
		timer := &openTimer{d: d, fire: f}
		t.started <- timer
		return func() { timer.stopped.Store(true) }
	}
	return t
}

// next returns the timer that the handler started.
func (t *openTimers) next(tb testing.TB) *openTimer {
	tb.Helper()
	select {
	case timer := <-t.started:
		return timer
	case <-time.After(5 * time.Second):
		tb.Fatal("no timer for the open line was started")
		return nil
	}
}

// none checks that the handler started no timer.
func (t *openTimers) none(tb testing.TB) {
	tb.Helper()
	select {
	case <-t.started:
		tb.Fatal("a timer for the open line was started")
	default:
	}
}

// openProxy serves a handler with fake timers on a test server.
func openProxy(t *testing.T, log *logging.Logger) (*proxyHandler, *openTimers, *http.Client) {
	t.Helper()
	var current atomic.Pointer[Config]
	current.Store(&Config{})
	p := NewProxyHandler(&current, log).(*proxyHandler)
	timers := newOpenTimers(p)
	ts := httptest.NewServer(p)
	t.Cleanup(ts.Close)
	proxyURL, _ := url.Parse(ts.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	t.Cleanup(client.CloseIdleConnections)
	return p, timers, client
}

// slowOrigin sends "start", then waits for release, then sends "end".
func slowOrigin(t *testing.T) (origin *httptest.Server, release chan struct{}) {
	t.Helper()
	release = make(chan struct{})
	origin = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "start")
		w.(http.Flusher).Flush()
		<-release
		io.WriteString(w, "end")
	}))
	t.Cleanup(origin.Close)
	return origin, release
}

// readSlow gets the response of a slow origin as far as "start".
func readSlow(t *testing.T, client *http.Client, origin *httptest.Server) *http.Response {
	t.Helper()
	resp, err := client.Get(origin.URL + "/slow")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	buf := make([]byte, len("start"))
	if _, err := io.ReadFull(resp.Body, buf); err != nil {
		t.Fatal(err)
	}
	return resp
}

func slowLine(origin *httptest.Server, tail string) string {
	return stamp + `127\.0\.0\.1:\d+ - "GET ` + regexp.QuoteMeta(origin.URL) + `/slow HTTP/1\.1" 200 ` + tail
}

func TestPlainHTTPOpenLineAfterFiveSeconds(t *testing.T) {
	log, out := accessLogger(t, true)
	_, timers, client := openProxy(t, log)
	origin, release := slowOrigin(t)
	resp := readSlow(t, client, origin)

	timer := timers.next(t)
	if timer.d != 5*time.Second {
		t.Errorf("the open line is due after %v, want 5s", timer.d)
	}
	if out.String() != "" {
		t.Fatalf("logged before the timer fired:\n%s", out)
	}
	timer.fire()
	out.waitFor(t, slowLine(origin, `open route=\(direct\)$`))
	// A timer that fires again has nothing more to say.
	timer.fire()
	close(release)
	io.Copy(io.Discard, resp.Body)
	out.waitFor(t, slowLine(origin, `sent=8 received=0 duration=\S+ route=\(direct\)$`))
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], " open route=") || !strings.Contains(lines[1], " sent=8 ") {
		t.Errorf("want the open line and then the close line:\n%s", out)
	}
}

func TestPlainHTTPShortRequestHasNoOpenLine(t *testing.T) {
	log, out := accessLogger(t, true)
	_, timers, client := openProxy(t, log)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "done") }))
	defer origin.Close()
	resp, err := client.Get(origin.URL + "/slow")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	timer := timers.next(t)
	out.waitFor(t, slowLine(origin, `sent=4 received=0 duration=\S+ route=\(direct\)$`))
	if !timer.stopped.Load() {
		t.Error("the timer of the open line was not stopped when the request ended")
	}
	// A timer that fires anyway, because it had already started, must not
	// write an open line after the close line.
	timer.fire()
	if strings.Contains(out.String(), " open ") || strings.Count(out.String(), "\n") != 1 {
		t.Errorf("want only the close line:\n%s", out)
	}
}

func TestRejectedPlainHTTPRequestStartsNoTimer(t *testing.T) {
	log, out := accessLogger(t, true)
	_, timers, client := openProxy(t, log)
	resp, err := client.Get("http://127.0.0.1:1/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	out.waitFor(t, `"GET http://127\.0\.0\.1:1/ HTTP/1\.1" 502 sent=`)
	timers.none(t)
}

func TestOpenLineIsNeverAfterTheCloseLine(t *testing.T) {
	log, out := accessLogger(t, true)
	var current atomic.Pointer[Config]
	current.Store(&Config{})
	p := NewProxyHandler(&current, log).(*proxyHandler)
	// Every timer fires as soon as it starts, on a goroutine of its own, so
	// that it races with the end of the request.
	var fired sync.WaitGroup
	p.afterFunc = func(d time.Duration, f func()) (stop func()) {
		fired.Add(1)
		go func() {
			defer fired.Done()
			f()
		}()
		return func() {}
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "done") }))
	defer origin.Close()
	const requests = 200
	var wg sync.WaitGroup
	for i := range requests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest("GET", fmt.Sprintf("%s/r%d", origin.URL, i), nil)
			req.RemoteAddr = "127.0.0.1:1"
			p.ServeHTTP(httptest.NewRecorder(), req)
		}()
	}
	wg.Wait()
	fired.Wait()
	opened, closed := map[string]int{}, map[string]int{}
	for i, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		path := regexp.MustCompile(`/r\d+ `).FindString(line)
		if path == "" {
			t.Fatalf("line %d has no request: %s", i, line)
		}
		if strings.Contains(line, " open route=") {
			if closed[path] > 0 {
				t.Errorf("open line after the close line of %s", path)
			}
			opened[path]++
		} else {
			closed[path]++
		}
	}
	if len(closed) != requests {
		t.Errorf("%d requests have a close line, want %d", len(closed), requests)
	}
	for path, n := range opened {
		if n != 1 {
			t.Errorf("%s has %d open lines", path, n)
		}
	}
}

func TestCloseLineFollowsOpenLineAfterAccessLogIsDisabled(t *testing.T) {
	log, out := accessLogger(t, true)
	_, timers, client := openProxy(t, log)
	origin, release := slowOrigin(t)
	resp := readSlow(t, client, origin)
	timers.next(t).fire()
	out.waitFor(t, slowLine(origin, `open route=\(direct\)$`))

	if err := log.Reload(logging.Config{Level: slog.LevelInfo}); err != nil {
		t.Fatal(err)
	}
	close(release)
	io.Copy(io.Discard, resp.Body)
	out.waitFor(t, slowLine(origin, `sent=8 received=0 duration=\S+ route=\(direct\)$`))
}

func TestNoLinesWhenAccessLogIsDisabledBeforeTheOpenLine(t *testing.T) {
	log, out := accessLogger(t, true)
	p, timers, client := openProxy(t, log)
	origin, release := slowOrigin(t)
	resp := readSlow(t, client, origin)
	timer := timers.next(t)

	if err := log.Reload(logging.Config{Level: slog.LevelInfo}); err != nil {
		t.Fatal(err)
	}
	timer.fire()
	close(release)
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	// The lines of the request are written when WaitIdle returns.
	p.WaitIdle(inflight.ShutdownEvent, time.Now().Add(5*time.Second))
	if out.String() != "" {
		t.Errorf("a disabled access log wrote:\n%s", out)
	}
}

func TestConnectOpenLineNamesTheUser(t *testing.T) {
	target := testEcho(t)
	log, out := accessLogger(t, true)
	server := loggedProxy(t, &Config{Auth: &AuthConfig{Credentials: []Credential{{Username: "alice", Password: "x"}}}}, log)
	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic YWxpY2U6eA==\r\n\r\n", target, target)
	out.waitFor(t, stamp+`127\.0\.0\.1:\d+ alice "CONNECT `+regexp.QuoteMeta(target)+` HTTP/1\.1" 200 open route=\(direct\)$`)
}

// openTunnel opens a CONNECT tunnel to an echo server through h, and returns
// the client end. The tunnel stays open until the client closes it or the
// handler's connection is closed.
func openTunnel(t *testing.T, h http.Handler) net.Conn {
	t.Helper()
	target := testEcho(t)
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	conn, err := net.Dial("tcp", strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	buf := make([]byte, len("HTTP/1.1 200 Connection Established\r\n\r\n"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestWaitIdleReturnsAtOnceWhenNothingRuns(t *testing.T) {
	log, out := accessLogger(t, true)
	var current atomic.Pointer[Config]
	current.Store(&Config{})
	p := NewProxyHandler(&current, log).(*proxyHandler)
	p.WaitIdle(inflight.ShutdownEvent, time.Now().Add(time.Minute))
	if out.String() != "" {
		t.Errorf("logged:\n%s", out)
	}
}

func TestWaitIdleWaitsForTheLineOfARunningRequest(t *testing.T) {
	log, out := accessLogger(t, true)
	var current atomic.Pointer[Config]
	current.Store(&Config{})
	p := NewProxyHandler(&current, log).(*proxyHandler)
	conn := openTunnel(t, p)
	out.waitFor(t, ` 200 open route=\(direct\)$`)

	idle := make(chan struct{})
	go func() {
		p.WaitIdle(inflight.ShutdownEvent, time.Now().Add(time.Minute))
		close(idle)
	}()
	select {
	case <-idle:
		t.Fatal("WaitIdle returned while the tunnel was open")
	case <-time.After(50 * time.Millisecond):
	}
	conn.Close()
	select {
	case <-idle:
	case <-time.After(10 * time.Second):
		t.Fatal("WaitIdle did not return after the tunnel closed")
	}
	// The line is written before WaitIdle returns.
	if !regexp.MustCompile(` 200 sent=0 received=0 duration=\S+ route=\(direct\)\n`).MatchString(out.String()) {
		t.Errorf("no close line when WaitIdle returned:\n%s", out)
	}
	if strings.Contains(out.String(), "[warn]") {
		t.Errorf("warned although the request ended in time:\n%s", out)
	}
}

func TestWaitIdleWarnsAboutRequestsThatOutlastTheLimit(t *testing.T) {
	for _, tc := range []struct {
		tunnels int
		event   string
		want    string
	}{
		{1, "at shutdown", `\[warn\] 1 request was still running at shutdown; its access log line is lost$`},
		{3, "at shutdown", `\[warn\] 3 requests were still running at shutdown; their access log lines are lost$`},
		{1, "when the connection to http://127.0.0.1:1 ended", `\[warn\] 1 request was still running when the connection to http://127\.0\.0\.1:1 ended; its access log line is written when it ends$`},
		{2, "when the connection to http://127.0.0.1:1 ended", `\[warn\] 2 requests were still running when the connection to http://127\.0\.0\.1:1 ended; their access log lines are written when they end$`},
	} {
		t.Run(fmt.Sprintf("%d %s", tc.tunnels, tc.event), func(t *testing.T) {
			log, out := accessLogger(t, true)
			var current atomic.Pointer[Config]
			current.Store(&Config{})
			p := NewProxyHandler(&current, log).(*proxyHandler)
			for range tc.tunnels {
				openTunnel(t, p)
			}
			p.WaitIdle(func() string { return tc.event }, time.Now().Add(20*time.Millisecond))
			out.waitFor(t, stamp+tc.want)
			if n := strings.Count(out.String(), "[warn]"); n != 1 {
				t.Errorf("%d warnings:\n%s", n, out)
			}
		})
	}
}

// The connections may have used up the time of the shutdown. The requests
// that are still running then are still reported, once.
func TestWaitIdleWarnsOnceWhenTheDeadlineHasPassed(t *testing.T) {
	log, out := accessLogger(t, true)
	var current atomic.Pointer[Config]
	current.Store(&Config{})
	p := NewProxyHandler(&current, log).(*proxyHandler)
	openTunnel(t, p)
	openTunnel(t, p)
	start := time.Now()
	p.WaitIdle(inflight.ShutdownEvent, start.Add(-time.Second))
	if time.Since(start) > time.Second {
		t.Error("WaitIdle waited although the deadline had passed")
	}
	out.waitFor(t, stamp+`\[warn\] 2 requests were still running at shutdown; their access log lines are lost$`)
	if n := strings.Count(out.String(), "[warn]"); n != 1 {
		t.Errorf("%d warnings:\n%s", n, out)
	}
}

func TestWaitIdleDoesNotWarnWhenNothingRunsAfterTheDeadline(t *testing.T) {
	log, out := accessLogger(t, true)
	var current atomic.Pointer[Config]
	current.Store(&Config{})
	p := NewProxyHandler(&current, log).(*proxyHandler)
	p.WaitIdle(inflight.ShutdownEvent, time.Now().Add(-time.Second))
	if out.String() != "" {
		t.Errorf("logged:\n%s", out)
	}
}

// The event is the state when the warning is written: a program that is told
// to stop while it waits for the requests of a lost connection reports them
// as lost.
func TestWaitIdleAsksForTheEventWhenItWarns(t *testing.T) {
	log, out := accessLogger(t, true)
	var current atomic.Pointer[Config]
	current.Store(&Config{})
	p := NewProxyHandler(&current, log).(*proxyHandler)
	openTunnel(t, p)
	var stopping atomic.Bool
	event := func() string {
		if stopping.Load() {
			return inflight.AtShutdown
		}
		return "when the connection to http://127.0.0.1:1 ended"
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.WaitIdle(event, time.Now().Add(300*time.Millisecond))
	}()
	time.Sleep(50 * time.Millisecond)
	stopping.Store(true)
	<-done
	out.waitFor(t, stamp+`\[warn\] 1 request was still running at shutdown; its access log line is lost$`)
}

// Requests that a warning has reported as lost are not reported again, and
// are not waited for again.
func TestWaitIdleReportsLostRequestsOnce(t *testing.T) {
	log, out := accessLogger(t, true)
	var current atomic.Pointer[Config]
	current.Store(&Config{})
	p := NewProxyHandler(&current, log).(*proxyHandler)
	openTunnel(t, p)
	p.WaitIdle(inflight.ShutdownEvent, time.Now().Add(20*time.Millisecond))
	start := time.Now()
	p.WaitIdle(inflight.ShutdownEvent, time.Now().Add(time.Minute))
	if time.Since(start) > time.Second {
		t.Error("the second WaitIdle waited")
	}
	if n := strings.Count(out.String(), "[warn]"); n != 1 {
		t.Errorf("%d warnings:\n%s", n, out)
	}

	// Requests that are said to be written when they end may still be lost
	// later, and are then reported.
	log, out = accessLogger(t, true)
	p = NewProxyHandler(&current, log).(*proxyHandler)
	openTunnel(t, p)
	p.WaitIdle(func() string { return "when the connection to x ended" }, time.Now().Add(20*time.Millisecond))
	p.WaitIdle(inflight.ShutdownEvent, time.Now().Add(20*time.Millisecond))
	out.waitFor(t, `\[warn\] 1 request was still running when the connection to x ended; its access log line is written when it ends$`)
	out.waitFor(t, `\[warn\] 1 request was still running at shutdown; its access log line is lost$`)
}
