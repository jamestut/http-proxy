package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestReloadTogglesLoopDetection(t *testing.T) {
	e := newLogTestEnv(t)
	e.cert, e.key = "", ""
	// The limit ends the loop while detection is off.
	e.advanced = map[string]any{"listeners": map[string]any{"max_connections": 8}}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get("Via"))
	}))
	defer origin.Close()
	logObject := map[string]any{"file": e.mainLog}
	// send requests target through the proxy and returns the status and body.
	send := func(target, via string) (int, string) {
		t.Helper()
		conn := dialClient(t, e.clients)
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if via != "" {
			via = "Via: " + via + "\r\n"
		}
		host := strings.TrimSuffix(strings.TrimPrefix(target, "http://"), "/")
		if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\n%sConnection: close\r\n\r\n", target, host, via); err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(conn)
		if err != nil {
			t.Fatal(err)
		}
		head, body, _ := strings.Cut(string(raw), "\r\n\r\n")
		var status int
		if _, err := fmt.Sscanf(head, "HTTP/1.1 %d", &status); err != nil {
			t.Fatalf("response %q: %v", raw, err)
		}
		return status, body
	}
	self := "http://" + e.clients + "/"
	// detects checks that the proxy marks requests and refuses its own, and
	// returns its Via entry.
	detects := func(when string) string {
		t.Helper()
		status, body := send(origin.URL+"/", "")
		if status != http.StatusOK || !strings.Contains(body, "1.1 ") {
			t.Fatalf("%s: status %d, Via %q", when, status, body)
		}
		if status, _ := send(self, ""); status != http.StatusLoopDetected {
			t.Fatalf("%s: a request to the proxy itself got %d, want 508", when, status)
		}
		// The body is chunked.
		start := strings.Index(body, "1.1 ")
		own, _, _ := strings.Cut(body[start:], "\r\n")
		return own
	}

	e.write(nil, logObject)
	s := e.start()
	e.serve(s)
	own := detects("by default")

	const warning = " [warn] proxy.loop_detection is disabled"
	reload := func(detection bool) {
		t.Helper()
		e.proxy = map[string]any{"loop_detection": detection}
		e.write(nil, logObject)
		if err := s.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	reload(false)
	if !strings.Contains(e.log(), warning) {
		t.Fatalf("off: no warning:\n%s", e.log())
	}
	if status, body := send(origin.URL+"/", ""); status != http.StatusOK || strings.Contains(body, "1.1 ") {
		t.Fatalf("off: status %d, Via %q", status, body)
	}
	if status, _ := send(origin.URL+"/", own); status != http.StatusOK {
		t.Fatalf("off: a request with the proxy's own Via got %d", status)
	}
	if status, _ := send(self, ""); status != http.StatusBadGateway {
		t.Fatalf("off: a request to the proxy itself got %d, want 502 from the connection limit", status)
	}
	// The connections of the loop are closing.
	time.Sleep(200 * time.Millisecond)

	reload(true)
	detects("on again")
	// The tokens outlive the reloads.
	if status, _ := send(origin.URL+"/", own); status != http.StatusLoopDetected {
		t.Fatalf("on again: a request with the earlier Via got %d, want 508", status)
	}
	if got := strings.Count(e.log(), warning); got != 1 {
		t.Fatalf("%d warnings, want 1:\n%s", got, e.log())
	}
}
