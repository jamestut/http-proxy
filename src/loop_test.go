package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"http-proxy/internal/listen/listentest"
)

func TestRuntimeReloadTogglesLoopDetection(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	mainLog := filepath.Join(dir, "main.log")
	address := local(listentest.FreePort(t))
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get("Via"))
	}))
	defer origin.Close()
	// The limit ends the loop while detection is off.
	write := func(proxy string) {
		runtimeWrite(t, path, fmt.Sprintf(`{"listen":%s,"log":{"file":%q},"proxy":%s,"advanced":{"listeners":{"max_connections":8}}}`, runtimeListen(address), mainLog, proxy))
	}
	// send requests target through the proxy and returns the status and body.
	send := func(target, via string) (int, string) {
		t.Helper()
		conn, r := runtimeConn(t, address)
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if via != "" {
			via = "Via: " + via + "\r\n"
		}
		host := strings.TrimSuffix(strings.TrimPrefix(target, "http://"), "/")
		if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\n%sConnection: close\r\n\r\n", target, host, via); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(body)
	}
	reload := func(proxy string) {
		t.Helper()
		write(proxy)
		if err := runtimeReload(t, path); err != nil {
			t.Fatal(err)
		}
	}
	const warning = " [warn] proxy.loop_detection is disabled"
	self := "http://" + address + "/"
	// detects checks that the proxy marks requests and refuses its own, and
	// returns its Via entry.
	detects := func(when string) string {
		t.Helper()
		status, via := send(origin.URL+"/", "")
		if status != http.StatusOK || via == "" {
			t.Fatalf("%s: status %d, Via %q", when, status, via)
		}
		if status, _ := send(self, ""); status != http.StatusLoopDetected {
			t.Fatalf("%s: a request to the proxy itself got %d, want 508", when, status)
		}
		return via
	}

	write(`{}`)
	runtimeStart(t, path)
	own := detects("by default")
	if strings.Contains(readLog(t, mainLog), warning) {
		t.Fatalf("warned by default:\n%s", readLog(t, mainLog))
	}

	reload(`{"loop_detection":false}`)
	waitLog(t, mainLog, warning)
	if status, via := send(origin.URL+"/", ""); status != http.StatusOK || via != "" {
		t.Fatalf("off: status %d, Via %q", status, via)
	}
	if status, _ := send(origin.URL+"/", own); status != http.StatusOK {
		t.Fatalf("off: a request with the proxy's own Via got %d", status)
	}
	if status, _ := send(self, ""); status != http.StatusBadGateway {
		t.Fatalf("off: a request to the proxy itself got %d, want 502 from the connection limit", status)
	}
	// The connections of the loop are closing.
	time.Sleep(200 * time.Millisecond)

	reload(`{"loop_detection":true}`)
	detects("on again")
	// The tokens outlive the reloads.
	if status, _ := send(origin.URL+"/", own); status != http.StatusLoopDetected {
		t.Fatalf("on again: a request with the earlier Via got %d, want 508", status)
	}
	if got := strings.Count(readLog(t, mainLog), warning); got != 1 {
		t.Fatalf("%d warnings, want 1:\n%s", got, readLog(t, mainLog))
	}
}
