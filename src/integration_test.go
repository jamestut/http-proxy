package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func integrationConnect(t *testing.T, proxy, target, credential string) (net.Conn, *bufio.Reader, int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxy, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if credential != "" {
		credential = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(credential)) + "\r\n"
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, target, credential); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
	}
	return conn, reader, response.StatusCode
}

func TestIntegrationTunnelSurvivesReload(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	addr := runtimeTestAddress(t)
	config := func(password string) string {
		return runtimeConfig(addr, fmt.Sprintf(`{"auth":{"type":"basic","credentials":[{"username":"client","password":%q}]}}`, password))
	}
	runtimeWrite(t, path, config("first"))
	runtimeStart(t, path)
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
		}
	}()
	conn, reader, status := integrationConnect(t, addr, echo.Addr().String(), "client:first")
	defer conn.Close()
	if status != http.StatusOK {
		t.Fatalf("CONNECT status %d", status)
	}
	check := func(s string) {
		t.Helper()
		if _, err := io.WriteString(conn, s); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(s))
		if _, err := io.ReadFull(reader, buf); err != nil {
			t.Fatal(err)
		}
		if string(buf) != s {
			t.Fatalf("echo %q, want %q", buf, s)
		}
	}
	check("before")
	runtimeWrite(t, path, config("second"))
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	check("after")
	old, _, status := integrationConnect(t, addr, echo.Addr().String(), "client:first")
	old.Close()
	if status != http.StatusProxyAuthRequired {
		t.Fatalf("old credential status %d", status)
	}
	fresh, _, status := integrationConnect(t, addr, echo.Addr().String(), "client:second")
	fresh.Close()
	if status != http.StatusOK {
		t.Fatalf("new credential status %d", status)
	}
}

func TestIntegrationUpstreamCAReload(t *testing.T) {
	dir := runtimeTestDir(t)
	certPath, keyPath := runtimeCert(t, dir, "localhost")
	otherCert, _ := runtimeCert(t, dir, "other")
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	upstream.EnableHTTP2 = true
	upstream.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	upstream.StartTLS()
	defer upstream.Close()
	_, port, err := net.SplitHostPort(upstream.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	addr := runtimeTestAddress(t)
	writeConfig := func(ca string) {
		runtimeWrite(t, path, runtimeConfig(addr, fmt.Sprintf(`{"upstreams":{"u":{"host":"https://localhost:%s","ca":%q}},"defaults":{"ip":"u"}}`, port, ca)))
	}
	writeConfig(certPath)
	runtimeStart(t, path)
	connect := func() int {
		conn, _, status := integrationConnect(t, addr, "127.0.0.1:12345", "")
		conn.Close()
		return status
	}
	if status := connect(); status != http.StatusOK {
		t.Fatalf("trusted upstream status %d", status)
	}
	writeConfig(otherCert)
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	if status := connect(); status != http.StatusBadGateway {
		t.Fatalf("removed trust status %d", status)
	}
	writeConfig(certPath)
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	if status := connect(); status != http.StatusOK {
		t.Fatalf("restored trust status %d", status)
	}
}

func TestIntegrationUpstreamH2CMultiplexing(t *testing.T) {
	dir := runtimeTestDir(t)
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
		}
	}()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "item %s", strings.TrimPrefix(r.URL.Path, "/item/"))
	}))
	defer origin.Close()

	upAddr := runtimeTestAddress(t)
	upPath := filepath.Join(dir, "upstream.json")
	upLog := filepath.Join(dir, "upstream.log")
	upAccessLog := filepath.Join(dir, "upstream-access.log")
	runtimeWrite(t, upPath, fmt.Sprintf(
		`{"listen":%s,"log":{"file":%q,"access":{"enabled":true,"file":%q}},"proxy":{"auth":{"type":"basic","credentials":[{"username":"up","password":"secret"}]}}}`,
		runtimeListen(upAddr), upLog, upAccessLog,
	))
	runtimeStart(t, upPath)
	waitLog(t, upLog, " [info] listening on "+upAddr+" (HTTP)\n")

	downAddr := runtimeTestAddress(t)
	downPath := filepath.Join(dir, "downstream.json")
	downLog := filepath.Join(dir, "downstream.log")
	runtimeWrite(t, downPath, fmt.Sprintf(
		`{"listen":%s,"log":{"level":"debug","file":%q},"proxy":{"upstreams":{"u":{"host":%q,"auth":{"type":"basic","username":"up","password":"secret"},"h2c":true}},"defaults":{"ip":"u"}}}`,
		runtimeListen(downAddr), downLog, "http://"+upAddr,
	))
	runtimeStart(t, downPath)
	waitLog(t, downLog, " [info] listening on "+downAddr+" (HTTP)\n")

	const tunnels = 3
	type tunnel struct {
		conn   net.Conn
		reader *bufio.Reader
	}
	openTunnels := make([]tunnel, tunnels)
	var openWG sync.WaitGroup
	openErrs := make([]error, tunnels)
	for i := range tunnels {
		openWG.Add(1)
		go func(i int) {
			defer openWG.Done()
			conn, err := net.DialTimeout("tcp", downAddr, 3*time.Second)
			if err != nil {
				openErrs[i] = err
				return
			}
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			target := echo.Addr().String()
			if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
				conn.Close()
				openErrs[i] = err
				return
			}
			reader := bufio.NewReader(conn)
			resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
			if err != nil {
				conn.Close()
				openErrs[i] = err
				return
			}
			if resp.StatusCode != http.StatusOK {
				_ = resp.Body.Close()
				conn.Close()
				openErrs[i] = fmt.Errorf("tunnel %d CONNECT status = %d", i, resp.StatusCode)
				return
			}
			openTunnels[i] = tunnel{conn: conn, reader: reader}
		}(i)
	}
	openWG.Wait()
	for i, err := range openErrs {
		if err != nil {
			t.Fatal(err)
		}
		defer openTunnels[i].conn.Close()
	}

	// Send concurrent HTTP requests while all CONNECT tunnels stay open.
	downURL, _ := url.Parse("http://" + downAddr)
	transport := &http.Transport{Proxy: http.ProxyURL(downURL)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}

	const httpRequests = 3
	var reqWG sync.WaitGroup
	reqErrs := make([]error, httpRequests)
	for i := range httpRequests {
		reqWG.Add(1)
		go func(i int) {
			defer reqWG.Done()
			resp, err := client.Get(origin.URL + "/item/" + strconv.Itoa(i))
			if err != nil {
				reqErrs[i] = err
				return
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				reqErrs[i] = err
				return
			}
			if want := "item " + strconv.Itoa(i); resp.StatusCode != http.StatusOK || string(body) != want {
				reqErrs[i] = fmt.Errorf("request %d: status=%d body=%q, want 200 %q", i, resp.StatusCode, body, want)
			}
		}(i)
	}
	reqWG.Wait()
	for _, err := range reqErrs {
		if err != nil {
			t.Fatal(err)
		}
	}

	// Exchange data concurrently across the open multiplexed CONNECT tunnels.
	var ioWG sync.WaitGroup
	ioErrs := make([]error, tunnels)
	for i := range tunnels {
		ioWG.Add(1)
		go func(i int) {
			defer ioWG.Done()
			msg := "tunnel-" + strconv.Itoa(i)
			if _, err := io.WriteString(openTunnels[i].conn, msg); err != nil {
				ioErrs[i] = err
				return
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(openTunnels[i].reader, got); err != nil {
				ioErrs[i] = err
				return
			}
			if string(got) != msg {
				ioErrs[i] = fmt.Errorf("tunnel %d echo = %q, want %q", i, got, msg)
			}
			openTunnels[i].conn.Close()
		}(i)
	}
	ioWG.Wait()
	for _, err := range ioErrs {
		if err != nil {
			t.Fatal(err)
		}
	}

	waitLog(t, downLog, ` [debug] connected to upstream "u" over HTTP/2 (h2c)`+"\n")
	if got := readLog(t, downLog); strings.Contains(got, "reusing the HTTP/2 connection") {
		t.Errorf("per-request reuse debug line in main log:\n%s", got)
	}
	if got := strings.Count(readLog(t, downLog), `connected to upstream "u" over HTTP/2 (h2c)`); got != 1 {
		t.Fatalf("h2c upstream connections = %d, want 1:\n%s", got, readLog(t, downLog))
	}

	wantAccess := tunnels + httpRequests
	deadline := time.Now().Add(5 * time.Second)
	for strings.Count(readLog(t, upAccessLog), `HTTP/2.0" 200`) < wantAccess {
		if time.Now().After(deadline) {
			t.Fatalf("upstream access log has %d HTTP/2.0 200 entries, want %d:\n%s",
				strings.Count(readLog(t, upAccessLog), `HTTP/2.0" 200`), wantAccess, readLog(t, upAccessLog))
		}
		time.Sleep(10 * time.Millisecond)
	}
}
