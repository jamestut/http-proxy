package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/control"
	"http-proxy/internal/listen/listentest"
)

func runtimeTestDir(t *testing.T) string {
	t.Helper()
	// Keep Unix socket paths short on systems with a small sockaddr_un limit.
	dir, err := os.MkdirTemp("/tmp", "http-proxy-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	t.Setenv("XDG_RUNTIME_DIR", dir)
	return dir
}

func local(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }

func runtimeTestAddress(t *testing.T) string {
	t.Helper()
	return listentest.FreeAddress(t)
}

func runtimeWrite(t *testing.T, path, value string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runtimeCert(t *testing.T, dir, name string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyBytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// runtimeListen returns the "listen" list for "host:port" addresses.
func runtimeListen(addrs ...string) string {
	entries := make([]string, len(addrs))
	for i, addr := range addrs {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			panic(err)
		}
		entries[i] = fmt.Sprintf(`{"host":%q,"port":%s}`, host, port)
	}
	return "[" + strings.Join(entries, ",") + "]"
}

func runtimeConfig(addr, proxy string) string {
	return fmt.Sprintf(`{"listen":%s,"proxy":%s}`, runtimeListen(addr), proxy)
}

// runtimeStart starts a service with its control socket, as the run command does.
func runtimeStart(t *testing.T, path string) *service {
	t.Helper()
	path, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := control.Acquire(program.Name, path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newService(path)
	if err != nil {
		instance.Close()
		t.Fatal(err)
	}
	go instance.Serve(s.Reload)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("server stopped: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
		instance.Close()
		s.log.Close()
	})
	return s
}

func runtimeReload(t *testing.T, path string) error {
	t.Helper()
	return control.SendReload(program.Name, path)
}

func TestRuntimeListenDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	runtimeWrite(t, path, `{"proxy":{}}`)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.listen.Strings(), " "); got != "127.0.0.1:8080 [::1]:8080" || !cfg.listen.Default {
		t.Errorf("default listen = %s", got)
	}
}

func TestRuntimeListenAddresses(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	hasIPv6 := listentest.HasIPv6()

	// Each address listens only for its own address family, so the wildcards
	// of the two families never conflict and neither one covers the other.
	for _, tc := range []struct {
		name  string
		hosts []string
		v4    bool
		v6    bool
	}{
		{"loopback", []string{"127.0.0.1", "::1"}, true, true},
		{"all IPv4", []string{"0.0.0.0"}, true, false},
		{"all IPv6", []string{"::"}, false, true},
		{"all", []string{"0.0.0.0", "::"}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !hasIPv6 && (tc.v6 || len(tc.hosts) > 1) {
				t.Skip("IPv6 is not available")
			}
			port := listentest.FreePort(t)
			var addrs []string
			for _, host := range tc.hosts {
				addrs = append(addrs, net.JoinHostPort(host, strconv.Itoa(port)))
			}
			runtimeWrite(t, path, fmt.Sprintf(`{"listen":%s,"proxy":{"auth":{"client":{"password":"first"}}}}`, runtimeListen(addrs...)))
			s := runtimeStart(t, path)
			for _, client := range []struct {
				host string
				open bool
			}{{"127.0.0.1", tc.v4}, {"::1", tc.v6}} {
				if client.host == "::1" && !hasIPv6 {
					continue
				}
				address := net.JoinHostPort(client.host, strconv.Itoa(port))
				transport := &http.Transport{}
				httpClient := &http.Client{Transport: transport, Timeout: 5 * time.Second}
				resp, err := httpClient.Get("http://" + address + "/")
				transport.CloseIdleConnections()
				if !client.open {
					if err == nil {
						resp.Body.Close()
						t.Errorf("%s: connected, but no listener should accept it", address)
					}
					continue
				}
				if err != nil {
					t.Fatalf("connect to %s: %v", address, err)
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusProxyAuthRequired {
					t.Errorf("%s: status = %d, want %d", address, resp.StatusCode, http.StatusProxyAuthRequired)
				}
			}
			old := s.current.Load()
			var stdout, stderr strings.Builder
			if code := program.Exec([]string{"reload", "-c", path}, &stdout, &stderr); code != 0 || stdout.String() != "configuration reloaded\n" {
				t.Fatalf("reload exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
			}
			if s.current.Load() == old {
				t.Fatal("reload did not replace configuration")
			}
		})
	}
}

func TestRuntimeListenConflict(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	occupied, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	port := occupied.Addr().(*net.TCPAddr).Port
	runtimeWrite(t, path, fmt.Sprintf(`{"listen":[{"host":"0.0.0.0","port":%d}],"proxy":{}}`, port))
	if s, err := newService(path); err == nil {
		s.listeners.Close()
		t.Fatal("listen succeeded with its port occupied")
	} else if !strings.HasPrefix(err.Error(), "listen[0]: listen tcp4 0.0.0.0:") || !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("error = %v", err)
	}
}

// runtimeLoggedConfig returns a configuration that logs to file.
func runtimeLoggedConfig(file string, addrs ...string) string {
	return fmt.Sprintf(`{"listen":%s,"log":{"file":%q},"proxy":{}}`, runtimeListen(addrs...), file)
}

// runtimeConn is a keep-alive connection to the proxy.
func runtimeConn(t *testing.T, address string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn, bufio.NewReader(conn)
}

// runtimeRequest sends a request to the proxy, which answers it with an error
// status and keeps the connection open, and returns the status.
func runtimeRequest(conn net.Conn, r *bufio.Reader) (int, error) {
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: proxy.test\r\n\r\n"); err != nil {
		return 0, err
	}
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}

func runtimeConnClosed(conn net.Conn, r *bufio.Reader) bool {
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := r.ReadByte()
	var netErr net.Error
	return err != nil && !(errors.As(err, &netErr) && netErr.Timeout())
}

func TestRuntimeReloadAddsAndRemovesListenAddresses(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	mainLog := filepath.Join(dir, "main.log")
	ports := listentest.FreePorts(t, 3)
	a, b, c := local(ports[0]), local(ports[1]), local(ports[2])
	runtimeWrite(t, path, runtimeLoggedConfig(mainLog, a))
	s := runtimeStart(t, path)
	connA, readerA := runtimeConn(t, a)
	if _, err := runtimeRequest(connA, readerA); err != nil {
		t.Fatalf("request on %s: %v", a, err)
	}

	// Adding an address keeps the connections of the others.
	runtimeWrite(t, path, runtimeLoggedConfig(mainLog, a, b))
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	waitLog(t, mainLog, " [info] listening on "+b+" (HTTP)\n")
	connB, readerB := runtimeConn(t, b)
	if _, err := runtimeRequest(connB, readerB); err != nil {
		t.Fatalf("request on the added address: %v", err)
	}
	if _, err := runtimeRequest(connA, readerA); err != nil {
		t.Fatalf("connection on the unchanged address: %v", err)
	}

	// Removing one closes its connections, and the program keeps serving.
	old := s.current.Load()
	runtimeWrite(t, path, runtimeLoggedConfig(mainLog, b))
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	if s.current.Load() == old {
		t.Fatal("reload did not replace configuration")
	}
	if !runtimeConnClosed(connA, readerA) {
		t.Error("connection of the removed address stayed open")
	}
	waitLog(t, mainLog, " [info] stopped listening on "+a+" (HTTP) because it was removed from the config; closed 1 open connection\n")
	if _, err := runtimeRequest(connB, readerB); err != nil {
		t.Errorf("connection on the unchanged address: %v", err)
	}
	if conn, err := net.DialTimeout("tcp", a, time.Second); err == nil {
		conn.Close()
		t.Error("the removed address still accepts connections")
	}

	// A failed open is logged, the reload still applies, and the next reload
	// tries again.
	occupied, err := net.Listen("tcp4", c)
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	runtimeWrite(t, path, runtimeLoggedConfig(mainLog, b, c, a))
	old = s.current.Load()
	if err := runtimeReload(t, path); err != nil {
		t.Fatalf("reload with an address in use: %v", err)
	}
	if s.current.Load() == old {
		t.Fatal("reload did not replace configuration")
	}
	waitLog(t, mainLog, " [error] listen[1]: listen tcp4 "+c+": bind: address already in use\n")
	waitLog(t, mainLog, " [info] listening on "+a+" (HTTP)\n")
	occupied.Close()
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	conn, reader := runtimeConn(t, c)
	if _, err := runtimeRequest(conn, reader); err != nil {
		t.Errorf("request on the retried address: %v", err)
	}
	if got := strings.Count(readLog(t, mainLog), "[error]"); got != 1 {
		t.Errorf("%d errors, want 1:\n%s", got, readLog(t, mainLog))
	}
}

func TestRuntimeReloadReplacesWildcardAndLogsNoListener(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	mainLog := filepath.Join(dir, "main.log")
	ports := listentest.FreePorts(t, 2)
	runtimeWrite(t, path, runtimeLoggedConfig(mainLog, fmt.Sprintf("0.0.0.0:%d", ports[0])))
	runtimeStart(t, path)

	runtimeWrite(t, path, runtimeLoggedConfig(mainLog, local(ports[0])))
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	conn, reader := runtimeConn(t, local(ports[0]))
	if _, err := runtimeRequest(conn, reader); err != nil {
		t.Fatalf("request after replacing 0.0.0.0 with 127.0.0.1: %v", err)
	}
	if strings.Contains(readLog(t, mainLog), "[error]") {
		t.Errorf("unexpected error:\n%s", readLog(t, mainLog))
	}

	// No address can be opened: the program logs it and keeps running.
	occupied, err := net.Listen("tcp4", local(ports[1]))
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	runtimeWrite(t, path, runtimeLoggedConfig(mainLog, local(ports[1])))
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	waitLog(t, mainLog, " [error] listen: not listening on any address\n")
	occupied.Close()
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	conn, reader = runtimeConn(t, local(ports[1]))
	if _, err := runtimeRequest(conn, reader); err != nil {
		t.Errorf("request after the retry: %v", err)
	}
}

func TestExampleConfig(t *testing.T) {
	if _, err := loadConfig("../examples/http-proxy.example.jsonc"); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeReloadAtomicAndControlPermissions(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	addr := runtimeTestAddress(t)
	runtimeWrite(t, path, runtimeConfig(addr, `{}`))
	r := runtimeStart(t, path)
	socket, lock := control.Paths(program.Name, path)
	for _, item := range []struct {
		path string
		mode os.FileMode
	}{{filepath.Dir(socket), 0o700}, {socket, 0o600}, {lock, 0o600}} {
		info, err := os.Stat(item.path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != item.mode {
			t.Errorf("%s mode = %o, want %o", item.path, got, item.mode)
		}
	}
	if _, err := control.Acquire(program.Name, path); err == nil || err.Error() != "another instance is already running with config "+path {
		t.Fatalf("duplicate instance error = %v", err)
	}
	old := r.current.Load()
	runtimeWrite(t, path, runtimeConfig(addr, `{"auth":{"newuser":{"password":"secret"}}}`))
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	active := r.current.Load()
	if active == old || active.proxy.Auth == nil || active.proxy.Auth.Credentials[0].Username != "newuser" {
		t.Fatal("valid config not loaded")
	}
	runtimeWrite(t, path, runtimeConfig(addr, `{"bad": true}`))
	if err := runtimeReload(t, path); err == nil {
		t.Fatal("invalid config reload succeeded")
	}
	if r.current.Load() != active {
		t.Fatal("invalid reload replaced configuration")
	}
	for _, body := range []string{`{"auth":{}}`, `{"auth":{"newuser":{}}}`, `{"auth":{"New":{"password":"secret"}}}`} {
		runtimeWrite(t, path, runtimeConfig(addr, body))
		if err := runtimeReload(t, path); err == nil {
			t.Fatalf("reload with invalid auth %s succeeded", body)
		}
		if r.current.Load() != active {
			t.Fatalf("invalid auth %s replaced configuration", body)
		}
	}
	cert, key := runtimeCert(t, dir, "switch")
	runtimeWrite(t, path, runtimeConfig(addr, fmt.Sprintf(`{"tls":[{"cert":%q,"key":%q}]}`, cert, key)))
	if err := runtimeReload(t, path); err == nil || err.Error() != "config "+path+": proxy.tls: switching the client listener between HTTP and HTTPS requires a restart" {
		t.Fatalf("mode change: %v", err)
	}
	if r.current.Load() != active {
		t.Fatal("TLS mode change replaced configuration")
	}
	if err := runtimeReload(t, filepath.Join(dir, "other.json")); err == nil || err.Error() != "no running instance uses config "+filepath.Join(dir, "other.json") {
		t.Fatalf("reload without instance: %v", err)
	}
}

func TestRuntimeTLSCertificateReload(t *testing.T) {
	dir := runtimeTestDir(t)
	firstCert, firstKey := runtimeCert(t, dir, "first")
	secondCert, secondKey := runtimeCert(t, dir, "second")
	path := filepath.Join(dir, "config.json")
	addr := runtimeTestAddress(t)
	runtimeWrite(t, path, runtimeConfig(addr, fmt.Sprintf(`{"tls":[{"cert":%q,"key":%q}]}`, firstCert, firstKey)))
	r := runtimeStart(t, path)
	getCert := func() string {
		t.Helper()
		c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		state := c.ConnectionState()
		if state.NegotiatedProtocol != "h2" {
			t.Errorf("ALPN = %q, want h2", state.NegotiatedProtocol)
		}
		return state.PeerCertificates[0].Subject.CommonName
	}
	if got := getCert(); got != "first" {
		t.Fatalf("initial cert = %s", got)
	}
	runtimeWrite(t, path, runtimeConfig(addr, fmt.Sprintf(`{"tls":[{"cert":%q,"key":%q}]}`, secondCert, secondKey)))
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	if got := getCert(); got != "second" {
		t.Fatalf("reloaded cert = %s", got)
	}
	if len(r.proxyConfig.Load().Certificates) != 1 {
		t.Fatal("certificate missing")
	}
	runtimeWrite(t, path, runtimeConfig(addr, `{}`))
	if err := runtimeReload(t, path); err == nil {
		t.Fatal("removing TLS should require restart")
	}
	if got := getCert(); got != "second" {
		t.Fatalf("failed reload changed cert = %s", got)
	}
}

func TestRuntimeHTTP2ReloadOnExistingConnection(t *testing.T) {
	dir := runtimeTestDir(t)
	cert, key := runtimeCert(t, dir, "http2")
	path := filepath.Join(dir, "config.json")
	addr := runtimeTestAddress(t)
	writeConfig := func(password string) {
		runtimeWrite(t, path, runtimeConfig(addr, fmt.Sprintf(`{"tls":[{"cert":%q,"key":%q}],"auth":{"client":{"password":%q}}}`, cert, key, password)))
	}
	writeConfig("first")
	runtimeStart(t, path)
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	request := func(password string) (int, bool) {
		t.Helper()
		var reused bool
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), "GET", "https://"+addr+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("client:"+password)))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		if resp.ProtoMajor != 2 {
			t.Fatalf("protocol = %s", resp.Proto)
		}
		return resp.StatusCode, reused
	}
	if status, _ := request("first"); status == http.StatusProxyAuthRequired {
		t.Fatal("initial credentials rejected")
	}
	writeConfig("second")
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	if status, reused := request("second"); status == http.StatusProxyAuthRequired || !reused {
		t.Fatalf("new credentials after reload: status %d, reused %v", status, reused)
	}
	// A rejection closes the connection, so the old credentials are tried last.
	if status, reused := request("first"); status != http.StatusProxyAuthRequired || !reused {
		t.Fatalf("old credentials after reload: status %d, reused %v", status, reused)
	}
}

func TestRuntimeH2CRequestsConnectAndReload(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	addr := runtimeTestAddress(t)
	writeConfig := func(password string) {
		runtimeWrite(t, path, runtimeConfig(addr, fmt.Sprintf(`{"auth":{"client":{"password":%q}}}`, password)))
	}
	writeConfig("first")
	runtimeStart(t, path)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/hello?x=1" {
			t.Errorf("origin URI = %s, want /hello?x=1", r.URL.RequestURI())
		}
		fmt.Fprint(w, "origin ok")
	}))
	defer origin.Close()

	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()

	var httpDials atomic.Int32
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	httpTransport := &http.Transport{
		Proxy:     http.ProxyURL(&url.URL{Scheme: "http", Host: addr}),
		Protocols: protocols,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			httpDials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	}
	defer httpTransport.CloseIdleConnections()
	httpClient := &http.Client{Transport: httpTransport, Timeout: 5 * time.Second}

	httpRequest := func(password string) (int, string, bool) {
		t.Helper()
		var reused bool
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, origin.URL+"/hello?x=1", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("client:"+password)))
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.ProtoMajor != 2 {
			t.Fatalf("http protocol = %s, want HTTP/2", resp.Proto)
		}
		return resp.StatusCode, string(body), reused
	}

	var connectDials atomic.Int32
	connectTransport := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			connectDials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	defer connectTransport.CloseIdleConnections()

	openTunnel := func(password string) (int, io.WriteCloser, io.ReadCloser) {
		t.Helper()
		pr, pw := io.Pipe()
		req, err := http.NewRequest(http.MethodConnect, "http://"+addr, pr)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = echo.Addr().String()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("client:"+password)))
		resp, err := connectTransport.RoundTrip(req)
		if err != nil {
			pw.Close()
			t.Fatal(err)
		}
		if resp.ProtoMajor != 2 {
			pw.Close()
			resp.Body.Close()
			t.Fatalf("CONNECT protocol = %s, want HTTP/2", resp.Proto)
		}
		return resp.StatusCode, pw, resp.Body
	}

	assertEcho := func(w io.Writer, r io.Reader, msg string) {
		t.Helper()
		if _, err := io.WriteString(w, msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(r, got); err != nil {
			t.Fatal(err)
		}
		if string(got) != msg {
			t.Fatalf("echo = %q, want %q", got, msg)
		}
	}

	if status, body, _ := httpRequest("first"); status != http.StatusOK || body != "origin ok" {
		t.Fatalf("initial HTTP over h2c: status %d, body %q", status, body)
	}

	status, pw1, rb1 := openTunnel("first")
	defer pw1.Close()
	defer rb1.Close()
	if status != http.StatusOK {
		t.Fatalf("initial CONNECT over h2c: status %d", status)
	}
	assertEcho(pw1, rb1, "before reload")

	// Reload while the h2c connections (and an active CONNECT tunnel) are open.
	writeConfig("second")
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}

	assertEcho(pw1, rb1, "existing tunnel after reload")

	if status, body, reused := httpRequest("second"); status != http.StatusOK || body != "origin ok" || !reused {
		t.Fatalf("new credentials HTTP after reload: status %d, body %q, reused %v", status, body, reused)
	}
	status, pw2, rb2 := openTunnel("second")
	defer pw2.Close()
	defer rb2.Close()
	if status != http.StatusOK {
		t.Fatalf("new credentials CONNECT after reload: status %d", status)
	}
	assertEcho(pw2, rb2, "new tunnel after reload")

	// A rejection closes the connection, so the old credentials are tried
	// last, after the checks that need the open connections.
	if status, _, reused := httpRequest("first"); status != http.StatusProxyAuthRequired || !reused {
		t.Fatalf("old credentials HTTP after reload: status %d, reused %v", status, reused)
	}
	if status, pwOld, rbOld := openTunnel("first"); status != http.StatusProxyAuthRequired {
		pwOld.Close()
		rbOld.Close()
		t.Fatalf("old credentials CONNECT after reload: status %d, want 407", status)
	} else {
		pwOld.Close()
		rbOld.Close()
	}

	if got := httpDials.Load(); got != 1 {
		t.Fatalf("http h2c dials = %d, want 1 reused connection", got)
	}
	if got := connectDials.Load(); got != 1 {
		t.Fatalf("connect h2c dials = %d, want 1 reused connection", got)
	}
}
