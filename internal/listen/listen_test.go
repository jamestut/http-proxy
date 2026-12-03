package listen

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/configfile"
	"http-proxy/internal/listen/listentest"
	"http-proxy/internal/logging"
)

func testLogger(t *testing.T) (*logging.Logger, func() string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "main.log")
	log, err := logging.Open(logging.Config{Level: logging.DefaultLevel, File: file}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	return log, func() string {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
}

// listed returns the listen list with the given "host:port" entries.
func listed(t *testing.T, addrs ...string) configfile.Listen {
	t.Helper()
	var entries []configfile.ListenEntry
	for _, addr := range addrs {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		n, err := strconv.Atoi(port)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, configfile.ListenEntry{Host: &host, Port: &n})
	}
	l, err := configfile.ParseListen("listen", entries, 1)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// defaults returns the listen list of a configuration that leaves it out.
func defaults(t *testing.T, port int) configfile.Listen {
	t.Helper()
	l, err := configfile.ParseListen("listen", nil, port)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func local(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }

var testOptions = Options{Field: "listen", Scheme: "HTTP"}

func dialable(address string) bool {
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func addrStrings(g *Group) []string {
	var out []string
	for _, addr := range g.Addrs() {
		out = append(out, addr.String())
	}
	return out
}

func TestWildcardsOfBothFamiliesShareAPort(t *testing.T) {
	if !listentest.HasIPv6() {
		t.Skip("IPv6 is not available")
	}
	log, _ := testLogger(t)
	port := listentest.FreePort(t)
	g, err := Open(testOptions, listed(t, fmt.Sprintf("0.0.0.0:%d", port), fmt.Sprintf("[::]:%d", port)), log)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if len(g.Addrs()) != 2 {
		t.Fatalf("addresses = %v", g.Addrs())
	}
	for _, host := range []string{"127.0.0.1", "::1"} {
		if address := net.JoinHostPort(host, strconv.Itoa(port)); !dialable(address) {
			t.Errorf("cannot connect to %s", address)
		}
	}
}

func TestEachAddressBindsOnlyItsFamily(t *testing.T) {
	if !listentest.HasIPv6() {
		t.Skip("IPv6 is not available")
	}
	log, _ := testLogger(t)
	for _, tc := range []struct{ format, open, closed string }{
		{"0.0.0.0:%d", "127.0.0.1", "::1"},
		{"[::]:%d", "::1", "127.0.0.1"},
	} {
		port := listentest.FreePort(t)
		g, err := Open(testOptions, listed(t, fmt.Sprintf(tc.format, port)), log)
		if err != nil {
			t.Fatal(err)
		}
		if address := net.JoinHostPort(tc.open, strconv.Itoa(port)); !dialable(address) {
			t.Errorf("%s: cannot connect to %s", tc.format, address)
		}
		if address := net.JoinHostPort(tc.closed, strconv.Itoa(port)); dialable(address) {
			t.Errorf("%s: connected to %s", tc.format, address)
		}
		g.Close()
	}
}

func TestDifferentPortsForDifferentHosts(t *testing.T) {
	log, _ := testLogger(t)
	ports := listentest.FreePorts(t, 2)
	// A specific address on another port does not conflict with a wildcard.
	g, err := Open(testOptions, listed(t, fmt.Sprintf("0.0.0.0:%d", ports[0]), local(ports[1])), log)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	for _, port := range ports {
		if address := local(port); !dialable(address) {
			t.Errorf("cannot connect to %s", address)
		}
	}
}

func TestOpenFailureClosesTheOthers(t *testing.T) {
	log, _ := testLogger(t)
	ports := listentest.FreePorts(t, 2)
	occupied, err := net.Listen("tcp4", local(ports[1]))
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	g, err := Open(Options{Field: "agent_listener.listen"}, listed(t, local(ports[0]), local(ports[1])), log)
	if err == nil {
		g.Close()
		t.Fatal("Open succeeded with a port in use")
	}
	if want := "agent_listener.listen[1]: listen tcp4 " + local(ports[1]) + ": bind: address already in use"; err.Error() != want {
		t.Errorf("error = %v, want %q", err, want)
	}
	// The listener that did open must be closed again.
	ln, err := net.Listen("tcp4", local(ports[0]))
	if err != nil {
		t.Fatalf("first listener was left open: %v", err)
	}
	ln.Close()
}

func fakeListen(unavailable map[string]error) func(network, address string) (net.Listener, error) {
	return func(network, address string) (net.Listener, error) {
		if err, ok := unavailable[network]; ok {
			addr, _ := net.ResolveTCPAddr(network, address)
			return nil, &net.OpError{Op: "listen", Net: network, Addr: addr, Err: &os.SyscallError{Syscall: "bind", Err: err}}
		}
		return net.Listen(network, address)
	}
}

func TestDefaultAddressesSkipUnavailableOnes(t *testing.T) {
	for _, errno := range []error{syscall.EADDRNOTAVAIL, syscall.EAFNOSUPPORT} {
		log, logged := testLogger(t)
		port := listentest.FreePort(t)
		g, err := open(testOptions, defaults(t, port), log, fakeListen(map[string]error{"tcp6": errno}))
		if err != nil {
			t.Fatalf("%v: %v", errno, err)
		}
		if got := addrStrings(g); len(got) != 1 || got[0] != local(port) {
			t.Errorf("%v: addresses = %v", errno, got)
		}
		g.Close()
		want := fmt.Sprintf(" [warn] listen: skipping default address [::1]:%d: bind: %v\n", port, errno)
		if !strings.Contains(logged(), want) {
			t.Errorf("%v: log lacks %q:\n%s", errno, want, logged())
		}
	}
}

func TestDefaultAddressesAreStillFatalWhenInUseOrAllUnavailable(t *testing.T) {
	log, _ := testLogger(t)
	port := listentest.FreePort(t)

	_, err := open(testOptions, defaults(t, port), log, fakeListen(map[string]error{"tcp4": syscall.EADDRINUSE}))
	if !errors.Is(err, syscall.EADDRINUSE) || !strings.HasPrefix(err.Error(), "listen: listen tcp4 127.0.0.1:") {
		t.Errorf("address in use: error = %v", err)
	}

	_, err = open(testOptions, defaults(t, port), log, fakeListen(map[string]error{"tcp4": syscall.EADDRNOTAVAIL, "tcp6": syscall.EAFNOSUPPORT}))
	if !errors.Is(err, syscall.EADDRNOTAVAIL) || !errors.Is(err, syscall.EAFNOSUPPORT) {
		t.Errorf("nothing available: error = %v, want both causes", err)
	}
	if err != nil && (strings.Count(err.Error(), "listen: ") != 1 || !strings.HasPrefix(err.Error(), "listen: listen tcp4 127.0.0.1:") || !strings.Contains(err.Error(), "; listen tcp6 [::1]:")) {
		t.Errorf("nothing available: error = %v", err)
	}
}

func TestListedAddressesAreNeverSkipped(t *testing.T) {
	log, logged := testLogger(t)
	ports := listentest.FreePorts(t, 2)
	g, err := open(testOptions, listed(t, local(ports[0]), fmt.Sprintf("[::1]:%d", ports[1])), log, fakeListen(map[string]error{"tcp6": syscall.EADDRNOTAVAIL}))
	if err == nil {
		g.Close()
		t.Fatal("unavailable listed address was skipped")
	}
	if !errors.Is(err, syscall.EADDRNOTAVAIL) || !strings.HasPrefix(err.Error(), "listen[1]: listen tcp6 [::1]:") {
		t.Errorf("error = %v", err)
	}
	if strings.Contains(logged(), "[warn]") {
		t.Errorf("failed Open warned:\n%s", logged())
	}
	if ln, err := net.Listen("tcp4", local(ports[0])); err != nil {
		t.Errorf("first listener was left open: %v", err)
	} else {
		ln.Close()
	}
}

func TestLogListening(t *testing.T) {
	log, logged := testLogger(t)
	port := listentest.FreePort(t)
	g, err := Open(Options{Field: "listen", For: "clients", Scheme: "HTTPS"}, listed(t, local(port)), log)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	g.LogListening()
	if want := fmt.Sprintf(" [info] listening for clients on 127.0.0.1:%d (HTTPS)\n", port); !strings.Contains(logged(), want) {
		t.Errorf("log lacks %q:\n%s", want, logged())
	}
}

// serve runs g.Serve with a plain HTTP server and returns a function that
// stops it and returns its error. The handler answers "ok", and "/hijack"
// takes over the connection and holds it until the peer closes it.
func serve(t *testing.T, g *Group, useTLS bool) (stop func() error, hijacked chan struct{}) {
	t.Helper()
	hijacked = make(chan struct{}, 16)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hijack" {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
			hijacked <- struct{}{}
			io.Copy(io.Discard, conn)
			hijacked <- struct{}{}
			return
		}
		io.WriteString(w, "ok")
	})}
	if useTLS {
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.Serve(ctx, srv, useTLS) }()
	var once sync.Once
	var result error
	stop = func() error {
		once.Do(func() {
			cancel()
			select {
			case result = <-done:
			case <-time.After(5 * time.Second):
				t.Error("Serve did not return")
			}
		})
		return result
	}
	t.Cleanup(func() { stop() })
	return stop, hijacked
}

func testCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// client is a keep-alive HTTP/1.1 connection.
type client struct {
	conn net.Conn
	r    *bufio.Reader
}

func connect(t *testing.T, address string, useTLS bool) *client {
	t.Helper()
	var conn net.Conn
	var err error
	if useTLS {
		conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", address, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	} else {
		conn, err = net.DialTimeout("tcp", address, 2*time.Second)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &client{conn: conn, r: bufio.NewReader(conn)}
}

// get makes a request on the connection and returns the body.
func (c *client) get(path string) (string, error) {
	c.conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := fmt.Fprintf(c.conn, "GET %s HTTP/1.1\r\nHost: test\r\n\r\n", path); err != nil {
		return "", err
	}
	resp, err := http.ReadResponse(c.r, nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return string(body), err
}

// closed reports whether the server closes the connection soon.
func (c *client) closed() bool {
	c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := c.r.ReadByte()
	if err == nil {
		return false
	}
	var netErr net.Error
	return !errors.As(err, &netErr) || !netErr.Timeout()
}

func waitServed(t *testing.T, address string) {
	t.Helper()
	var err error
	for range 100 {
		c := connect(t, address, false)
		if _, err = c.get("/"); err == nil {
			c.conn.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s is not served: %v", address, err)
}

func TestServeAllListenersAndStopWhenCancelled(t *testing.T) {
	log, _ := testLogger(t)
	ports := listentest.FreePorts(t, 2)
	g, err := Open(testOptions, listed(t, local(ports[0]), local(ports[1])), log)
	if err != nil {
		t.Fatal(err)
	}
	stop, _ := serve(t, g, false)
	for _, port := range ports {
		waitServed(t, local(port))
	}
	if err := stop(); !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("Serve = %v, want ErrServerClosed", err)
	}
	for _, port := range ports {
		if dialable(local(port)) {
			t.Errorf("%s still accepts connections", local(port))
		}
	}
}

func TestServeTLSOnTwoListeners(t *testing.T) {
	log, _ := testLogger(t)
	ports := listentest.FreePorts(t, 2)
	g, err := Open(testOptions, listed(t, local(ports[0]), local(ports[1])), log)
	if err != nil {
		t.Fatal(err)
	}
	stop, _ := serve(t, g, true)
	for _, port := range ports {
		var body string
		var err error
		for range 50 {
			c := connect(t, local(port), true)
			if body, err = c.get("/"); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil || body != "ok" {
			t.Errorf("%s: body %q, error %v", local(port), body, err)
		}
	}
	if err := stop(); !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("Serve = %v, want ErrServerClosed", err)
	}
}

func TestServeStopsWhenAListenerFails(t *testing.T) {
	log, _ := testLogger(t)
	ports := listentest.FreePorts(t, 2)
	g, err := Open(testOptions, listed(t, local(ports[0]), local(ports[1])), log)
	if err != nil {
		t.Fatal(err)
	}
	stop, _ := serve(t, g, false)
	waitServed(t, local(ports[1]))
	// Closing a listener behind the group's back is an unexpected stop.
	netip0 := netip.MustParseAddrPort(local(ports[0]))
	g.mu.Lock()
	l := g.listeners[netip0]
	g.mu.Unlock()
	l.trackedListener.Close()
	err = stop()
	if err == nil || errors.Is(err, http.ErrServerClosed) {
		t.Errorf("Serve = %v, want the listener error", err)
	}
	if dialable(local(ports[1])) {
		t.Error("the other listener still accepts connections")
	}
}

func TestReloadAddsAnAddress(t *testing.T) {
	log, logged := testLogger(t)
	ports := listentest.FreePorts(t, 2)
	g, err := Open(Options{Field: "listen", For: "clients", Scheme: "HTTP"}, listed(t, local(ports[0])), log)
	if err != nil {
		t.Fatal(err)
	}
	stop, _ := serve(t, g, false)
	waitServed(t, local(ports[0]))
	kept := connect(t, local(ports[0]), false)
	if _, err := kept.get("/"); err != nil {
		t.Fatal(err)
	}
	g.Reload(listed(t, local(ports[0]), local(ports[1])))
	// The new address is served by the running server.
	if body, err := connect(t, local(ports[1]), false).get("/"); err != nil || body != "ok" {
		t.Errorf("new address: body %q, error %v", body, err)
	}
	if body, err := kept.get("/"); err != nil || body != "ok" {
		t.Errorf("connection on the unchanged address: body %q, error %v", body, err)
	}
	if want := fmt.Sprintf(" [info] listening for clients on %s (HTTP)\n", local(ports[1])); !strings.Contains(logged(), want) {
		t.Errorf("log lacks %q:\n%s", want, logged())
	}
	if strings.Contains(logged(), "[error]") {
		t.Errorf("unexpected error:\n%s", logged())
	}
	// Closing the group closes the added listener too.
	if err := stop(); !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("Serve = %v", err)
	}
	if dialable(local(ports[1])) {
		t.Error("the added address still accepts connections")
	}
}

func TestReloadRemovesAnAddressAndItsConnections(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%v", useTLS), func(t *testing.T) {
			log, logged := testLogger(t)
			ports := listentest.FreePorts(t, 2)
			scheme := "HTTP"
			if useTLS {
				scheme = "HTTPS"
			}
			g, err := Open(Options{Field: "listen", For: "agents", Scheme: scheme}, listed(t, local(ports[0]), local(ports[1])), log)
			if err != nil {
				t.Fatal(err)
			}
			stop, hijacked := serve(t, g, useTLS)
			waitServed(t, local(ports[0]))
			removedKeepAlive := connect(t, local(ports[0]), useTLS)
			if _, err := removedKeepAlive.get("/"); err != nil {
				t.Fatal(err)
			}
			removedTunnel := connect(t, local(ports[0]), useTLS)
			if _, err := removedTunnel.get("/hijack"); err != nil {
				t.Fatal(err)
			}
			<-hijacked
			survivor := connect(t, local(ports[1]), useTLS)
			if _, err := survivor.get("/"); err != nil {
				t.Fatal(err)
			}

			g.Reload(listed(t, local(ports[1])))

			if !removedKeepAlive.closed() {
				t.Error("keep-alive connection of the removed address stayed open")
			}
			if !removedTunnel.closed() {
				t.Error("hijacked connection of the removed address stayed open")
			}
			select {
			case <-hijacked:
			case <-time.After(3 * time.Second):
				t.Error("the handler of the hijacked connection did not end")
			}
			if dialable(local(ports[0])) {
				t.Error("the removed address still accepts connections")
			}
			if body, err := survivor.get("/"); err != nil || body != "ok" {
				t.Errorf("connection on the unchanged address: body %q, error %v", body, err)
			}
			want := fmt.Sprintf(" [info] stopped listening for agents on %s (%s) because it was removed from the config; closed 2 open connections\n", local(ports[0]), scheme)
			if !strings.Contains(logged(), want) {
				t.Errorf("log lacks %q:\n%s", want, logged())
			}
			if err := stop(); !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("Serve = %v, want ErrServerClosed", err)
			}
			if strings.Contains(logged(), "[error]") {
				t.Errorf("unexpected error:\n%s", logged())
			}
		})
	}
}

func TestServeKeepsRunningAfterReloadRemovesTheOnlyAddress(t *testing.T) {
	log, logged := testLogger(t)
	ports := listentest.FreePorts(t, 2)
	occupied, err := net.Listen("tcp4", local(ports[1]))
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	g, err := Open(testOptions, listed(t, local(ports[0])), log)
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { stopped <- g.Serve(ctx, srv, false) }()
	waitServed(t, local(ports[0]))

	// The only address is replaced by one that cannot be opened.
	g.Reload(listed(t, local(ports[1])))
	if want := fmt.Sprintf(" [error] listen[0]: listen tcp4 %s: bind: address already in use\n", local(ports[1])); !strings.Contains(logged(), want) {
		t.Errorf("log lacks %q:\n%s", want, logged())
	}
	if want := " [error] listen: not listening on any address\n"; !strings.Contains(logged(), want) {
		t.Errorf("log lacks %q:\n%s", want, logged())
	}
	select {
	case err := <-stopped:
		t.Fatalf("Serve returned after the last address was removed: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	// The next reload tries again, and the running server serves the address.
	occupied.Close()
	g.Reload(listed(t, local(ports[1])))
	if body, err := connect(t, local(ports[1]), false).get("/"); err != nil || body != "ok" {
		t.Errorf("retried address: body %q, error %v", body, err)
	}
	cancel()
	select {
	case err := <-stopped:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
}

func TestReloadReplacesAWildcardWithASpecificAddress(t *testing.T) {
	log, logged := testLogger(t)
	port := listentest.FreePort(t)
	g, err := Open(testOptions, listed(t, fmt.Sprintf("0.0.0.0:%d", port)), log)
	if err != nil {
		t.Fatal(err)
	}
	stop, _ := serve(t, g, false)
	waitServed(t, local(port))
	// The wildcard is closed before the specific address is opened, so they
	// do not conflict on any system.
	g.Reload(listed(t, local(port)))
	if got := addrStrings(g); len(got) != 1 || got[0] != local(port) {
		t.Errorf("addresses = %v", got)
	}
	if strings.Contains(logged(), "[error]") {
		t.Errorf("unexpected error:\n%s", logged())
	}
	waitServed(t, local(port))
	stop()
}

func TestReloadLogsAFailedOpenAndRetriesIt(t *testing.T) {
	log, logged := testLogger(t)
	ports := listentest.FreePorts(t, 3)
	occupied, err := net.Listen("tcp4", local(ports[1]))
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	g, err := Open(testOptions, listed(t, local(ports[0])), log)
	if err != nil {
		t.Fatal(err)
	}
	stop, _ := serve(t, g, false)
	waitServed(t, local(ports[0]))
	kept := connect(t, local(ports[0]), false)
	if _, err := kept.get("/"); err != nil {
		t.Fatal(err)
	}

	// The second address fails, and the third opens.
	g.Reload(listed(t, local(ports[0]), local(ports[1]), local(ports[2])))
	want := fmt.Sprintf(" [error] listen[1]: listen tcp4 %s: bind: address already in use\n", local(ports[1]))
	if !strings.Contains(logged(), want) {
		t.Errorf("log lacks %q:\n%s", want, logged())
	}
	if got := addrStrings(g); len(got) != 2 {
		t.Errorf("addresses = %v, want the first and the third", got)
	}
	waitServed(t, local(ports[2]))
	if body, err := kept.get("/"); err != nil || body != "ok" {
		t.Errorf("connection on the unchanged address: body %q, error %v", body, err)
	}

	// The next reload compares with the open addresses, so it retries.
	occupied.Close()
	g.Reload(listed(t, local(ports[0]), local(ports[1]), local(ports[2])))
	if got := addrStrings(g); len(got) != 3 {
		t.Errorf("addresses after the retry = %v", got)
	}
	waitServed(t, local(ports[1]))
	if n := strings.Count(logged(), "[error]"); n != 1 {
		t.Errorf("%d errors, want 1:\n%s", n, logged())
	}
	stop()
}

func TestReloadWarnsAgainAboutUnavailableDefaultAddresses(t *testing.T) {
	log, logged := testLogger(t)
	port := listentest.FreePort(t)
	g, err := open(testOptions, defaults(t, port), log, fakeListen(map[string]error{"tcp6": syscall.EADDRNOTAVAIL}))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	g.listen = fakeListen(map[string]error{"tcp6": syscall.EADDRNOTAVAIL})
	g.Reload(defaults(t, port))
	want := fmt.Sprintf(" [warn] listen: skipping default address [::1]:%d: bind: %v\n", port, syscall.EADDRNOTAVAIL)
	if n := strings.Count(logged(), want); n != 2 {
		t.Errorf("%d warnings, want 2 (startup and reload):\n%s", n, logged())
	}
	if strings.Contains(logged(), "[error]") {
		t.Errorf("unexpected error:\n%s", logged())
	}
}

func TestReloadBeforeServe(t *testing.T) {
	log, _ := testLogger(t)
	ports := listentest.FreePorts(t, 2)
	g, err := Open(testOptions, listed(t, local(ports[0])), log)
	if err != nil {
		t.Fatal(err)
	}
	g.Reload(listed(t, local(ports[0]), local(ports[1])))
	serve(t, g, false)
	for _, port := range ports {
		waitServed(t, local(port))
	}
}

func TestReloadRacesShutdown(t *testing.T) {
	log, _ := testLogger(t)
	ports := listentest.FreePorts(t, 3)
	for range 5 {
		g, err := Open(testOptions, listed(t, local(ports[0])), log)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- g.Serve(ctx, srv, false) }()
		var wg sync.WaitGroup
		for i := range 4 {
			// Parse before starting the goroutine, which must not call t.Fatal.
			var lists []configfile.Listen
			for j := range 20 {
				lists = append(lists, listed(t, local(ports[(i+j)%3]), local(ports[(i+j+1)%3])))
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				for _, list := range lists {
					g.Reload(list)
				}
			}()
		}
		time.Sleep(5 * time.Millisecond)
		cancel()
		wg.Wait()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Serve did not return")
		}
		if got := g.Addrs(); len(got) != 0 {
			t.Errorf("addresses after shutdown = %v", got)
		}
		for _, port := range ports {
			if dialable(local(port)) {
				t.Errorf("%s accepts connections after shutdown", local(port))
			}
		}
	}
}

func TestReloadGroupsMovesAnAddressBetweenGroups(t *testing.T) {
	log, logged := testLogger(t)
	ports := listentest.FreePorts(t, 3)
	one, err := Open(Options{Field: "listen", For: "clients", Scheme: "HTTP"}, listed(t, local(ports[0])), log)
	if err != nil {
		t.Fatal(err)
	}
	other, err := Open(Options{Field: "agent_listener.listen", For: "agents", Scheme: "HTTP"}, listed(t, local(ports[1])), log)
	if err != nil {
		t.Fatal(err)
	}
	stopOne, _ := serve(t, one, false)
	stopOther, _ := serve(t, other, false)
	waitServed(t, local(ports[0]))
	waitServed(t, local(ports[1]))

	// Both groups give up an address that the other takes, in one reload.
	ReloadGroups(
		Change{one, listed(t, local(ports[1]), local(ports[2]))},
		Change{other, listed(t, local(ports[0]))},
	)
	if got := addrStrings(one); len(got) != 2 || got[0] != local(ports[1]) {
		t.Errorf("first group addresses = %v", got)
	}
	if got := addrStrings(other); len(got) != 1 || got[0] != local(ports[0]) {
		t.Errorf("second group addresses = %v", got)
	}
	if strings.Contains(logged(), "[error]") {
		t.Errorf("unexpected error:\n%s", logged())
	}
	for _, port := range ports {
		waitServed(t, local(port))
	}
	stopOne()
	stopOther()
}

func serveWithProtocols(t *testing.T, g *Group, readHeaderTimeout time.Duration) func() error {
	t.Helper()
	srv := &http.Server{
		Protocols:         ServerProtocols(),
		ReadHeaderTimeout: readHeaderTimeout,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "proto=%d", r.ProtoMajor)
		}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.Serve(ctx, srv, false) }()
	var once sync.Once
	var result error
	stop := func() error {
		once.Do(func() {
			cancel()
			select {
			case result = <-done:
			case <-time.After(5 * time.Second):
				t.Error("Serve did not return")
			}
		})
		return result
	}
	t.Cleanup(func() { stop() })
	return stop
}

func assertStalledClientCloses(t *testing.T, address string, timeout time.Duration, initial string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	if initial != "" {
		if _, err := io.WriteString(conn, initial); err != nil {
			t.Fatal(err)
		}
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	reply, err := io.ReadAll(conn)
	elapsed := time.Since(start)
	// net/http answers part of a request with 400 before it closes.
	if len(reply) > 0 && !strings.HasPrefix(string(reply), "HTTP/1.1 400 ") {
		t.Fatalf("client with %q received %q, want nothing or 400", initial, reply)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("client with %q did not close within 2s", initial)
	}
	if elapsed >= 5*timeout {
		t.Fatalf("client with %q closed after %v, want prompt close around %v", initial, elapsed, timeout)
	}
}

func assertH2CReusePastTimeout(t *testing.T, address string, timeout time.Duration) {
	t.Helper()
	var dials atomic.Int32
	tr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
		},
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	url := "http://" + address + "/"

	for i := range 2 {
		if i == 1 {
			time.Sleep(2 * timeout)
		}
		resp, err := hc.Get(url)
		if err != nil {
			t.Fatalf("h2c request %d: %v", i, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || string(body) != "proto=2" {
			t.Fatalf("h2c request %d: status=%d body=%q err=%v", i, resp.StatusCode, body, err)
		}
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("h2c dialed %d connections, want 1 reused connection", got)
	}
}

func TestServerProtocols(t *testing.T) {
	p := ServerProtocols()
	if !p.HTTP1() || !p.HTTP2() || !p.UnencryptedHTTP2() {
		t.Fatalf("ServerProtocols() = %+v, want HTTP1, HTTP2, and UnencryptedHTTP2", p)
	}
}

func TestHeaderTimeoutClosesStalledClients(t *testing.T) {
	log, _ := testLogger(t)
	port := listentest.FreePort(t)
	g, err := Open(testOptions, listed(t, local(port)), log)
	if err != nil {
		t.Fatal(err)
	}
	const timeout = 100 * time.Millisecond
	stop := serveWithProtocols(t, g, timeout)
	waitServed(t, local(port))

	for _, tc := range []struct {
		name    string
		initial string
	}{
		{name: "0_bytes", initial: ""},
		{name: "5_bytes", initial: "GET /"},
		{name: "14_bytes_h2_prefix", initial: "PRI * HTTP/2.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertStalledClientCloses(t, local(port), timeout, tc.initial)
		})
	}
	if err := stop(); !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("Serve = %v, want ErrServerClosed", err)
	}
}

func TestHTTP11WithinHeaderTimeout(t *testing.T) {
	log, _ := testLogger(t)
	port := listentest.FreePort(t)
	g, err := Open(testOptions, listed(t, local(port)), log)
	if err != nil {
		t.Fatal(err)
	}
	stop := serveWithProtocols(t, g, 200*time.Millisecond)
	waitServed(t, local(port))

	t.Run("normal", func(t *testing.T) {
		body, err := connect(t, local(port), false).get("/")
		if err != nil || body != "proto=1" {
			t.Fatalf("body=%q err=%v, want proto=1", body, err)
		}
	})

	t.Run("split_writes", func(t *testing.T) {
		c := connect(t, local(port), false)
		c.conn.SetDeadline(time.Now().Add(3 * time.Second))
		for _, part := range []string{"GET ", "/ HTTP/", "1.1\r\n", "Host: test\r\n\r\n"} {
			if _, err := io.WriteString(c.conn, part); err != nil {
				t.Fatal(err)
			}
			time.Sleep(15 * time.Millisecond)
		}
		resp, err := http.ReadResponse(c.r, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK || string(body) != "proto=1" {
			t.Fatalf("status=%d body=%q err=%v", resp.StatusCode, body, err)
		}
	})

	if err := stop(); !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("Serve = %v, want ErrServerClosed", err)
	}
}

func TestH2CClientSucceedsAndStaysAlivePastReadHeaderTimeout(t *testing.T) {
	log, _ := testLogger(t)
	port := listentest.FreePort(t)
	g, err := Open(testOptions, listed(t, local(port)), log)
	if err != nil {
		t.Fatal(err)
	}
	const timeout = 80 * time.Millisecond
	stop := serveWithProtocols(t, g, timeout)
	waitServed(t, local(port))

	assertH2CReusePastTimeout(t, local(port), timeout)

	if err := stop(); !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("Serve = %v, want ErrServerClosed", err)
	}
}

func TestReloadAddedListenerInheritsHeaderTimeoutAndH2C(t *testing.T) {
	log, _ := testLogger(t)
	ports := listentest.FreePorts(t, 2)
	g, err := Open(testOptions, listed(t, local(ports[0])), log)
	if err != nil {
		t.Fatal(err)
	}
	const timeout = 100 * time.Millisecond
	stop := serveWithProtocols(t, g, timeout)
	waitServed(t, local(ports[0]))

	g.Reload(listed(t, local(ports[0]), local(ports[1])))
	waitServed(t, local(ports[1]))

	assertStalledClientCloses(t, local(ports[1]), timeout, "PRI * HTTP/2.0")
	if body, err := connect(t, local(ports[1]), false).get("/"); err != nil || body != "proto=1" {
		t.Fatalf("http1 on added listener: body=%q err=%v", body, err)
	}
	assertH2CReusePastTimeout(t, local(ports[1]), timeout)

	if err := stop(); !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("Serve = %v, want ErrServerClosed", err)
	}
}

func TestGroupServePreservesHTTP2Scheme(t *testing.T) {
	log, _ := testLogger(t)
	port := listentest.FreePort(t)
	g, err := Open(Options{Field: "listen", Scheme: "HTTPS"}, listed(t, local(port)), log)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "h2https=%t tls=%t", IsHTTP2HTTPS(r.Context()), r.TLS != nil)
	}), authLimits(), log)
	srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{testCertificate(t)}}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.Serve(ctx, srv, true) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	waitDialable(t, local(port))

	tr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			return (&tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}}).DialContext(ctx, network, local(port))
		},
	}
	defer tr.CloseIdleConnections()

	for _, tc := range []struct {
		url  string
		want string
	}{
		{"http://example.com/", "h2https=false tls=true"},
		{"https://example.com/", "h2https=true tls=true"},
	} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, tc.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.url, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(body) != tc.want {
			t.Fatalf("%s: body=%q err=%v, want %q", tc.url, body, err, tc.want)
		}
	}
}

func TestServeClosesHijackedConnectionsAtShutdown(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%v", useTLS), func(t *testing.T) {
			log, _ := testLogger(t)
			ports := listentest.FreePorts(t, 1)
			g, err := Open(Options{Field: "listen", Scheme: "HTTP"}, listed(t, local(ports[0])), log)
			if err != nil {
				t.Fatal(err)
			}
			stop, hijacked := serve(t, g, useTLS)
			waitServed(t, local(ports[0]))
			keepAlive := connect(t, local(ports[0]), useTLS)
			if _, err := keepAlive.get("/"); err != nil {
				t.Fatal(err)
			}
			tunnel := connect(t, local(ports[0]), useTLS)
			if _, err := tunnel.get("/hijack"); err != nil {
				t.Fatal(err)
			}
			<-hijacked

			if err := stop(); !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("Serve = %v, want ErrServerClosed", err)
			}
			if !keepAlive.closed() || !tunnel.closed() {
				t.Errorf("connections stayed open at shutdown: keep-alive closed %v, hijacked closed %v", keepAlive.closed(), tunnel.closed())
			}
			select {
			case <-hijacked:
			case <-time.After(3 * time.Second):
				t.Error("the handler of the hijacked connection did not end")
			}
		})
	}
}

// serveBlocking runs g.Serve with a handler that ignores the connection: for
// "/block" it signals entered, and returns when release is closed. Other paths
// get an answer at once.
func serveBlocking(t *testing.T, g *Group) (cancel context.CancelFunc, entered, release chan struct{}, done chan error) {
	t.Helper()
	entered, release = make(chan struct{}, 1), make(chan struct{})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/block" {
			io.WriteString(w, "ok")
			return
		}
		entered <- struct{}{}
		<-release
	})}
	ctx, cancel := context.WithCancel(context.Background())
	done = make(chan error, 1)
	go func() { done <- g.Serve(ctx, srv, false) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-release:
		default:
			close(release)
		}
	})
	return cancel, entered, release, done
}

func TestServeWaitsForTheHandlersOfClosedConnections(t *testing.T) {
	log, _ := testLogger(t)
	ports := listentest.FreePorts(t, 1)
	g, err := Open(Options{Field: "listen", Scheme: "HTTP"}, listed(t, local(ports[0])), log)
	if err != nil {
		t.Fatal(err)
	}
	cancel, entered, release, done := serveBlocking(t, g)
	waitServed(t, local(ports[0]))
	conn, err := net.Dial("tcp", local(ports[0]))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET /block HTTP/1.1\r\nHost: x\r\n\r\n")
	<-entered

	cancel()
	select {
	case err := <-done:
		t.Fatalf("Serve returned while a handler was running: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve = %v, want ErrServerClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after the handler returned")
	}
}

func TestServeGivesUpWaitingForHandlersAtTheLimit(t *testing.T) {
	log, _ := testLogger(t)
	ports := listentest.FreePorts(t, 1)
	g, err := Open(Options{Field: "listen", Scheme: "HTTP"}, listed(t, local(ports[0])), log)
	if err != nil {
		t.Fatal(err)
	}
	g.shutdownLimit = 20 * time.Millisecond
	if !g.ShutdownDeadline().IsZero() {
		t.Error("the shutdown has a deadline before it started")
	}
	cancel, entered, _, done := serveBlocking(t, g)
	waitServed(t, local(ports[0]))
	conn, err := net.Dial("tcp", local(ports[0]))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET /block HTTP/1.1\r\nHost: x\r\n\r\n")
	<-entered

	before := time.Now()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve = %v, want ErrServerClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return at the limit")
	}
	// The wait for the handlers had the rest of that time, which is nothing.
	deadline := g.ShutdownDeadline()
	if deadline.Before(before.Add(20*time.Millisecond)) || time.Now().Before(deadline) {
		t.Errorf("deadline %v, want it between the start %v plus the limit and the return of Serve", deadline, before)
	}
}

func TestShutdownDeadlineOfSeveralGroupsIsTheEarliest(t *testing.T) {
	now := time.Now()
	early, late, none := &Group{deadline: now}, &Group{deadline: now.Add(time.Second)}, &Group{}
	if got := ShutdownDeadline(late, none, early); !got.Equal(now) {
		t.Errorf("deadline = %v, want %v", got, now)
	}
	if got := ShutdownDeadline(none); !got.IsZero() {
		t.Errorf("deadline = %v, want zero", got)
	}
}
