package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"http-proxy/internal/reverse"
)

// servedCertificate makes a TLS handshake with address for serverName, or
// without a server name if it is empty, and returns the connection and the
// common name of the certificate it got. It checks that the listener offers
// HTTP/2.
func servedCertificate(t *testing.T, address, serverName string) (*tls.Conn, string) {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", address, &tls.Config{ServerName: serverName, InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatalf("%q: %v", serverName, err)
	}
	t.Cleanup(func() { conn.Close() })
	state := conn.ConnectionState()
	if state.NegotiatedProtocol != "h2" {
		t.Errorf("%q: ALPN = %q, want h2", serverName, state.NegotiatedProtocol)
	}
	return conn, state.PeerCertificates[0].Subject.CommonName
}

// connectProxyTo returns the URL of a proxy that connects every CONNECT
// request to address, whatever host it names, so that a test can use host names
// that do not resolve.
func connectProxyTo(t *testing.T, address string) *url.URL {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target, err := net.Dial("tcp", address)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer target.Close()
		conn, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
		go func() {
			_, _ = io.Copy(target, buffered)
			target.Close()
		}()
		_, _ = io.Copy(conn, target)
	}))
	t.Cleanup(server.Close)
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// TestCertificateByServerName runs a reverse proxy with several certificates on
// both listeners. Two agents connect to it by different host names, and each
// trusts only the certificate of its own. Reloads then change the certificates
// while the agents stay connected.
func TestCertificateByServerName(t *testing.T) {
	const firstHost, secondHost = "rproxy.example.com", "myproxy.hello.net"
	e := newLogTestEnv(t)
	entry := func(names ...string) (map[string]any, *x509.CertPool) {
		cert, key, roots := namedCertificate(t, e.dir, names...)
		return map[string]any{"cert": cert, "key": key}, roots
	}
	first, firstRoots := entry(firstHost)
	second, secondRoots := entry(secondHost)
	wildcard, _ := entry("wildcard", "*.hello.net")
	clients, _ := entry("clients.example.com")
	clientsOther, _ := entry("clients.hello.net")
	upstream := func(name string) map[string]any {
		return map[string]any{"auth": map[string]any{"type": "basic", "username": name, "password": "secret"}}
	}
	write := func(agentTLS, proxyTLS any) {
		t.Helper()
		e.proxy = map[string]any{"upstreams": map[string]any{"first": upstream("first"), "second": upstream("second")}}
		if proxyTLS != nil {
			e.proxy["tls"] = proxyTLS
		}
		e.write(map[string]any{"tls": agentTLS}, e.logWithAccess())
	}
	write([]any{first, wildcard, second}, []any{clients, clientsOther})
	s := e.start()
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("server: %v", err)
		}
	})

	want := func(address string, names map[string]string) {
		t.Helper()
		for serverName, want := range names {
			if _, got := servedCertificate(t, address, serverName); got != want {
				t.Errorf("certificate for %q = %s, want %s", serverName, got, want)
			}
		}
	}
	want(e.agents, map[string]string{
		firstHost:                      firstHost,
		secondHost:                     secondHost,
		strings.ToUpper(secondHost):    secondHost,
		"other.hello.net":              "wildcard",
		"unknown.example":              firstHost,
		"":                             firstHost,
		"clients.example.com":          firstHost,
		"two.labels.under.hello.net":   firstHost,
		"rproxy.example.com.hello.net": firstHost,
	})
	want(e.clients, map[string]string{
		"clients.example.com": "clients.example.com",
		"clients.hello.net":   "clients.hello.net",
		secondHost:            "clients.example.com",
		"":                    "clients.example.com",
	})

	// Each agent answers a tunnel with its own name and then echoes.
	connectProxy := connectProxyTo(t, e.agents)
	connect := func(name, host string, roots *x509.CertPool) {
		done := make(chan error, 1)
		go func() {
			done <- reverse.Run(ctx, func() reverse.ClientOptions {
				return reverse.ClientOptions{Address: "https://" + host + ":8443", Username: name, Password: "secret", ProxyURL: connectProxy, Roots: roots, ConnectTimeout: 5 * time.Second, RetryDelay: 20 * time.Millisecond, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					flusher := w.(http.Flusher)
					_, _ = io.WriteString(w, name+"\n")
					flusher.Flush()
					buf := make([]byte, 64)
					for {
						n, err := r.Body.Read(buf)
						_, _ = w.Write(buf[:n])
						flusher.Flush()
						if err != nil {
							return
						}
					}
				})}
			})
		}()
		t.Cleanup(func() {
			cancel()
			<-done
		})
	}
	connect("first", firstHost, firstRoots)
	connect("second", secondHost, secondRoots)
	tunnels := map[string]net.Conn{}
	readers := map[string]*bufio.Reader{}
	for _, name := range []string{"first", "second"} {
		deadline := time.Now().Add(10 * time.Second)
		for {
			conn, err := s.reverse.Dial(ctx, name, "example.com:80")
			if err == nil {
				t.Cleanup(func() { conn.Close() })
				tunnels[name], readers[name] = conn, bufio.NewReader(conn)
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("agent %s did not connect: %v", name, err)
			}
			time.Sleep(20 * time.Millisecond)
		}
		if line, err := readers[name].ReadString('\n'); err != nil || line != name+"\n" {
			t.Fatalf("tunnel of agent %s answered %q, %v", name, line, err)
		}
	}
	stillOpen := func() {
		t.Helper()
		for name, conn := range tunnels {
			if _, err := io.WriteString(conn, "ping\n"); err != nil {
				t.Errorf("tunnel of agent %s: %v", name, err)
			} else if line, err := readers[name].ReadString('\n'); err != nil || line != "ping\n" {
				t.Errorf("tunnel of agent %s echoed %q, %v", name, line, err)
			}
		}
	}
	stillOpen()

	const (
		agentWarning  = " [warn] agent_listener.tls changed; "
		clientWarning = " [warn] proxy.tls changed; "
	)
	reload := func(agentWarnings, clientWarnings int) {
		t.Helper()
		if err := s.Reload(); err != nil {
			t.Fatal(err)
		}
		if log := e.log(); strings.Count(log, agentWarning) != agentWarnings || strings.Count(log, clientWarning) != clientWarnings {
			t.Fatalf("want %d agent and %d client warnings:\n%s", agentWarnings, clientWarnings, log)
		}
		stillOpen()
	}

	// Removed, for agents only.
	write([]any{first, wildcard}, []any{clients, clientsOther})
	reload(1, 0)
	want(e.agents, map[string]string{firstHost: firstHost, secondHost: "wildcard"})
	// Reordered, for both. The first certificate is the fallback.
	write([]any{wildcard, first}, []any{clientsOther, clients})
	reload(2, 1)
	want(e.agents, map[string]string{firstHost: firstHost, secondHost: "wildcard", "": "wildcard"})
	want(e.clients, map[string]string{"clients.example.com": "clients.example.com", "": "clients.hello.net"})
	// Added again, for agents only.
	write([]any{wildcard, first, second}, []any{clientsOther, clients})
	reload(3, 1)
	want(e.agents, map[string]string{secondHost: secondHost})
	reload(3, 1)

	// Rejected reloads change nothing.
	for _, tc := range []struct {
		agentTLS, proxyTLS any
		want               string
	}{
		{[]any{}, []any{clients}, "agent_listener.tls: must not be empty"},
		{[]any{first, map[string]any{"cert": first["cert"], "key": second["key"]}}, []any{clients}, "agent_listener.tls[1]: load certificate and key: "},
		{nil, []any{clients}, "agent_listener.tls: switching the agent listener between HTTP and HTTPS requires a restart"},
		{[]any{first}, nil, "proxy.tls: switching the client listener between HTTP and HTTPS requires a restart"},
	} {
		write(tc.agentTLS, tc.proxyTLS)
		if err := s.Reload(); err == nil || !strings.HasPrefix(err.Error(), "config "+e.path+": "+tc.want) {
			t.Errorf("reload error = %v, want %q", err, tc.want)
		}
	}
	want(e.agents, map[string]string{secondHost: secondHost, "": "wildcard"})
	want(e.clients, map[string]string{"": "clients.hello.net"})
	stillOpen()
	if log := e.log(); strings.Contains(log, "PRIVATE") || strings.Contains(log, "lost") {
		t.Errorf("unexpected log:\n%s", log)
	}
}
