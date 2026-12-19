package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRuntimeCertificateByServerName checks that a client gets the certificate
// for the server name it asks for, over HTTP/1.1 and HTTP/2, and that a reload
// changes the certificates of new connections only.
func TestRuntimeCertificateByServerName(t *testing.T) {
	dir := runtimeTestDir(t)
	path, mainLog := filepath.Join(dir, "config.json"), filepath.Join(dir, "main.log")
	addr := runtimeTestAddress(t)
	entry := func(name string) string {
		cert, key := runtimeCert(t, dir, name)
		return fmt.Sprintf(`{"cert":%q,"key":%q}`, cert, key)
	}
	first, second, wildcard := entry("proxy.example.com"), entry("proxy.hello.net"), entry("*.hello.net")
	write := func(proxy string) {
		t.Helper()
		runtimeWrite(t, path, fmt.Sprintf(`{"listen":%s,"log":{"file":%q},"proxy":%s}`, runtimeListen(addr), mainLog, proxy))
	}
	writeTLS := func(entries ...string) {
		t.Helper()
		write(`{"tls":[` + strings.Join(entries, ",") + `]}`)
	}
	dial := func(serverName, protocol string) *tls.Conn {
		t.Helper()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{ServerName: serverName, InsecureSkipVerify: true, NextProtos: []string{protocol}})
		if err != nil {
			t.Fatalf("%q: %v", serverName, err)
		}
		t.Cleanup(func() { conn.Close() })
		if got := conn.ConnectionState().NegotiatedProtocol; got != protocol {
			t.Errorf("%q: ALPN = %q, want %s", serverName, got, protocol)
		}
		return conn
	}
	want := func(names map[string]string) {
		t.Helper()
		for serverName, want := range names {
			for _, protocol := range []string{"h2", "http/1.1"} {
				if got := dial(serverName, protocol).ConnectionState().PeerCertificates[0].Subject.CommonName; got != want {
					t.Errorf("certificate for %q over %s = %s, want %s", serverName, protocol, got, want)
				}
			}
		}
	}
	const warning = " [warn] proxy.tls changed; the new certificates apply to clients that connect afterwards, and connections already open keep the one they have\n"
	reload := func(warnings int) {
		t.Helper()
		if err := runtimeReload(t, path); err != nil {
			t.Fatal(err)
		}
		if log := readLog(t, mainLog); strings.Count(log, warning) != warnings || strings.Contains(log, "PRIVATE") {
			t.Fatalf("want %d warnings:\n%s", warnings, log)
		}
	}

	writeTLS(first)
	runtimeStart(t, path)
	want(map[string]string{"proxy.example.com": "proxy.example.com", "proxy.hello.net": "proxy.example.com"})

	// A connection that is open through every reload.
	open := dial("proxy.hello.net", "http/1.1")
	reader := bufio.NewReader(open)
	stillOpen := func() {
		t.Helper()
		if _, err := io.WriteString(open, "GET / HTTP/1.1\r\nHost: "+addr+"\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatalf("the open connection ended: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	stillOpen()

	// Added.
	writeTLS(first, wildcard, second)
	reload(1)
	stillOpen()
	want(map[string]string{
		"proxy.example.com": "proxy.example.com",
		"proxy.hello.net":   "proxy.hello.net",
		"PROXY.Hello.NET":   "proxy.hello.net",
		"other.hello.net":   "*.hello.net",
		"unknown.example":   "proxy.example.com",
		"":                  "proxy.example.com",
	})

	// The second one renewed in place.
	before := dial("proxy.hello.net", "h2").ConnectionState().PeerCertificates[0]
	entry("proxy.hello.net")
	reload(2)
	stillOpen()
	if after := dial("proxy.hello.net", "h2").ConnectionState().PeerCertificates[0]; after.Equal(before) || after.Subject.CommonName != "proxy.hello.net" {
		t.Errorf("renewed certificate not served, got serial %v, before %v", after.SerialNumber, before.SerialNumber)
	}

	// Removed and reordered.
	writeTLS(wildcard, first)
	reload(3)
	stillOpen()
	want(map[string]string{"proxy.hello.net": "*.hello.net", "proxy.example.com": "proxy.example.com", "": "*.hello.net"})
	reload(3)

	// Rejected reloads keep the certificates.
	for _, tc := range []struct{ proxy, want string }{
		{`{"tls":[]}`, "proxy.tls: must not be empty"},
		{`{"tls":` + first + `}`, "proxy.tls: must be an array, not an object"},
		{`{"tls":[` + first + `,{"cert":"missing.crt","key":"missing.key"}]}`, "proxy.tls[1].cert: open "},
		{`{"tls":null}`, "proxy.tls: switching the client listener between HTTP and HTTPS requires a restart"},
		{`{}`, "proxy.tls: switching the client listener between HTTP and HTTPS requires a restart"},
	} {
		write(tc.proxy)
		if err := runtimeReload(t, path); err == nil || !strings.HasPrefix(err.Error(), "config "+path+": "+tc.want) {
			t.Errorf("%s: reload error = %v, want %q", tc.proxy, err, tc.want)
		}
	}
	stillOpen()
	want(map[string]string{"proxy.hello.net": "*.hello.net", "": "*.hello.net"})
}
