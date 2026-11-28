package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"http-proxy/internal/control"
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

func runtimeTestAddress(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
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

func runtimeConfig(addr, proxy string) string {
	return fmt.Sprintf(`{"listen":%q,"proxy":%s}`, addr, proxy)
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

func TestRuntimeWildcardListenAndReload(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	ipv6, err := net.Listen("tcp6", "[::1]:0")
	hasIPv6 := err == nil
	if hasIPv6 {
		ipv6.Close()
	}

	for _, host := range []string{"", "0.0.0.0", "::"} {
		t.Run("host="+host, func(t *testing.T) {
			_, port, err := net.SplitHostPort(runtimeTestAddress(t))
			if err != nil {
				t.Fatal(err)
			}
			listen := net.JoinHostPort(host, port)
			runtimeWrite(t, path, runtimeConfig(listen, `{"auth":{"type":"basic","credentials":[{"username":"client","password":"first"}]}}`))
			s := runtimeStart(t, path)
			for _, client := range []string{"127.0.0.1", "::1"} {
				if client == "::1" && !hasIPv6 {
					continue
				}
				address := net.JoinHostPort(client, port)
				transport := &http.Transport{}
				httpClient := &http.Client{Transport: transport, Timeout: 5 * time.Second}
				resp, err := httpClient.Get("http://" + address + "/")
				if err != nil {
					t.Fatalf("connect to %s: %v", address, err)
				}
				resp.Body.Close()
				transport.CloseIdleConnections()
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

func TestRuntimeWildcardPortConflict(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	occupied, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	port := occupied.Addr().(*net.TCPAddr).Port
	runtimeWrite(t, path, runtimeConfig(fmt.Sprintf(":%d", port), `{}`))
	if s, err := newService(path); err == nil {
		s.listener.Close()
		t.Fatal("wildcard listen succeeded with wildcard port occupied")
	} else if !strings.HasPrefix(err.Error(), "listen: ") {
		t.Fatalf("error = %v", err)
	}
}

func TestExampleConfig(t *testing.T) {
	if _, err := loadConfig("../examples/config.example.json"); err != nil {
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
	runtimeWrite(t, path, runtimeConfig(addr, `{"auth":{"type":"basic","credentials":[{"username":"newuser","password":"secret"}]}}`))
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
	cert, key := runtimeCert(t, dir, "switch")
	runtimeWrite(t, path, runtimeConfig(addr, fmt.Sprintf(`{"tls":{"cert":%q,"key":%q}}`, cert, key)))
	if err := runtimeReload(t, path); err == nil || err.Error() != "config "+path+": proxy.tls: switching the client listener between HTTP and HTTPS requires a restart" {
		t.Fatalf("mode change: %v", err)
	}
	if r.current.Load() != active {
		t.Fatal("TLS mode change replaced configuration")
	}
	runtimeWrite(t, path, runtimeConfig(runtimeTestAddress(t), `{}`))
	if err := runtimeReload(t, path); err == nil || err.Error() != "config "+path+": listen: changing the listen address requires a restart" {
		t.Fatalf("listen change: %v", err)
	}
	if r.current.Load() != active {
		t.Fatal("listen change replaced configuration")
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
	runtimeWrite(t, path, runtimeConfig(addr, fmt.Sprintf(`{"tls":{"cert":%q,"key":%q}}`, firstCert, firstKey)))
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
	runtimeWrite(t, path, runtimeConfig(addr, fmt.Sprintf(`{"tls":{"cert":%q,"key":%q}}`, secondCert, secondKey)))
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	if got := getCert(); got != "second" {
		t.Fatalf("reloaded cert = %s", got)
	}
	if r.proxyConfig.Load().Certificate == nil {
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
		runtimeWrite(t, path, runtimeConfig(addr, fmt.Sprintf(`{"tls":{"cert":%q,"key":%q},"auth":{"type":"basic","credentials":[{"username":"client","password":%q}]}}`, cert, key, password)))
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
	if status, reused := request("first"); status != http.StatusProxyAuthRequired || !reused {
		t.Fatalf("old credentials after reload: status %d, reused %v", status, reused)
	}
	if status, reused := request("second"); status == http.StatusProxyAuthRequired || !reused {
		t.Fatalf("new credentials after reload: status %d, reused %v", status, reused)
	}
}
