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
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/advanced"
	"http-proxy/internal/listen/listentest"
	"http-proxy/internal/proxy"
	"http-proxy/internal/reverse"
)

func testCertificate(t *testing.T, dir string) (string, string, *x509.CertPool) {
	t.Helper()
	return writeCertificate(t, filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), "localhost")
}

// namedCertificate is testCertificate for DNS names, the first of which is also
// the common name and the name of the files.
func namedCertificate(t *testing.T, dir string, names ...string) (string, string, *x509.CertPool) {
	t.Helper()
	return writeCertificate(t, filepath.Join(dir, names[0]+".crt"), filepath.Join(dir, names[0]+".key"), names[0], names...)
}

func writeCertificate(t *testing.T, cert, keyPath, commonName string, dnsNames ...string) (string, string, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: commonName}, DNSNames: dnsNames, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyData, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(cert, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyData}), 0600); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("failed to add test CA")
	}
	return cert, keyPath, roots
}

func freeAddress(t *testing.T) string {
	t.Helper()
	return listentest.FreeAddress(t)
}

// listenObject returns the "listen" list for "host:port" addresses.
func listenObject(t *testing.T, addresses ...string) []any {
	t.Helper()
	list := []any{}
	for _, address := range addresses {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			t.Fatal(err)
		}
		n, err := strconv.Atoi(port)
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, map[string]any{"host": host, "port": n})
	}
	return list
}

func TestEndToEndRoutingReloadAndConnectProxy(t *testing.T) {
	dir := t.TempDir()
	runtimeDir, err := os.MkdirTemp("/tmp", "rp-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(runtimeDir) })
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	cert, key, roots := testCertificate(t, dir)
	path := filepath.Join(dir, "reverse.json")
	clientAddress, agentAddress := freeAddress(t), freeAddress(t)
	writeConfig := func(password string, agent bool) {
		t.Helper()
		upstreams := map[string]any{}
		defaults := map[string]any{}
		if agent {
			upstreams["edge"] = map[string]any{"password": password}
			defaults["ip"] = "edge"
		}
		value := map[string]any{"listen": listenObject(t, clientAddress), "agent_listener": map[string]any{"listen": listenObject(t, agentAddress), "tls": []any{map[string]any{"cert": cert, "key": key}}}, "advanced": map[string]any{"agent_link": map[string]any{"shutdown_timeout": 1}}, "proxy": map[string]any{"upstreams": upstreams, "defaults": defaults}}
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig("old", true)
	r, err := newService(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serverDone := make(chan error, 1)
	go func() { serverDone <- r.Serve(ctx) }()
	defer func() {
		cancel()
		if err := <-serverDone; err != nil {
			t.Errorf("server: %v", err)
		}
	}()

	directCfg, err := proxy.ParseConfig([]byte(`{}`), path, proxy.Standalone)
	if err != nil {
		t.Fatal(err)
	}
	var direct atomic.Pointer[proxy.Config]
	direct.Store(directCfg)
	var transitCount, upstreamCount atomic.Int32
	baseHandler := proxy.NewProxyHandler(&direct, nil)
	transit := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { transitCount.Add(1); baseHandler.ServeHTTP(w, req) }))
	defer transit.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { upstreamCount.Add(1); baseHandler.ServeHTTP(w, req) }))
	defer upstream.Close()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { fmt.Fprint(w, "through agent") }))
	defer backend.Close()

	agentConfig := fmt.Sprintf(`{"upstreams":{"office":{"host":%q}},"defaults":{"ip":"office"}}`, upstream.URL)
	agentCfg, err := proxy.ParseConfig([]byte(agentConfig), path, proxy.Agent)
	if err != nil {
		t.Fatal(err)
	}
	var agentPassword atomic.Value
	agentPassword.Store("old")
	var agentCurrent atomic.Pointer[proxy.Config]
	agentCurrent.Store(agentCfg)
	proxyURL, _ := url.Parse(transit.URL)
	agentDone := make(chan error, 1)
	go func() {
		agentDone <- reverse.Run(ctx, func() reverse.ClientOptions {
			return reverse.ClientOptions{Address: "https://" + r.agentListener.Addrs()[0].String(), Username: "edge", Password: agentPassword.Load().(string), ProxyURL: proxyURL, Roots: roots, ConnectTimeout: time.Second, RetryDelay: 50 * time.Millisecond, AgentLink: advanced.AgentLinkConfig{PingIdle: time.Second, PingTimeout: time.Second}, Handler: proxy.NewProxyHandler(&agentCurrent, nil)}
		})
	}()
	proxyAddress, _ := url.Parse("http://" + r.clientListener.Addrs()[0].String())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyAddress)}, Timeout: 2 * time.Second}
	request := func() (string, error) {
		resp, err := client.Get(backend.URL)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return "", fmt.Errorf("status %d", resp.StatusCode)
		}
		var b strings.Builder
		_, err = io.Copy(&b, resp.Body)
		return b.String(), err
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		value, err := request()
		if err == nil && value == "through agent" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("agent did not become ready: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if transitCount.Load() == 0 || upstreamCount.Load() == 0 {
		t.Fatalf("expected both CONNECT proxy and agent upstream, got %d and %d", transitCount.Load(), upstreamCount.Load())
	}

	writeConfig("new", true)
	if err := r.Reload(); err != nil {
		t.Fatal(err)
	}
	// The agent is disconnected, and cannot authenticate again with the
	// credentials it has.
	deadline = time.Now().Add(5 * time.Second)
	for {
		if _, err := request(); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("credential reload did not disconnect the agent")
		}
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if _, err := request(); err == nil {
		t.Fatal("agent reconnected with its old credentials")
	}
	agentPassword.Store("new")
	deadline = time.Now().Add(5 * time.Second)
	for {
		value, err := request()
		if err == nil && value == "through agent" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("agent did not reconnect with its new credentials: %q %v", value, err)
		}
		time.Sleep(25 * time.Millisecond)
	}

	// A reload with an invalid upstream password is rejected, and the agent
	// stays connected.
	writeConfig("", true)
	if err := r.Reload(); err == nil || !strings.HasSuffix(err.Error(), "proxy.upstreams.edge.password: must not be empty") {
		t.Fatalf("reload with an empty agent password: %v", err)
	}
	if value, err := request(); err != nil || value != "through agent" {
		t.Fatalf("after a rejected reload: %q %v", value, err)
	}

	writeConfig("", false)
	if err := r.Reload(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-agentDone:
		if err != nil {
			t.Fatalf("agent did not exit cleanly: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("removed agent did not exit")
	}

	reloadWith := func(listen, agent []any) error {
		t.Helper()
		value := map[string]any{"listen": listen, "agent_listener": map[string]any{"listen": agent, "tls": []any{map[string]any{"cert": cert, "key": key}}}, "proxy": map[string]any{}}
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return r.Reload()
	}
	// Each group adds and removes its own addresses on reload.
	extraClient, extraAgent := freeAddress(t), freeAddress(t)
	if err := reloadWith(listenObject(t, clientAddress, extraClient), listenObject(t, agentAddress, extraAgent)); err != nil {
		t.Fatal(err)
	}
	if got := len(r.clientListener.Addrs()); got != 2 {
		t.Errorf("client addresses = %v", r.clientListener.Addrs())
	}
	if got := len(r.agentListener.Addrs()); got != 2 {
		t.Errorf("agent addresses = %v", r.agentListener.Addrs())
	}
	if err := reloadWith(listenObject(t, extraClient), listenObject(t, agentAddress)); err != nil {
		t.Fatal(err)
	}
	if got := r.clientListener.Addrs(); len(got) != 1 || got[0].String() != extraClient {
		t.Errorf("client addresses = %v, want only %s", got, extraClient)
	}
	if got := r.agentListener.Addrs(); len(got) != 1 || got[0].String() != agentAddress {
		t.Errorf("agent addresses = %v, want only %s", got, agentAddress)
	}
}

func testEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestEndToEndUnencryptedAgentAndH2CClient(t *testing.T) {
	dir := t.TempDir()
	runtimeDir, err := os.MkdirTemp("/tmp", "rp-h2c-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(runtimeDir) })
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)

	path := filepath.Join(dir, "reverse.json")
	clientAddress, agentAddress := freeAddress(t), freeAddress(t)
	cfgData, err := json.Marshal(map[string]any{
		"listen":         listenObject(t, clientAddress),
		"agent_listener": map[string]any{"listen": listenObject(t, agentAddress)},
		"advanced":       map[string]any{"agent_link": map[string]any{"shutdown_timeout": 1}},
		"proxy": map[string]any{
			"upstreams": map[string]any{"edge": map[string]any{"password": "secret"}},
			"defaults":  map[string]any{"ip": "edge"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, cfgData, 0600); err != nil {
		t.Fatal(err)
	}
	r, err := newService(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serverDone := make(chan error, 1)
	go func() { serverDone <- r.Serve(ctx) }()
	defer func() {
		cancel()
		if err := <-serverDone; err != nil {
			t.Errorf("server: %v", err)
		}
	}()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		fmt.Fprint(w, "through h2c agent")
	}))
	defer backend.Close()
	echoAddr := testEchoServer(t)

	agentCfg, err := proxy.ParseConfig([]byte(`{}`), path, proxy.Agent)
	if err != nil {
		t.Fatal(err)
	}
	var agentCurrent atomic.Pointer[proxy.Config]
	agentCurrent.Store(agentCfg)
	agentDone := make(chan error, 1)
	go func() {
		agentDone <- reverse.Run(ctx, func() reverse.ClientOptions {
			return reverse.ClientOptions{
				Address:        "http://" + r.agentListener.Addrs()[0].String(),
				Username:       "edge",
				Password:       "secret",
				ConnectTimeout: time.Second,
				RetryDelay:     50 * time.Millisecond,
				AgentLink:      advanced.AgentLinkConfig{PingIdle: time.Second, PingTimeout: time.Second},
				Handler:        proxy.NewProxyHandler(&agentCurrent, nil),
			}
		})
	}()

	proxyAddr := r.clientListener.Addrs()[0].String()
	proxyURL := &url.URL{Scheme: "http", Host: proxyAddr}

	// HTTP/1.1 regular HTTP through the unencrypted agent.
	h1Client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   2 * time.Second,
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := h1Client.Get(backend.URL)
		if err == nil {
			body, readErr := io.ReadAll(resp.Body)
			resp.Body.Close()
			if readErr == nil && resp.ProtoMajor == 1 && resp.StatusCode == http.StatusOK && string(body) == "through h2c agent" {
				break
			}
			err = fmt.Errorf("proto=%s status=%d body=%q err=%v", resp.Proto, resp.StatusCode, body, readErr)
		}
		if time.Now().After(deadline) {
			t.Fatalf("HTTP/1.1 via unencrypted agent did not become ready: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
	}

	// HTTP/1.1 CONNECT tunnel through the unencrypted agent.
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	connectResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	connectResp.Body.Close()
	if connectResp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP/1.1 CONNECT status = %d", connectResp.StatusCode)
	}
	if _, err := io.WriteString(conn, "h1 tunnel"); err != nil {
		t.Fatal(err)
	}
	gotH1 := make([]byte, len("h1 tunnel"))
	if _, err := io.ReadFull(br, gotH1); err != nil || string(gotH1) != "h1 tunnel" {
		t.Fatalf("HTTP/1.1 echo: %q %v", gotH1, err)
	}
	conn.Close()

	// h2c regular HTTP through the unencrypted agent.
	h2cProtocols := new(http.Protocols)
	h2cProtocols.SetUnencryptedHTTP2(true)
	h2cClient := &http.Client{
		Transport: &http.Transport{
			Proxy:     http.ProxyURL(proxyURL),
			Protocols: h2cProtocols,
		},
		Timeout: 2 * time.Second,
	}
	defer h2cClient.CloseIdleConnections()
	resp, err := h2cClient.Get(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK || string(body) != "through h2c agent" {
		t.Fatalf("h2c regular HTTP: proto=%s status=%d body=%q err=%v", resp.Proto, resp.StatusCode, body, err)
	}

	// h2c CONNECT tunnel through the unencrypted agent.
	h2cTr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, proxyAddr)
		},
	}
	defer h2cTr.CloseIdleConnections()
	pr, pw := io.Pipe()
	defer pw.Close()
	reqCtx, reqCancel := context.WithTimeout(ctx, 5*time.Second)
	defer reqCancel()
	h2cReq, err := http.NewRequestWithContext(reqCtx, http.MethodConnect, "http://"+proxyAddr, pr)
	if err != nil {
		t.Fatal(err)
	}
	h2cReq.Host = echoAddr
	h2cResp, err := h2cTr.RoundTrip(h2cReq)
	if err != nil {
		t.Fatal(err)
	}
	defer h2cResp.Body.Close()
	if h2cResp.ProtoMajor != 2 || h2cResp.StatusCode != http.StatusOK {
		t.Fatalf("h2c CONNECT: %s %d", h2cResp.Proto, h2cResp.StatusCode)
	}
	if _, err := io.WriteString(pw, "h2c tunnel"); err != nil {
		t.Fatal(err)
	}
	gotH2C := make([]byte, len("h2c tunnel"))
	if _, err := io.ReadFull(h2cResp.Body, gotH2C); err != nil || string(gotH2C) != "h2c tunnel" {
		t.Fatalf("h2c echo: %q %v", gotH2C, err)
	}

	cancel()
	if err := <-agentDone; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("agent exit: %v", err)
	}
}
