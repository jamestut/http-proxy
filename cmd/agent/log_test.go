package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"http-proxy/internal/advanced"
	"http-proxy/internal/reverse"
)

func TestLogConfigParsing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	data := `{"log":{"level":"error","file":"agent.log","access":{"enabled":true}},"agent":{"address":"https://example.com","auth":{"type":"basic","username":"agent1","password":"secret"}},"proxy":{}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.log.Level.String() != "ERROR" || cfg.log.File != filepath.Join(dir, "agent.log") || !cfg.log.Access.Enabled || cfg.log.Access.File != "" {
		t.Errorf("log config = %+v", cfg.log)
	}
	// The log is checked before the rest, so the same file gives the same error in every program.
	if err := os.WriteFile(path, []byte(`{"log":{"level":"loud"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil || err.Error() != "config "+path+`: log.level: must be one of "error", "warn", "info", or "debug"` {
		t.Errorf("error = %v", err)
	}
}

func TestChangedSettings(t *testing.T) {
	proxyURL := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	pool := func() *x509.CertPool { return x509.NewCertPool() }
	otherPool := x509.NewCertPool()
	otherPool.AddCert(httptest.NewTLSServer(nil).Certificate())
	base := reverse.ClientOptions{
		Address: "https://example.com", Username: "agent1", Password: "one",
		ProxyURL: proxyURL("http://user:pass@proxy:3128"), Roots: pool(),
		ConnectTimeout: time.Second, RetryDelay: time.Second, AgentLink: advanced.AgentLinkConfig{PingIdle: time.Second, PingTimeout: time.Second},
	}
	with := func(change func(*reverse.ClientOptions)) *reverse.ClientOptions {
		o := base
		change(&o)
		return &o
	}
	for _, tc := range []struct {
		name      string
		new       *reverse.ClientOptions
		reconnect []string
		later     []string
	}{
		{"unchanged", with(func(*reverse.ClientOptions) {}), nil, nil},
		{"same proxy and pool, reparsed", with(func(o *reverse.ClientOptions) { o.ProxyURL, o.Roots = proxyURL("http://user:pass@proxy:3128"), pool() }), nil, nil},
		{"address", with(func(o *reverse.ClientOptions) { o.Address = "https://example.com/" }), []string{"agent.address"}, nil},
		{"username", with(func(o *reverse.ClientOptions) { o.Username = "agent2" }), []string{"agent.auth"}, nil},
		{"password", with(func(o *reverse.ClientOptions) { o.Password = "two" }), []string{"agent.auth"}, nil},
		{"connect proxy host", with(func(o *reverse.ClientOptions) { o.ProxyURL = proxyURL("http://user:pass@other:3128") }), []string{"agent.connect_proxy"}, nil},
		{"connect proxy password", with(func(o *reverse.ClientOptions) { o.ProxyURL = proxyURL("http://user:new@proxy:3128") }), []string{"agent.connect_proxy"}, nil},
		{"connect proxy removed", with(func(o *reverse.ClientOptions) { o.ProxyURL = nil }), []string{"agent.connect_proxy"}, nil},
		{"ca added", with(func(o *reverse.ClientOptions) { o.Roots = otherPool }), []string{"agent.ca"}, nil},
		{"ca removed", with(func(o *reverse.ClientOptions) { o.Roots = nil }), []string{"agent.ca"}, nil},
		{"timeouts", with(func(o *reverse.ClientOptions) {
			o.ConnectTimeout, o.RetryDelay = 2*time.Second, 2*time.Second
			o.AgentLink = advanced.AgentLinkConfig{MaxTunnels: 5, TunnelBuffer: 100, PingIdle: 2 * time.Second, PingTimeout: 2 * time.Second}
		}), nil, []string{"agent.connect_timeout", "agent.retry_delay", "advanced.agent_link.max_tunnels", "advanced.agent_link.tunnel_buffer", "advanced.agent_link.ping_idle", "advanced.agent_link.ping_timeout"}},
		{"everything", with(func(o *reverse.ClientOptions) {
			o.Address, o.Username, o.Password, o.ProxyURL, o.Roots, o.AgentLink.PingIdle = "https://other", "agent2", "two", nil, otherPool, 2*time.Second
		}), []string{"agent.address", "agent.auth", "agent.connect_proxy", "agent.ca"}, []string{"advanced.agent_link.ping_idle"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reconnect, later := changedSettings(&base, tc.new)
			if strings.Join(reconnect, ",") != strings.Join(tc.reconnect, ",") || strings.Join(later, ",") != strings.Join(tc.later, ",") {
				t.Errorf("changedSettings = %v, %v; want %v, %v", reconnect, later, tc.reconnect, tc.later)
			}
		})
	}
	// A nil pool is the system pool, so it is not the same as an empty one.
	if reconnect, _ := changedSettings(with(func(o *reverse.ClientOptions) { o.Roots = nil }), &base); len(reconnect) != 1 {
		t.Errorf("nil to empty pool: %v", reconnect)
	}
}

type reloadEnv struct {
	t       *testing.T
	path    string
	mainLog string
	ca      string
	address string
}

func (e *reloadEnv) write(password, address string, agent map[string]any, log string) {
	e.t.Helper()
	extra := ""
	if e.ca != "" {
		extra += fmt.Sprintf(`,"ca":%q`, e.ca)
	}
	// The keys of advanced.agent_link go in that group, so that the tests
	// can pass them with the settings of the agent.
	link := map[string]any{}
	for k, v := range agent {
		switch k {
		case "ping_idle", "ping_timeout", "max_tunnels", "tunnel_buffer":
			link[k] = v
			continue
		}
		value, err := json.Marshal(v)
		if err != nil {
			e.t.Fatal(err)
		}
		extra += fmt.Sprintf(",%q:%s", k, value)
	}
	linkJSON, err := json.Marshal(link)
	if err != nil {
		e.t.Fatal(err)
	}
	data := fmt.Sprintf(`{"log":%s,"agent":{"address":%q,"auth":{"type":"basic","username":"agent1","password":%q}%s},"proxy":{},"advanced":{"agent_link":%s}}`, log, address, password, extra, linkJSON)
	if err := os.WriteFile(e.path, []byte(data), 0600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *reloadEnv) logText() string {
	data, err := os.ReadFile(e.mainLog)
	if err != nil {
		e.t.Fatal(err)
	}
	return string(data)
}

func (e *reloadEnv) waitLog(want string, count int) {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for strings.Count(e.logText(), want) < count {
		if time.Now().After(deadline) {
			e.t.Fatalf("log lacks %d of %q:\n%s", count, want, e.logText())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// settle waits long enough for an unwanted reconnect to show up.
func settle() { time.Sleep(300 * time.Millisecond) }

func TestReloadReconnectsOnlyForConnectionSettings(t *testing.T) {
	var accepted atomic.Int32
	server := reverse.NewServer(func(u, p string) (string, bool) {
		accepted.Add(1)
		return "agent1", u == "agent1" && (p == "one" || p == "two")
	}, time.Second, nil)
	defer server.Close()
	ts := httptest.NewUnstartedServer(server.Handler())
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	dir := t.TempDir()
	e := &reloadEnv{t: t, path: filepath.Join(dir, "config.json"), mainLog: filepath.Join(dir, "agent.log"), ca: "ca.pem", address: ts.URL}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	accessLog := filepath.Join(dir, "access.log")
	logObject := fmt.Sprintf(`{"level":"debug","file":%q,"access":{"enabled":true,"file":%q}}`, e.mainLog, accessLog)
	e.write("one", ts.URL, nil, logObject)
	s, err := newService(e.path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.log.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	}()
	connected := `[info] connected to ` + ts.URL + ` as "agent1"` + "\n"
	e.waitLog(connected, 1)

	// Nothing changed: no reconnect, no warning.
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	settle()
	if strings.Count(e.logText(), "connected to") != 1 || strings.Contains(e.logText(), "[warn]") || strings.Contains(e.logText(), "reconnecting") {
		t.Fatalf("unchanged reload disturbed the connection:\n%s", e.logText())
	}

	// Timing settings only apply from the next connection.
	e.write("one", ts.URL, map[string]any{"connect_timeout": 20, "ping_idle": 40, "ping_timeout": 25, "retry_delay": 9}, logObject)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	settle()
	text := e.logText()
	for _, field := range []string{"agent.connect_timeout", "advanced.agent_link.ping_idle", "advanced.agent_link.ping_timeout", "agent.retry_delay"} {
		want := " [warn] " + field + " changed; the new value applies from the next connection\n"
		if strings.Count(text, want) != 1 {
			t.Errorf("log lacks exactly one %q:\n%s", want, text)
		}
	}
	if strings.Count(text, "connected to") != 1 || strings.Contains(text, "reconnecting") {
		t.Fatalf("timing settings reconnected:\n%s", text)
	}
	if s.options.Load().AgentLink.PingIdle != 40*time.Second {
		t.Error("new timing settings not stored")
	}

	// Credentials need a new connection to apply.
	e.write("two", ts.URL, map[string]any{"connect_timeout": 20, "ping_idle": 40, "ping_timeout": 25, "retry_delay": 9}, logObject)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	e.waitLog("[info] reconnecting to "+ts.URL+": configuration changed (agent.auth)\n", 1)
	e.waitLog(connected, 2)

	// So does the address, even if it reaches the same server.
	e.write("two", ts.URL+"/", map[string]any{"connect_timeout": 20, "ping_idle": 40, "ping_timeout": 25, "retry_delay": 9}, logObject)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	e.waitLog("[info] reconnecting to "+ts.URL+"/: configuration changed (agent.address)\n", 1)
	e.waitLog("[info] connected to "+ts.URL+`/ as "agent1"`+"\n", 1)

	// A change that needs a reconnect and a timing change reconnects once, and
	// the timing change applies to the new connection without a warning.
	warnings := strings.Count(e.logText(), "[warn]")
	e.write("one", ts.URL+"/", map[string]any{"connect_timeout": 20, "ping_idle": 50, "ping_timeout": 25, "retry_delay": 9}, logObject)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	e.waitLog(`(agent.auth)`, 2)
	e.waitLog("[info] connected to "+ts.URL+`/ as "agent1"`+"\n", 2)
	if got := strings.Count(e.logText(), "[warn]"); got != warnings {
		t.Errorf("reconnecting reload warned about timing:\n%s", e.logText())
	}

	// A rejected reload changes nothing and does not reconnect.
	before := s.options.Load()
	connects := strings.Count(e.logText(), "connected to")
	e.write("two", ts.URL, nil, fmt.Sprintf(`{"file":%q}`, filepath.Join(dir, "moved.log")))
	if err := s.Reload(); err == nil || err.Error() != "config "+e.path+": log.file: changing the log file requires a restart" {
		t.Fatalf("reload error = %v", err)
	}
	e.write("two", ts.URL, map[string]any{"ping_idle": "bogus"}, logObject)
	if err := s.Reload(); err == nil {
		t.Fatal("invalid reload accepted")
	}
	settle()
	if s.options.Load() != before || strings.Count(e.logText(), "connected to") != connects {
		t.Errorf("rejected reload had an effect:\n%s", e.logText())
	}
}

func TestPlainHTTPAddressWarning(t *testing.T) {
	const wantWarn = "[warn] agent.address uses plain HTTP, so agent credentials and traffic are not encrypted\n"

	server := reverse.NewServer(func(u, p string) (string, bool) {
		return "agent1", u == "agent1" && p == "one"
	}, time.Second, nil)
	defer server.Close()

	ts := httptest.NewUnstartedServer(server.Handler())
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	h2cSrv := &http.Server{
		Handler:   server.Handler(),
		Protocols: protocols,
		ErrorLog:  log.New(io.Discard, "", 0),
	}
	h2cDone := make(chan struct{})
	go func() {
		defer close(h2cDone)
		_ = h2cSrv.Serve(ln)
	}()
	defer func() {
		h2cSrv.Close()
		<-h2cDone
	}()
	h2cURL := "http://" + ln.Addr().String()

	// Starting with plain HTTP logs the warning at startup and on reload.
	dir := t.TempDir()
	e := &reloadEnv{t: t, path: filepath.Join(dir, "config.json"), mainLog: filepath.Join(dir, "agent.log")}
	logObject := fmt.Sprintf(`{"level":"info","file":%q}`, e.mainLog)
	e.write("one", h2cURL, nil, logObject)
	s, err := newService(e.path)
	if err != nil {
		t.Fatal(err)
	}
	e.waitLog(wantWarn, 1)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	e.waitLog(`[info] connected to `+h2cURL+` as "agent1"`+"\n", 1)

	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	e.waitLog(wantWarn, 2)
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Serve: %v", err)
	}
	if err := s.log.Close(); err != nil {
		t.Fatal(err)
	}

	// Reloading from HTTPS to plain HTTP logs the warning even though it reconnects.
	dir2 := t.TempDir()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(dir2, "ca.pem"), certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	e2 := &reloadEnv{t: t, path: filepath.Join(dir2, "config.json"), mainLog: filepath.Join(dir2, "agent.log"), ca: "ca.pem"}
	logObject2 := fmt.Sprintf(`{"level":"info","file":%q}`, e2.mainLog)
	e2.write("one", ts.URL, nil, logObject2)
	s2, err := newService(e2.path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.log.Close()

	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- s2.Serve(ctx2) }()
	defer func() {
		cancel2()
		if err := <-done2; err != nil {
			t.Errorf("Serve: %v", err)
		}
	}()
	e2.waitLog(`[info] connected to `+ts.URL+` as "agent1"`+"\n", 1)
	if strings.Contains(e2.logText(), wantWarn) {
		t.Fatalf("unexpected plain HTTP warning for HTTPS address:\n%s", e2.logText())
	}

	e2.ca = ""
	e2.write("one", h2cURL, nil, logObject2)
	if err := s2.Reload(); err != nil {
		t.Fatal(err)
	}
	e2.waitLog(wantWarn, 1)
	e2.waitLog(`[info] connected to `+h2cURL+` as "agent1"`+"\n", 1)

	// An upper-case HTTP:// scheme also logs the plain HTTP warning.
	upperURL := "HTTP://" + ln.Addr().String()
	e2.write("one", upperURL, nil, logObject2)
	if err := s2.Reload(); err != nil {
		t.Fatal(err)
	}
	e2.waitLog(wantWarn, 2)
	e2.waitLog(`[info] connected to `+upperURL+` as "agent1"`+"\n", 1)
}
