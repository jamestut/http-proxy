package main

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"http-proxy/internal/advanced"
	"http-proxy/internal/control"
)

func TestLoadConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	data := `{"agent":{"address":"https://example.com:8443","auth":{"type":"basic","username":"agent1","password":"secret"},"connect_proxy":{"host":"http://localhost:3128","auth":{"type":"basic","username":"user","password":"pass"}}},"proxy":{}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.options.ConnectTimeout != 30*time.Second || cfg.options.RetryDelay != 5*time.Second || cfg.options.AgentLink != (advanced.AgentLinkConfig{MaxTunnels: 250, TunnelBuffer: 1024, PingIdle: 30 * time.Second, PingTimeout: 15 * time.Second}) {
		t.Fatalf("unexpected default timeouts: %+v", cfg.options)
	}
	if cfg.options.ProxyURL == nil || cfg.options.ProxyURL.User.Username() != "user" {
		t.Fatal("proxy credentials not loaded")
	}
	httpData := `{"agent":{"address":"http://example.com:8443","auth":{"type":"basic","username":"agent1","password":"secret"}},"proxy":{"upstreams":{"office":{"host":"http://proxy:3128","h2c":true}}}}`
	if err := os.WriteFile(path, []byte(httpData), 0600); err != nil {
		t.Fatal(err)
	}
	httpCfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if httpCfg.options.Address != "http://example.com:8443" {
		t.Fatalf("unexpected address: %q", httpCfg.options.Address)
	}
	if !httpCfg.proxy.Upstreams["office"].H2C {
		t.Fatal("upstream h2c not loaded")
	}
	for _, invalid := range []string{
		strings.Replace(data, "https://example.com:8443", "ftp://proxy.example.net:8443", 1),
		strings.Replace(data, `"proxy":{}`, `"proxy":null`, 1),
		strings.Replace(data, `"connect_proxy"`, `"ping_idle":30,"connect_proxy"`, 1),
		strings.Replace(data, `"http://localhost:3128"`, `"http://user:pass@localhost:3128"`, 1),
		strings.Replace(data, `"http://localhost:3128"`, `"https://localhost:3128"`, 1),
		strings.Replace(data, `"auth":{"type":"basic","username":"agent1","password":"secret"}`, `"username":"agent1","password":"secret"`, 1),
		strings.Replace(data, `"connect_proxy"`, `"proxy_url":"http://localhost:3128","connect_proxy"`, 1),
		strings.Replace(data, `"proxy":{}`, `"proxy":{"unknown":true}`, 1),
		strings.Replace(data, `"proxy":{}`, `"proxy":{"auth":{"type":"basic","credentials":[{"username":"user","password":"secret"}]}}`, 1),
		strings.Replace(data, `"proxy":{}`, `"proxy":{"tls":[{"cert":"unused.pem","key":"unused.key"}]}`, 1),
	} {
		if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadConfig(path); err == nil {
			t.Fatalf("accepted invalid config: %s", invalid)
		}
	}
}

func TestExampleConfig(t *testing.T) {
	if _, err := loadConfig("../../examples/agent.example.jsonc"); err != nil {
		t.Fatal(err)
	}
}

func TestConfigErrorMessages(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	auth := `"auth":{"type":"basic","username":"agent1","password":"secret"}`
	for _, tc := range []struct{ data, want string }{
		{`{"proxy":{}}`, "agent: is required"},
		{`{"agent":{"address":"https://example.com"},"proxy":{}}`, "agent.auth: is required"},
		{`{"agent":{"address":"ftp://proxy.example.net:8443",` + auth + `},"proxy":{}}`, "agent.address: must be an HTTP or HTTPS URL"},
		{`{"agent":{"address":"http://example.com",` + auth + `,"ca":"ca.pem"},"proxy":{}}`, "agent.ca: requires an https:// address"},
		{`{"agent":{"address":"https://example.com","auth":{"type":"basic","username":"Agent","password":"x"}},"proxy":{}}`, "agent.auth.username: must contain only lowercase ASCII letters and digits"},
		{`{"agent":{"address":"https://example.com",` + auth + `,"retry_delay":-1},"proxy":{}}`, "agent.retry_delay: must be a number of seconds greater than 0, not -1"},
		{`{"agent":{"address":"https://example.com",` + auth + `,"connect_timeout":0},"proxy":{}}`, "agent.connect_timeout: must be a number of seconds greater than 0, not 0"},
		{`{"agent":{"address":"https://example.com",` + auth + `,"ping_idle":30},"proxy":{}}`, `agent: unknown field "ping_idle"`},
		{`{"agent":{"address":"https://example.com",` + auth + `},"proxy":{},"advanced":{"agent_link":{"ping_idle":9223372037}}}`, "advanced.agent_link.ping_idle: is too large"},
		{`{"agent":{"address":"https://example.com",` + auth + `},"proxy":{},"advanced":{"agent_link":{"ping_timeout":"15s"}}}`, "advanced.agent_link.ping_timeout: must be a number, not a string"},
		{`{"agent":{"address":"https://example.com",` + auth + `,"retry_delay":1.5},"proxy":{}}`, "agent.retry_delay: must be a whole number, not 1.5"},
		{`{"agent":{"address":"https://example.com",` + auth + `,"connect_proxy":{"host":"socks5://proxy"}},"proxy":{}}`, "agent.connect_proxy.host: must be an HTTP proxy URL"},
		{`{"agent":{"address":"https://example.com#",` + auth + `},"proxy":{}}`, "agent.address: must be an HTTP or HTTPS URL"},
		{`{"agent":{"address":"https://example.com:8443?",` + auth + `},"proxy":{}}`, "agent.address: must be an HTTP or HTTPS URL"},
		{`{"agent":{"address":"https://example.com",` + auth + `,"connect_proxy":{"host":"http://proxy:3128#"}},"proxy":{}}`, "agent.connect_proxy.host: must be an HTTP proxy URL"},
		{`{"agent":{"address":"https://example.com:00443",` + auth + `},"proxy":{}}`, `agent.address: port must not have leading zeros, not "00443"`},
		{`{"agent":{"address":"https://[example.com]:443",` + auth + `},"proxy":{}}`, "agent.address: must be an HTTP or HTTPS URL"},
		{`{"agent":{"address":"https://example.com",` + auth + `,"connect_proxy":{"host":"http://proxy:03128"}},"proxy":{}}`, `agent.connect_proxy.host: port must not have leading zeros, not "03128"`},
		{`{"agent":{"address":"https://example.com",` + auth + `,"connect_proxy":{"host":"http://[127.0.0.1]:3128"}},"proxy":{}}`, "agent.connect_proxy.host: must be an HTTP proxy URL"},
		{`{"agent":{"address":"https://example.com",` + auth + `},"proxy":{"upstreams":{"office":{"host":"http://proxy:00080"}}}}`, `proxy.upstreams.office.host: port must not have leading zeros, not "00080"`},
		{`{"agent":{"address":"https://example.com",` + auth + `,"ca":"missing.pem"},"proxy":{}}`, "agent.ca: open "},
		{`{"agent":{"address":"https://example.com",` + auth + `,"ca":""},"proxy":{}}`, "agent.ca: must not be empty"},
		{`{"agent":{"address":"https://example.com",` + auth + `,"tls":{"ca":"ca.pem"}},"proxy":{}}`, `agent: unknown field "tls"`},
		{`{"agent":{"address":"https://example.com",` + auth + `,"connect_proxy":{"host":1}},"proxy":{}}`, "agent.connect_proxy.host: must be a string, not a number"},
		{`{"agent":{"address":"https://example.com",` + auth + `},"proxy":{"upstreams":{"office":{"host":"http://proxy","extra":1}}}}`, `proxy.upstreams.office: unknown field "extra"`},
		{`{"agent":{"address":"https://example.com",` + auth + `},"proxy":{"upstreams":{"office":{"host":"https://proxy","h2c":true}}}}`, "proxy.upstreams.office.h2c: requires an http:// host"},
		{`{"agent":{"address":"https://example.com",` + auth + `},"proxy":{"auth":{"type":"basic","credentials":[]}}}`, "proxy.auth: is not supported by the agent"},
		{`{"agent":{"address":"https://example.com",` + auth + `},"proxy":{"tls":[{"cert":"server.crt","key":"server.key"}]}}`, "proxy.tls: is not supported by the agent, which has no proxy listener"},
		{`{"agent":{"address":"https://example.com",` + auth + `}}`, "proxy: is required"},
		{"{\n  \"agent\": {,\n}", "invalid JSON at line 2, column 13"},
		{`{"agent":{"address":"https://example.com",` + auth + `},"proxy":{}} {}`, "must contain exactly one JSON object"},
	} {
		if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := loadConfig(path)
		if want := "config " + path + ": " + tc.want; err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%s: error = %v, want prefix %q", tc.data, err, want)
		}
	}
	if _, err := loadConfig(filepath.Join(filepath.Dir(path), "missing.json")); err == nil || err.Error() != "config "+filepath.Join(filepath.Dir(path), "missing.json")+": no such file or directory" {
		t.Errorf("missing file error = %v", err)
	}
}

func TestReloadPreservesOldConfigurationOnFailure(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "agent-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	t.Setenv("XDG_RUNTIME_DIR", dir)
	path := filepath.Join(dir, "config.json")
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"agent":{"address":"https://example.com","auth":{"type":"basic","username":"agent1","password":"old"}},"proxy":{}}`)
	instance, err := control.Acquire(program.Name, path)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	r, err := newService(path)
	if err != nil {
		t.Fatal(err)
	}
	go instance.Serve(r.Reload)
	before := r.current.Load()
	write(`{"agent":{"address":"https://example.com","auth":{"type":"basic","username":"agent1","password":"new"}},"proxy":{"unknown":true}}`)
	if err := control.SendReload(program.Name, path); err == nil {
		t.Fatal("reload accepted invalid proxy configuration")
	}
	if r.current.Load() != before || r.options.Load().Password != "old" {
		t.Fatal("failed reload changed configuration")
	}
	write(`{"agent":{"address":"https://example.com","auth":{"type":"basic","username":"agent1","password":"new"}},"proxy":{}}`)
	if err := control.SendReload(program.Name, path); err != nil {
		t.Fatal(err)
	}
	if r.current.Load() == before || r.options.Load().Password != "new" {
		t.Fatal("valid reload did not update configuration")
	}
}

func TestConfigTrustsCA(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	ts.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	data := `{"agent":{"address":"https://example.com","auth":{"type":"basic","username":"agent1","password":"secret"},"ca":"ca.pem"},"proxy":{}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.Certificate().Verify(x509.VerifyOptions{Roots: cfg.options.Roots, DNSName: "example.com"}); err != nil {
		t.Fatalf("agent.ca certificate is not trusted: %v", err)
	}
}

func TestAdvancedTargetsConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	load := func(advanced string) (*snapshot, error) {
		data := `{"agent":{"address":"https://example.com:8443","auth":{"type":"basic","username":"agent1","password":"secret"}},"proxy":{}` + advanced + `}`
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return loadConfig(path)
	}
	cfg, err := load("")
	if err != nil || cfg.proxy.ConnectTimeout != 30*time.Second {
		t.Fatalf("default: %v, %v", cfg, err)
	}
	if cfg, err = load(`,"advanced":{"targets":{"connect_timeout":4}}`); err != nil || cfg.proxy.ConnectTimeout != 4*time.Second {
		t.Fatalf("config = %+v, %v", cfg, err)
	}
	for advanced, want := range map[string]string{
		`,"advanced":{"targets":{"connect_timeout":0}}`: "advanced.targets.connect_timeout: must be a number of seconds greater than 0, not 0",
		`,"advanced":{"listeners":{}}`:                  `advanced: unknown field "listeners"`,
	} {
		if _, err := load(advanced); err == nil || err.Error() != "config "+path+": "+want {
			t.Errorf("%s: error = %v, want %q", advanced, err, want)
		}
	}
}
