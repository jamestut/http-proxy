package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"http-proxy/internal/advanced"
)

func TestConfigDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()
	cert, key, _ := testCertificate(t, dir)
	path := filepath.Join(dir, "config.json")
	tls := []any{map[string]any{"cert": cert, "key": key}}
	base := map[string]any{"agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}}
	write := func(value any) {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(base)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.certificates) != 1 {
		t.Fatal("no certificate with agent_listener.tls set")
	}
	if got := strings.Join(cfg.listen.Strings(), " "); got != "127.0.0.1:8080 [::1]:8080" || !cfg.listen.Default {
		t.Fatalf("client listen defaults = %s", got)
	}
	if got := strings.Join(cfg.agentListen.Strings(), " "); got != "127.0.0.1:8443 [::1]:8443" || !cfg.agentListen.Default {
		t.Fatalf("agent listen defaults = %s", got)
	}
	if cfg.shared || cfg.advanced.AgentLink != (advanced.AgentLinkConfig{MaxTunnels: 250, TunnelBuffer: 1024, PingIdle: 30 * time.Second, PingTimeout: 15 * time.Second, ShutdownTimeout: 5 * time.Second}) {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	for _, value := range []any{
		map[string]any{"agent_listener": map[string]any{}, "proxy": map[string]any{}},
		map[string]any{"agent_listener": map[string]any{"tls": nil}, "proxy": map[string]any{}},
	} {
		write(value)
		plain, err := loadConfig(path)
		if err != nil {
			t.Fatalf("plain agent_listener %v: %v", value, err)
		}
		if plain.certificates != nil {
			t.Fatalf("plain agent_listener %v: serves a certificate", value)
		}
	}
	// Without an agent listener, agents share the addresses of the clients, and
	// the default agent addresses are free to use.
	for _, value := range []any{
		map[string]any{"listen": []any{map[string]any{"host": "127.0.0.1", "port": 8443}}, "proxy": map[string]any{"tls": tls}},
		map[string]any{"listen": []any{map[string]any{"host": "127.0.0.1", "port": 8443}}, "agent_listener": nil, "proxy": map[string]any{"tls": tls}},
	} {
		write(value)
		shared, err := loadConfig(path)
		if err != nil {
			t.Fatalf("shared %v: %v", value, err)
		}
		if !shared.shared || shared.certificates != nil || len(shared.agentListen.Addrs) != 0 || len(shared.proxy.Certificates) != 1 {
			t.Fatalf("shared %v: %+v", value, shared)
		}
	}
	for _, value := range []any{
		map[string]any{"agent_listener": map[string]any{"tls": tls, "ping_idle": 30}, "proxy": map[string]any{}},
		map[string]any{"agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{"upstreams": map[string]any{"agent": map[string]any{"host": "http://localhost"}}}},
		map[string]any{"agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}, "unknown": true},
		map[string]any{"client_listen": "127.0.0.1:8080", "agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}},
		map[string]any{"listen": "127.0.0.1:8080", "agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}},
	} {
		write(value)
		if _, err := loadConfig(path); err == nil {
			t.Fatalf("accepted invalid config: %v", value)
		}
	}
}

func TestConfigErrorMessages(t *testing.T) {
	dir := t.TempDir()
	cert, key, _ := testCertificate(t, dir)
	tls := []any{map[string]any{"cert": cert, "key": key}}
	path := filepath.Join(dir, "config.json")
	for _, tc := range []struct {
		value any
		want  string
	}{
		{map[string]any{"agent_listener": map[string]any{"tls": []any{map[string]any{"key": key}}}, "proxy": map[string]any{}}, "agent_listener.tls[0].cert: is required"},
		{map[string]any{"agent_listener": map[string]any{"tls": []any{map[string]any{"cert": cert}}}, "proxy": map[string]any{}}, "agent_listener.tls[0].key: is required"},
		{map[string]any{"agent_listener": map[string]any{"tls": []any{tls[0], map[string]any{"cert": cert, "key": ""}}}, "proxy": map[string]any{}}, "agent_listener.tls[1].key: must not be empty"},
		{map[string]any{"agent_listener": map[string]any{"tls": []any{}}, "proxy": map[string]any{}}, "agent_listener.tls: must not be empty"},
		{map[string]any{"agent_listener": map[string]any{"tls": map[string]any{"cert": cert, "key": key}}, "proxy": map[string]any{}}, "agent_listener.tls: must be an array, not an object"},
		{map[string]any{"agent_listener": map[string]any{"cert": cert}, "proxy": map[string]any{}}, `agent_listener: unknown field "cert"`},
		{map[string]any{"agent_listener": map[string]any{"key": key}, "proxy": map[string]any{}}, `agent_listener: unknown field "key"`},
		{map[string]any{"agent_listener": map[string]any{"tls": tls, "ping_idle": 30}, "proxy": map[string]any{}}, `agent_listener: unknown field "ping_idle"`},
		{map[string]any{"agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}, "advanced": map[string]any{"agent_link": map[string]any{"ping_idle": "30s"}}}, "advanced.agent_link.ping_idle: must be a number, not a string"},
		{map[string]any{"agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}, "advanced": map[string]any{"agent_link": map[string]any{"ping_timeout": 1.5}}}, "advanced.agent_link.ping_timeout: must be a whole number, not 1.5"},
		{map[string]any{"agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}, "advanced": map[string]any{"agent_link": map[string]any{"ping_idle": 0}}}, "advanced.agent_link.ping_idle: must be a number of seconds greater than 0, not 0"},
		{map[string]any{"agent_listener": map[string]any{"tls": tls, "shutdown_timeout": 5}, "proxy": map[string]any{}}, `agent_listener: unknown field "shutdown_timeout"`},
		{map[string]any{"proxy": map[string]any{}, "advanced": map[string]any{"agent_link": map[string]any{"shutdown_timeout": -1}}}, "advanced.agent_link.shutdown_timeout: must be a number of seconds greater than 0, not -1"},
		{map[string]any{"agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}, "advanced": map[string]any{"agent_link": map[string]any{"ping_timeout": 9223372037}}}, "advanced.agent_link.ping_timeout: is too large"},
		{map[string]any{"listen": "127.0.0.1:8080", "agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}}, "listen: must be an array, not a string"},
		{map[string]any{"listen": []any{}, "agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}}, "listen: must not be empty"},
		{map[string]any{"listen": []any{map[string]any{"port": 8080}}, "agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}}, "listen[0].host: is required"},
		{map[string]any{"listen": []any{map[string]any{"host": "::1"}}, "agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}}, "listen[0].port: is required"},
		{map[string]any{"listen": []any{map[string]any{"host": "::1", "port": 0}}, "agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}}, "listen[0].port: must be from 1 to 65535, not 0"},
		{map[string]any{"listen": []any{map[string]any{"host": "::1", "port": 80.5}}, "agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}}, "listen[0].port: must be a whole number, not 80.5"},
		{map[string]any{"listen": []any{map[string]any{"host": "::1", "port": 1, "hosts": 1}}, "agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}}, `listen[0]: unknown field "hosts"`},
		{map[string]any{"listen": []any{map[string]any{"host": "127.0.0.1", "port": 1}, map[string]any{"host": "localhost", "port": 1}}, "agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}}, `listen[1].host: must be an IP address such as "127.0.0.1" or "::1", not "localhost"`},
		{map[string]any{"listen": []any{map[string]any{"host": "127.0.0.1", "port": 8080}, map[string]any{"host": "::1", "port": 8080}, map[string]any{"host": "127.0.0.1", "port": 8080}}, "agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}}, `listen[2]: "127.0.0.1:8080" is listed twice`},
		{map[string]any{"listen": []any{map[string]any{"host": "0.0.0.0", "port": 8080}, map[string]any{"host": "127.0.0.1", "port": 8080}}, "agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}}, `listen[1]: "127.0.0.1:8080" is already covered by "0.0.0.0:8080"`},
		{map[string]any{"agent_listener": map[string]any{"listen": []any{}, "tls": tls}, "proxy": map[string]any{}}, "agent_listener.listen: must not be empty"},
		{map[string]any{"agent_listener": map[string]any{"listen": []any{map[string]any{"host": "::"}}, "tls": tls}, "proxy": map[string]any{}}, "agent_listener.listen[0].port: is required"},
		{map[string]any{"agent_listener": map[string]any{"listen": []any{map[string]any{"host": "::", "port": 65536}}, "tls": tls}, "proxy": map[string]any{}}, "agent_listener.listen[0].port: must be from 1 to 65535, not 65536"},
		{map[string]any{"agent_listener": map[string]any{"listen": []any{map[string]any{"host": "::1", "port": 8443}, map[string]any{"host": "::", "port": 8443}}, "tls": tls}, "proxy": map[string]any{}}, `agent_listener.listen[1]: "[::]:8443" covers "[::1]:8443", which is already listed`},
		{map[string]any{"listen": []any{map[string]any{"host": "127.0.0.1", "port": 8443}}, "agent_listener": map[string]any{"listen": []any{map[string]any{"host": "::1", "port": 8443}, map[string]any{"host": "127.0.0.1", "port": 8443}}, "tls": tls}, "proxy": map[string]any{}}, `agent_listener.listen[1]: "127.0.0.1:8443" is already listed in listen`},
		{map[string]any{"listen": []any{map[string]any{"host": "0.0.0.0", "port": 8443}}, "agent_listener": map[string]any{"listen": []any{map[string]any{"host": "127.0.0.1", "port": 8443}}, "tls": tls}, "proxy": map[string]any{}}, `agent_listener.listen[0]: "127.0.0.1:8443" is already covered by "0.0.0.0:8443" in listen`},
		{map[string]any{"listen": []any{map[string]any{"host": "127.0.0.1", "port": 8443}}, "agent_listener": map[string]any{"listen": []any{map[string]any{"host": "0.0.0.0", "port": 8443}}, "tls": tls}, "proxy": map[string]any{}}, `agent_listener.listen[0]: "0.0.0.0:8443" covers "127.0.0.1:8443", which is already listed in listen`},
		{map[string]any{"listen": []any{map[string]any{"host": "127.0.0.1", "port": 8443}}, "agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{}}, `listen[0]: "127.0.0.1:8443" is already listed in the default agent_listener.listen`},
		{map[string]any{"agent_listener": map[string]any{"tls": tls}}, "proxy: is required"},
		{map[string]any{"agent_listener": map[string]any{"tls": tls}, "proxy": nil}, "proxy: must be a JSON object"},
		{map[string]any{"agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{"upstreams": map[string]any{"edge": map[string]any{}}}}, "proxy.upstreams.edge.password: is required"},
		{map[string]any{"agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{"upstreams": map[string]any{"my-edge": map[string]any{"password": "secret"}}}}, "proxy.upstreams.my-edge: must contain only lowercase ASCII letters and digits"},
		{map[string]any{"agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{"upstreams": map[string]any{"edge": map[string]any{"password": ""}}}}, "proxy.upstreams.edge.password: must not be empty"},
		{map[string]any{"agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{"upstreams": map[string]any{"edge": map[string]any{"auth": map[string]any{"type": "basic", "username": "edge", "password": "secret"}}}}}, "proxy.upstreams.edge.auth: is not supported by the reverse proxy, where the upstream name and password identify the agent"},
		{map[string]any{"agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{"auth": map[string]any{}}}, "proxy.auth: must not be empty"},
		{map[string]any{"agent_listener": map[string]any{"tls": tls, "ca": "ca.pem"}, "proxy": map[string]any{}}, `agent_listener: unknown field "ca"`},
		{map[string]any{"agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{"upstreams": map[string]any{"edge": map[string]any{"password": "secret", "h2c": true}}}}, "proxy.upstreams.edge.h2c: is not supported by the reverse proxy, where agents connect instead"},
		{map[string]any{"agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{"upstreams": map[string]any{"edge": map[string]any{"password": "secret", "h2c": false}}}}, "proxy.upstreams.edge.h2c: is not supported by the reverse proxy, where agents connect instead"},
		{map[string]any{"agent_listener": map[string]any{"tls": tls}, "proxy": map[string]any{"upstreams": map[string]any{"edge": map[string]any{"password": "secret", "extra": 1}}}}, `proxy.upstreams.edge: unknown field "extra"`},
	} {
		data, err := json.Marshal(tc.value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		_, err = loadConfig(path)
		if want := "config " + path + ": " + tc.want; err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%s: error = %v, want prefix %q", data, err, want)
		}
	}
}

func TestExampleConfig(t *testing.T) {
	dir := t.TempDir()
	cert, key, _ := testCertificate(t, dir)
	example, err := os.ReadFile("../../examples/reverse-proxy.example.jsonc")
	if err != nil {
		t.Fatal(err)
	}
	// The example names its certificate files relative to itself.
	for from, to := range map[string]string{cert: "agent-server.crt", key: "agent-server.key"} {
		data, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, to), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "reverse-proxy.example.jsonc")
	if err := os.WriteFile(path, example, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.listen.Strings(), " "); got != "127.0.0.1:8080 [::1]:8080" {
		t.Errorf("listen = %s", got)
	}
	if got := strings.Join(cfg.agentListen.Strings(), " "); got != "0.0.0.0:8443 [::]:8443" {
		t.Errorf("agent_listener.listen = %s", got)
	}
}
