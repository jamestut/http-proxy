package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfigDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()
	cert, key, _ := testCertificate(t, dir)
	path := filepath.Join(dir, "config.json")
	base := map[string]any{"agent_listener": map[string]any{"cert": cert, "key": key}, "proxy": map[string]any{}}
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
	if cfg.listen != "127.0.0.1:8080" || cfg.agentListen != "127.0.0.1:8443" || cfg.shutdown != 5*time.Second || cfg.pingIdle != 30*time.Second || cfg.pingTimeout != 15*time.Second {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	for _, value := range []any{
		map[string]any{"proxy": map[string]any{}},
		map[string]any{"agent_listener": map[string]any{"cert": cert, "key": key, "ping_idle": "0s"}, "proxy": map[string]any{}},
		map[string]any{"agent_listener": map[string]any{"cert": cert, "key": key}, "proxy": map[string]any{"upstreams": map[string]any{"agent": map[string]any{"host": "http://localhost"}}}},
		map[string]any{"agent_listener": map[string]any{"cert": cert, "key": key}, "proxy": map[string]any{}, "unknown": true},
		map[string]any{"client_listen": "127.0.0.1:8080", "agent_listener": map[string]any{"cert": cert, "key": key}, "proxy": map[string]any{}},
		map[string]any{"listen": "127.0.0.1", "agent_listener": map[string]any{"cert": cert, "key": key}, "proxy": map[string]any{}},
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
	path := filepath.Join(dir, "config.json")
	for _, tc := range []struct {
		value any
		want  string
	}{
		{map[string]any{"proxy": map[string]any{}}, "agent_listener: is required"},
		{map[string]any{"agent_listener": map[string]any{"key": key}, "proxy": map[string]any{}}, "agent_listener.cert: is required"},
		{map[string]any{"agent_listener": map[string]any{"cert": cert, "key": key, "ping_idle": "soon"}, "proxy": map[string]any{}}, `agent_listener.ping_idle: must be a positive duration such as "5s", not "soon"`},
		{map[string]any{"listen": "127.0.0.1:http", "agent_listener": map[string]any{"cert": cert, "key": key}, "proxy": map[string]any{}}, `listen: port must be a number from 1 to 65535, not "http"`},
		{map[string]any{"agent_listener": map[string]any{"cert": cert, "key": key}}, "proxy: is required"},
		{map[string]any{"agent_listener": map[string]any{"cert": cert, "key": key}, "proxy": nil}, "proxy: must be a JSON object"},
		{map[string]any{"agent_listener": map[string]any{"cert": cert, "key": key}, "proxy": map[string]any{"upstreams": map[string]any{"edge": map[string]any{}}}}, "proxy.upstreams.edge.auth: is required"},
		{map[string]any{"agent_listener": map[string]any{"cert": cert, "key": key, "ca": "ca.pem"}, "proxy": map[string]any{}}, `agent_listener: unknown field "ca"`},
		{map[string]any{"agent_listener": map[string]any{"cert": cert, "key": key}, "proxy": map[string]any{"upstreams": map[string]any{"edge": map[string]any{"auth": map[string]any{"type": "basic", "username": "edge", "password": "secret"}, "extra": 1}}}}, `proxy.upstreams.edge: unknown field "extra"`},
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
