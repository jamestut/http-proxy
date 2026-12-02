package main

import (
	"strings"
	"testing"
	"time"

	"http-proxy/internal/advanced"
)

func TestAdvancedListenersConfig(t *testing.T) {
	e := newLogTestEnv(t)
	e.write(nil, map[string]any{})
	cfg, err := loadConfig(e.path)
	if err != nil {
		t.Fatal(err)
	}
	if l := cfg.advanced.Listeners; l.AuthTimeout != 10*time.Second || l.HeaderTimeout != 10*time.Second || l.IdleTimeout != 120*time.Second || l.PingIdle != 30*time.Second || l.PingTimeout != 15*time.Second {
		t.Errorf("defaults = %+v", l)
	}
	e.advanced = map[string]any{"listeners": map[string]any{"auth_timeout": 3, "idle_timeout": 4}}
	e.write(nil, map[string]any{})
	if cfg, err = loadConfig(e.path); err != nil || cfg.advanced.Listeners.AuthTimeout != 3*time.Second || cfg.advanced.Listeners.IdleTimeout != 4*time.Second {
		t.Errorf("config = %+v, %v", cfg, err)
	}

	for _, tc := range []struct {
		advanced map[string]any
		want     string
	}{
		{map[string]any{"listeners": map[string]any{"auth_timeout": 0}}, "advanced.listeners.auth_timeout: must be a number of seconds greater than 0, not 0"},
		{map[string]any{"listeners": map[string]any{"ping_idle": "x"}}, "advanced.listeners.ping_idle: must be a number, not a string"},
		{map[string]any{"listeners": map[string]any{"bogus": 1}}, `advanced.listeners: unknown field "bogus"`},
		{map[string]any{"upstreams": map[string]any{}}, `advanced: unknown field "upstreams"`},
	} {
		e.advanced = tc.advanced
		e.write(nil, map[string]any{})
		if _, err := loadConfig(e.path); err == nil || err.Error() != "config "+e.path+": "+tc.want {
			t.Errorf("%v: error = %v, want %q", tc.advanced, err, tc.want)
		}
	}
}

func TestAdvancedListenersReload(t *testing.T) {
	e := newLogTestEnv(t)
	listeners := func(auth, header, idle, pingIdle, pingTimeout int) map[string]any {
		return map[string]any{"listeners": map[string]any{"auth_timeout": auth, "header_timeout": header, "idle_timeout": idle, "ping_idle": pingIdle, "ping_timeout": pingTimeout}}
	}
	e.advanced = listeners(5, 6, 7, 8, 9)
	e.write(nil, map[string]any{"file": e.mainLog})
	s := e.start()

	before := s.current.Load()
	for key, change := range map[string]map[string]any{
		"header_timeout": listeners(5, 60, 7, 8, 9),
		"idle_timeout":   listeners(5, 6, 70, 8, 9),
		"ping_idle":      listeners(5, 6, 7, 80, 9),
		"ping_timeout":   listeners(5, 6, 7, 8, 90),
	} {
		e.advanced = change
		e.write(nil, map[string]any{"file": e.mainLog})
		err := s.Reload()
		if err == nil || !strings.HasPrefix(err.Error(), "config "+e.path+": advanced.listeners."+key+": changing ") || !strings.HasSuffix(err.Error(), " requires a restart") {
			t.Errorf("%s: reload error = %v", key, err)
		}
		if s.current.Load() != before {
			t.Fatalf("%s: a rejected reload changed the configuration", key)
		}
	}

	e.advanced = listeners(1, 6, 7, 8, 9)
	e.write(nil, map[string]any{"file": e.mainLog})
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	const want = " [warn] advanced.listeners.auth_timeout changed; the new value applies to connections accepted afterwards\n"
	if strings.Count(e.log(), want) != 1 || strings.Count(e.log(), "advanced.listeners.") != 1 {
		t.Errorf("log lacks exactly one warning:\n%s", e.log())
	}
}

func TestAdvancedTargetsConfig(t *testing.T) {
	e := newLogTestEnv(t)
	e.write(nil, map[string]any{})
	cfg, err := loadConfig(e.path)
	if err != nil || cfg.proxy.ConnectTimeout != 30*time.Second {
		t.Fatalf("default: %v, %v", cfg, err)
	}
	e.advanced = map[string]any{"targets": map[string]any{"connect_timeout": 4}}
	e.write(nil, map[string]any{})
	if cfg, err = loadConfig(e.path); err != nil || cfg.proxy.ConnectTimeout != 4*time.Second {
		t.Fatalf("config = %+v, %v", cfg, err)
	}
}

func TestAdvancedTCPConfig(t *testing.T) {
	e := newLogTestEnv(t)
	e.write(nil, map[string]any{})
	cfg, err := loadConfig(e.path)
	if err != nil {
		t.Fatal(err)
	}
	want := advanced.TCPConfig{KeepAliveIdle: 15 * time.Second, KeepAliveInterval: 15 * time.Second, KeepAliveCount: 9}
	if cfg.advanced.TCP != want || cfg.proxy.TCP != want {
		t.Errorf("defaults = %+v, %+v", cfg.advanced.TCP, cfg.proxy.TCP)
	}
	e.advanced = map[string]any{"tcp": map[string]any{"keepalive_idle": 1, "keepalive_interval": 2, "keepalive_count": 3}}
	e.write(nil, map[string]any{})
	want = advanced.TCPConfig{KeepAliveIdle: time.Second, KeepAliveInterval: 2 * time.Second, KeepAliveCount: 3}
	if cfg, err = loadConfig(e.path); err != nil || cfg.advanced.TCP != want || cfg.proxy.TCP != want {
		t.Errorf("config = %+v, %v", cfg, err)
	}

	for _, tc := range []struct {
		advanced map[string]any
		want     string
	}{
		{map[string]any{"tcp": map[string]any{"keepalive_count": 0}}, "advanced.tcp.keepalive_count: must be a number greater than 0, not 0"},
		{map[string]any{"tcp": map[string]any{"keepalive_interval": 0}}, "advanced.tcp.keepalive_interval: must be a number of seconds greater than 0, not 0"},
		{map[string]any{"tcp": map[string]any{"retransmit_timeout": 0}}, "advanced.tcp.retransmit_timeout: must be a number of seconds greater than 0, not 0"},
		{map[string]any{"tcp": map[string]any{"bogus": 1}}, `advanced.tcp: unknown field "bogus"`},
	} {
		e.advanced = tc.advanced
		e.write(nil, map[string]any{})
		if _, err := loadConfig(e.path); err == nil || err.Error() != "config "+e.path+": "+tc.want {
			t.Errorf("%v: error = %v, want %q", tc.advanced, err, tc.want)
		}
	}
}

func TestAdvancedTCPReload(t *testing.T) {
	e := newLogTestEnv(t)
	e.advanced = map[string]any{"tcp": map[string]any{"keepalive_idle": 5}}
	e.write(nil, map[string]any{"file": e.mainLog})
	s := e.start()

	keys, tcp := []string{"keepalive_idle"}, map[string]any{"keepalive_idle": 6}
	if advanced.RetransmitSupported() {
		keys, tcp = append(keys, "retransmit_timeout"), map[string]any{"keepalive_idle": 6, "retransmit_timeout": 30}
	}
	e.advanced = map[string]any{"tcp": tcp}
	e.write(nil, map[string]any{"file": e.mainLog})
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		want := " [warn] advanced.tcp." + key + " changed; the new value applies to connections accepted or opened afterwards\n"
		if strings.Count(e.log(), want) != 1 {
			t.Errorf("log lacks exactly one %q:\n%s", want, e.log())
		}
	}
	if strings.Count(e.log(), "advanced.tcp.") != len(keys) {
		t.Errorf("unexpected warnings:\n%s", e.log())
	}
	if got := s.current.Load().proxy.TCP.KeepAliveIdle; got != 6*time.Second {
		t.Errorf("proxy keepalive_idle = %v", got)
	}
}
