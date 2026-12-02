package main

import (
	"strings"
	"testing"
	"time"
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
