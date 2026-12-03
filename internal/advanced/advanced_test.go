package advanced

import (
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"http-proxy/internal/logging"
)

func parse(t *testing.T, advanced string, accepted Group) (Config, error) {
	t.Helper()
	var raw json.RawMessage
	if advanced != "" {
		raw = json.RawMessage(advanced)
	}
	return Parse(raw, accepted)
}

func TestParseDefaults(t *testing.T) {
	want := ListenersConfig{AuthTimeout: 10 * time.Second, HeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second, PingIdle: 30 * time.Second, PingTimeout: 15 * time.Second, MaxConnections: 4096, MaxPendingPerAddress: 64, LimitAuthFailures: true, PendingBuffer: 128, StreamBuffer: 1024, ConnectionBuffer: 1024}
	for _, raw := range []string{"", `{}`, `{"listeners": {}}`} {
		cfg, err := parse(t, raw, Listeners)
		if err != nil || cfg.Listeners != want {
			t.Errorf("%q: %+v, %v; want %+v", raw, cfg.Listeners, err, want)
		}
	}
}

func TestParseListeners(t *testing.T) {
	cfg, err := parse(t, `{"listeners": {"auth_timeout": 1, "header_timeout": 2, "idle_timeout": 3, "ping_idle": 4, "ping_timeout": 5, "max_connections": 6, "max_pending_per_address": 7, "limit_auth_failures": false, "pending_buffer": 108, "stream_buffer": 109, "connection_buffer": 110}}`, Listeners)
	want := ListenersConfig{AuthTimeout: time.Second, HeaderTimeout: 2 * time.Second, IdleTimeout: 3 * time.Second, PingIdle: 4 * time.Second, PingTimeout: 5 * time.Second, MaxConnections: 6, MaxPendingPerAddress: 7, PendingBuffer: 108, StreamBuffer: 109, ConnectionBuffer: 110}
	if err != nil || cfg.Listeners != want {
		t.Fatalf("%+v, %v; want %+v", cfg.Listeners, err, want)
	}
}

func TestParseTargets(t *testing.T) {
	for _, raw := range []string{"", `{}`, `{"targets": {}}`} {
		cfg, err := parse(t, raw, Targets)
		if err != nil || cfg.Targets.ConnectTimeout != 30*time.Second {
			t.Errorf("%q: %+v, %v; want 30s", raw, cfg.Targets, err)
		}
	}
	cfg, err := parse(t, `{"targets": {"connect_timeout": 7}}`, Listeners|Targets)
	if err != nil || cfg.Targets.ConnectTimeout != 7*time.Second || cfg.Listeners.AuthTimeout != DefaultAuthTimeout {
		t.Fatalf("%+v, %v", cfg, err)
	}
	for raw, want := range map[string]string{
		`{"targets": {"connect_timeout": 0}}`:   "advanced.targets.connect_timeout: must be a number of seconds greater than 0, not 0",
		`{"targets": {"connect_timeout": 1.5}}`: "advanced.targets.connect_timeout: must be a whole number, not 1.5",
		`{"targets": {"bogus": 1}}`:             `advanced.targets: unknown field "bogus"`,
		`{"targets": {}}`:                       `advanced: unknown field "targets"`,
	} {
		accepted := Targets
		if raw == `{"targets": {}}` {
			accepted = Listeners
		}
		if _, err := parse(t, raw, accepted); err == nil || err.Error() != want {
			t.Errorf("%s: error = %v, want %q", raw, err, want)
		}
	}
}

func TestTargetsChangeOnReload(t *testing.T) {
	old, _ := parse(t, ``, Targets)
	changed, _ := parse(t, `{"targets": {"connect_timeout": 5}}`, Targets)
	if err := CheckReload(old, changed); err != nil {
		t.Errorf("connect_timeout is reloadable: %v", err)
	}
	WarnReload(nil, old, changed)
}

func TestParseErrors(t *testing.T) {
	for _, tc := range []struct {
		name, advanced string
		accepted       Group
		want           string
	}{
		{"not an object", `[]`, Listeners, "advanced: must be a JSON object"},
		{"null", `null`, Listeners, "advanced: must be a JSON object"},
		{"unknown group", `{"bogus": {}}`, Listeners, `advanced: unknown field "bogus"`},
		{"group of another program", `{"listeners": {}}`, 0, `advanced: unknown field "listeners"`},
		{"unknown key", `{"listeners": {"bogus": 1}}`, Listeners, `advanced.listeners: unknown field "bogus"`},
		{"group is not an object", `{"listeners": 5}`, Listeners, "advanced.listeners: must be an object, not a number"},
		{"string", `{"listeners": {"auth_timeout": "10"}}`, Listeners, "advanced.listeners.auth_timeout: must be a number, not a string"},
		{"fraction", `{"listeners": {"idle_timeout": 1.5}}`, Listeners, "advanced.listeners.idle_timeout: must be a whole number, not 1.5"},
		{"zero", `{"listeners": {"auth_timeout": 0}}`, Listeners, "advanced.listeners.auth_timeout: must be a number of seconds greater than 0, not 0"},
		{"negative", `{"listeners": {"header_timeout": -1}}`, Listeners, "advanced.listeners.header_timeout: must be a number of seconds greater than 0, not -1"},
		{"ping_idle", `{"listeners": {"ping_idle": 0}}`, Listeners, "advanced.listeners.ping_idle: must be a number of seconds greater than 0, not 0"},
		{"ping_timeout", `{"listeners": {"ping_timeout": 0}}`, Listeners, "advanced.listeners.ping_timeout: must be a number of seconds greater than 0, not 0"},
		{"max_connections", `{"listeners": {"max_connections": 0}}`, Listeners, "advanced.listeners.max_connections: must be a number greater than 0, not 0"},
		{"max_pending_per_address", `{"listeners": {"max_pending_per_address": -1}}`, Listeners, "advanced.listeners.max_pending_per_address: must be a number greater than 0, not -1"},
		{"limit_auth_failures", `{"listeners": {"limit_auth_failures": 1}}`, Listeners, "advanced.listeners.limit_auth_failures: must be a boolean, not a number"},
		{"too large", `{"listeners": {"idle_timeout": 9223372036854775807}}`, Listeners, "advanced.listeners.idle_timeout: is too large"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parse(t, tc.advanced, tc.accepted)
			if err == nil || err.Error() != tc.want {
				t.Errorf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestSettingsTypeHasOnlyAcceptedGroups(t *testing.T) {
	if n := SettingsType(0).NumField(); n != 0 {
		t.Errorf("no groups: %d fields", n)
	}
	typ := SettingsType(Listeners)
	if typ.NumField() != 1 || typ.Field(0).Tag.Get("json") != "listeners" {
		t.Errorf("type = %v", typ)
	}
}

func TestCheckReload(t *testing.T) {
	old, err := parse(t, ``, Listeners)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckReload(old, old); err != nil {
		t.Errorf("same config: %v", err)
	}
	changed := old
	changed.Listeners.AuthTimeout *= 2
	if err := CheckReload(old, changed); err != nil {
		t.Errorf("auth_timeout is reloadable: %v", err)
	}
	changed = old
	changed.Listeners.MaxConnections, changed.Listeners.MaxPendingPerAddress, changed.Listeners.LimitAuthFailures = 1, 1, false
	if err := CheckReload(old, changed); err != nil {
		t.Errorf("the limits are reloadable: %v", err)
	}
	for key, change := range map[string]func(*ListenersConfig){
		"header_timeout": func(l *ListenersConfig) { l.HeaderTimeout *= 2 },
		"idle_timeout":   func(l *ListenersConfig) { l.IdleTimeout *= 2 },
		"ping_idle":      func(l *ListenersConfig) { l.PingIdle *= 2 },
		"ping_timeout":   func(l *ListenersConfig) { l.PingTimeout *= 2 },
	} {
		changed := old
		change(&changed.Listeners)
		err := CheckReload(old, changed)
		if err == nil || !strings.HasPrefix(err.Error(), "advanced.listeners."+key+": changing ") || !strings.HasSuffix(err.Error(), " requires a restart") {
			t.Errorf("%s: error = %v", key, err)
		}
	}
}

func TestWarnReload(t *testing.T) {
	file := filepath.Join(t.TempDir(), "main.log")
	log, err := logging.Open(logging.Config{Level: slog.LevelInfo, File: file}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	old, _ := parse(t, ``, Listeners)
	WarnReload(log, old, old)
	changed := old
	changed.Listeners.AuthTimeout = 3 * time.Second
	WarnReload(log, old, changed)
	data, _ := os.ReadFile(file)
	if lines := strings.Split(strings.TrimSpace(string(data)), "\n"); len(lines) != 1 || !strings.HasSuffix(lines[0], " [warn] advanced.listeners.auth_timeout changed; the new value applies to connections accepted afterwards") {
		t.Errorf("log = %q", data)
	}
	// limit_auth_failures applies to new requests, so it has no warning.
	changed = old
	changed.Listeners.MaxConnections, changed.Listeners.MaxPendingPerAddress, changed.Listeners.LimitAuthFailures = 1, 1, false
	before := len(data)
	WarnReload(log, old, changed)
	data, _ = os.ReadFile(file)
	lines := strings.Split(strings.TrimSpace(string(data[before:])), "\n")
	if len(lines) != 2 ||
		!strings.HasSuffix(lines[0], " [warn] advanced.listeners.max_connections changed; the new value applies to connections accepted afterwards") ||
		!strings.HasSuffix(lines[1], " [warn] advanced.listeners.max_pending_per_address changed; the new value applies to connections accepted afterwards") {
		t.Errorf("log = %q", data[before:])
	}
}
