package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"http-proxy/internal/advanced"
)

func writeAgentConfig(t *testing.T, path, logFile, advancedObject string) {
	t.Helper()
	data := fmt.Sprintf(`{"log":{"file":%q},"agent":{"address":"https://example.com:8443","auth":{"type":"basic","username":"agent1","password":"secret"}},"proxy":{}%s}`, logFile, advancedObject)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestAdvancedUpstreamsAndTCPConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	load := func(advancedObject string) (*snapshot, error) {
		writeAgentConfig(t, path, filepath.Join(filepath.Dir(path), "agent.log"), advancedObject)
		return loadConfig(path)
	}
	cfg, err := load("")
	if err != nil {
		t.Fatal(err)
	}
	wantTCP := advanced.TCPConfig{KeepAliveIdle: 15 * time.Second, KeepAliveInterval: 15 * time.Second, KeepAliveCount: 9}
	if cfg.proxy.TCP != wantTCP || cfg.options.TCP != wantTCP {
		t.Errorf("default tcp = %+v, %+v", cfg.proxy.TCP, cfg.options.TCP)
	}
	if want := (advanced.UpstreamsConfig{PingIdle: 30 * time.Second, PingTimeout: 15 * time.Second}); cfg.proxy.UpstreamPing != want {
		t.Errorf("default upstream ping = %+v", cfg.proxy.UpstreamPing)
	}

	cfg, err = load(`,"advanced":{"upstreams":{"ping_idle":4,"ping_timeout":5},"tcp":{"keepalive_idle":6,"keepalive_interval":7,"keepalive_count":8}}`)
	if err != nil {
		t.Fatal(err)
	}
	wantTCP = advanced.TCPConfig{KeepAliveIdle: 6 * time.Second, KeepAliveInterval: 7 * time.Second, KeepAliveCount: 8}
	if cfg.proxy.TCP != wantTCP || cfg.options.TCP != wantTCP {
		t.Errorf("tcp = %+v, %+v, want %+v", cfg.proxy.TCP, cfg.options.TCP, wantTCP)
	}
	if want := (advanced.UpstreamsConfig{PingIdle: 4 * time.Second, PingTimeout: 5 * time.Second}); cfg.proxy.UpstreamPing != want {
		t.Errorf("upstream ping = %+v", cfg.proxy.UpstreamPing)
	}

	for advancedObject, want := range map[string]string{
		`,"advanced":{"upstreams":{"ping_idle":0}}`:    "advanced.upstreams.ping_idle: must be a number of seconds greater than 0, not 0",
		`,"advanced":{"upstreams":{"bogus":1}}`:        `advanced.upstreams: unknown field "bogus"`,
		`,"advanced":{"tcp":{"keepalive_count":0}}`:    "advanced.tcp.keepalive_count: must be a number greater than 0, not 0",
		`,"advanced":{"tcp":{"keepalive_idle":"x"}}`:   "advanced.tcp.keepalive_idle: must be a number, not a string",
		`,"advanced":{"tcp":{"retransmit_timeout":0}}`: "advanced.tcp.retransmit_timeout: must be a number of seconds greater than 0, not 0",
		`,"advanced":{"agent_link":{}}`:                `advanced: unknown field "agent_link"`,
	} {
		if _, err := load(advancedObject); err == nil || err.Error() != "config "+path+": "+want {
			t.Errorf("%s: error = %v, want %q", advancedObject, err, want)
		}
	}
}

func TestAdvancedTCPReloadWarns(t *testing.T) {
	dir := t.TempDir()
	path, logFile := filepath.Join(dir, "config.json"), filepath.Join(dir, "agent.log")
	writeAgentConfig(t, path, logFile, `,"advanced":{"tcp":{"keepalive_idle":6}}`)
	s, err := newService(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.log.Close()
	logText := func() string {
		data, _ := os.ReadFile(logFile)
		return string(data)
	}

	// The ping settings of upstreams apply to new requests and log nothing.
	writeAgentConfig(t, path, logFile, `,"advanced":{"tcp":{"keepalive_idle":6},"upstreams":{"ping_idle":4}}`)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logText(), "[warn]") {
		t.Errorf("unexpected warning:\n%s", logText())
	}
	if s.options.Load().TCP.KeepAliveIdle != 6*time.Second {
		t.Error("tcp settings not stored")
	}

	keys, tcp := []string{"keepalive_idle"}, `{"keepalive_idle":20}`
	if advanced.RetransmitSupported() {
		keys, tcp = append(keys, "retransmit_timeout"), `{"keepalive_idle":20,"retransmit_timeout":30}`
	}
	writeAgentConfig(t, path, logFile, `,"advanced":{"tcp":`+tcp+`,"upstreams":{"ping_idle":4}}`)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		want := " [warn] advanced.tcp." + key + " changed; the new value applies to connections accepted or opened afterwards\n"
		if strings.Count(logText(), want) != 1 {
			t.Errorf("log lacks exactly one %q:\n%s", want, logText())
		}
	}
	if strings.Count(logText(), "[warn]") != len(keys) {
		t.Errorf("unexpected warnings:\n%s", logText())
	}
	if got := s.options.Load().TCP; got.KeepAliveIdle != 20*time.Second {
		t.Errorf("tcp = %+v", got)
	}
}
