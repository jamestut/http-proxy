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
	accessFile := filepath.Join(filepath.Dir(logFile), "access.log")
	data := fmt.Sprintf(`{"log":{"file":%q,"access":{"enabled":true,"file":%q}},"agent":{"address":"https://example.com:8443","auth":{"type":"basic","username":"agent1","password":"secret"}},"proxy":{}%s}`, logFile, accessFile, advancedObject)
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
		`,"advanced":{"listeners":{}}`:                 `advanced: unknown field "listeners"`,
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

func TestAdvancedAgentLinkConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	load := func(advancedObject string) (*snapshot, error) {
		writeAgentConfig(t, path, filepath.Join(filepath.Dir(path), "agent.log"), advancedObject)
		return loadConfig(path)
	}
	cfg, err := load("")
	if want := (advanced.AgentLinkConfig{MaxTunnels: 250, TunnelBuffer: 1024, PingIdle: 30 * time.Second, PingTimeout: 15 * time.Second}); err != nil || cfg.options.AgentLink != want {
		t.Fatalf("defaults = %+v, %v", cfg.options.AgentLink, err)
	}
	cfg, err = load(`,"advanced":{"agent_link":{"max_tunnels":3,"tunnel_buffer":64,"ping_idle":4,"ping_timeout":5}}`)
	if want := (advanced.AgentLinkConfig{MaxTunnels: 3, TunnelBuffer: 64, PingIdle: 4 * time.Second, PingTimeout: 5 * time.Second}); err != nil || cfg.options.AgentLink != want {
		t.Fatalf("config = %+v, %v", cfg.options.AgentLink, err)
	}
	for advancedObject, want := range map[string]string{
		`,"advanced":{"agent_link":{"max_tunnels":0}}`:                         "advanced.agent_link.max_tunnels: must be a number greater than 0, not 0",
		`,"advanced":{"agent_link":{"tunnel_buffer":63}}`:                      "advanced.agent_link.tunnel_buffer: must be at least 64 KiB, not 63",
		`,"advanced":{"agent_link":{"max_tunnels":2049,"tunnel_buffer":1024}}`: "advanced.agent_link: max_tunnels x tunnel_buffer must not be more than 2097151 KiB, but is 2049 x 1024 KiB",
		`,"advanced":{"agent_link":{"ping_idle":0}}`:                           "advanced.agent_link.ping_idle: must be a number of seconds greater than 0, not 0",
		`,"advanced":{"agent_link":{"shutdown_timeout":5}}`:                    `advanced.agent_link: unknown field "shutdown_timeout"`,
		`,"advanced":{"agent_link":{"bogus":1}}`:                               `advanced.agent_link: unknown field "bogus"`,
	} {
		if _, err := load(advancedObject); err == nil || err.Error() != "config "+path+": "+want {
			t.Errorf("%s: error = %v, want %q", advancedObject, err, want)
		}
	}
}

// TestAdvancedAgentLinkReload checks that every setting of the link applies to
// the next connection, with a warning, and does not reconnect.
func TestAdvancedAgentLinkReload(t *testing.T) {
	dir := t.TempDir()
	path, logFile := filepath.Join(dir, "config.json"), filepath.Join(dir, "agent.log")
	writeAgentConfig(t, path, logFile, "")
	s, err := newService(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.log.Close()
	writeAgentConfig(t, path, logFile, `,"advanced":{"agent_link":{"max_tunnels":5,"tunnel_buffer":100,"ping_idle":40,"ping_timeout":25}}`)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(logFile)
	for _, key := range []string{"max_tunnels", "tunnel_buffer", "ping_idle", "ping_timeout"} {
		want := " [warn] advanced.agent_link." + key + " changed; the new value applies from the next connection\n"
		if strings.Count(string(data), want) != 1 {
			t.Errorf("log lacks exactly one %q:\n%s", want, data)
		}
	}
	if strings.Contains(string(data), "reconnecting") {
		t.Errorf("reload reconnected:\n%s", data)
	}
	if got := s.options.Load().AgentLink; got != (advanced.AgentLinkConfig{MaxTunnels: 5, TunnelBuffer: 100, PingIdle: 40 * time.Second, PingTimeout: 25 * time.Second}) {
		t.Errorf("link = %+v", got)
	}
}
