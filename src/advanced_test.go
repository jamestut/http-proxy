package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"http-proxy/internal/advanced"
)

func TestAdvancedUpstreamsAndTCPConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	runtimeWrite(t, path, `{"proxy":{}}`)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	wantTCP := advanced.TCPConfig{KeepAliveIdle: 15 * time.Second, KeepAliveInterval: 15 * time.Second, KeepAliveCount: 9}
	if cfg.advanced.TCP != wantTCP || cfg.proxy.TCP != wantTCP {
		t.Errorf("default tcp = %+v, %+v", cfg.advanced.TCP, cfg.proxy.TCP)
	}
	if want := (advanced.UpstreamsConfig{PingIdle: 30 * time.Second, PingTimeout: 15 * time.Second}); cfg.advanced.Upstreams != want || cfg.proxy.UpstreamPing != want {
		t.Errorf("default upstream ping = %+v, %+v", cfg.advanced.Upstreams, cfg.proxy.UpstreamPing)
	}

	runtimeWrite(t, path, `{"proxy":{},"advanced":{"upstreams":{"ping_idle":4,"ping_timeout":5},"tcp":{"keepalive_idle":6,"keepalive_interval":7,"keepalive_count":8}}}`)
	cfg, err = loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	wantTCP = advanced.TCPConfig{KeepAliveIdle: 6 * time.Second, KeepAliveInterval: 7 * time.Second, KeepAliveCount: 8}
	if cfg.advanced.TCP != wantTCP || cfg.proxy.TCP != wantTCP {
		t.Errorf("tcp = %+v, %+v, want %+v", cfg.advanced.TCP, cfg.proxy.TCP, wantTCP)
	}
	if want := (advanced.UpstreamsConfig{PingIdle: 4 * time.Second, PingTimeout: 5 * time.Second}); cfg.advanced.Upstreams != want || cfg.proxy.UpstreamPing != want {
		t.Errorf("upstream ping = %+v, %+v", cfg.advanced.Upstreams, cfg.proxy.UpstreamPing)
	}

	for body, want := range map[string]string{
		`{"proxy":{},"advanced":{"upstreams":{"ping_timeout":0}}}`:      "advanced.upstreams.ping_timeout: must be a number of seconds greater than 0, not 0",
		`{"proxy":{},"advanced":{"upstreams":{"ping":5}}}`:              `advanced.upstreams: unknown field "ping"`,
		`{"proxy":{},"advanced":{"tcp":{"keepalive_count":-1}}}`:        "advanced.tcp.keepalive_count: must be a number greater than 0, not -1",
		`{"proxy":{},"advanced":{"tcp":{"keepalive_idle":0}}}`:          "advanced.tcp.keepalive_idle: must be a number of seconds greater than 0, not 0",
		`{"proxy":{},"advanced":{"tcp":{"retransmit_timeout":"soon"}}}`: "advanced.tcp.retransmit_timeout: must be a number, not a string",
		`{"proxy":{},"advanced":{"tcp":{"keepalive":5}}}`:               `advanced.tcp: unknown field "keepalive"`,
		`{"proxy":{},"advanced":{"agent_link":{}}}`:                     `advanced: unknown field "agent_link"`,
	} {
		runtimeWrite(t, path, body)
		if _, err := loadConfig(path); err == nil || err.Error() != "config "+path+": "+want {
			t.Errorf("%s: error = %v, want %q", body, err, want)
		}
	}
}

func TestAdvancedUpstreamsAndTCPReload(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	mainLog := filepath.Join(dir, "main.log")
	addr := runtimeTestAddress(t)
	write := func(advancedObject string) {
		runtimeWrite(t, path, fmt.Sprintf(`{"listen":%s,"log":{"file":%q},"proxy":{},"advanced":%s}`, runtimeListen(addr), mainLog, advancedObject))
	}
	write(`{"tcp":{"keepalive_idle":5},"upstreams":{"ping_idle":8}}`)
	s := runtimeStart(t, path)

	// The ping settings of upstreams apply to new requests and log nothing.
	write(`{"tcp":{"keepalive_idle":5},"upstreams":{"ping_idle":9,"ping_timeout":10}}`)
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	if got := s.proxyConfig.Load().UpstreamPing; got.PingIdle != 9*time.Second || got.PingTimeout != 10*time.Second {
		t.Errorf("upstream ping = %+v", got)
	}
	if strings.Contains(readLog(t, mainLog), "advanced.") {
		t.Errorf("unexpected warning:\n%s", readLog(t, mainLog))
	}

	keys, tcp := []string{"keepalive_idle", "keepalive_count"}, `{"keepalive_idle":6,"keepalive_count":3}`
	if advanced.RetransmitSupported() {
		keys, tcp = append(keys, "retransmit_timeout"), `{"keepalive_idle":6,"keepalive_count":3,"retransmit_timeout":30}`
	}
	write(`{"tcp":` + tcp + `,"upstreams":{"ping_idle":9,"ping_timeout":10}}`)
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		waitLog(t, mainLog, " [warn] advanced.tcp."+key+" changed; the new value applies to connections accepted or opened afterwards\n")
	}
	if got := strings.Count(readLog(t, mainLog), "advanced."); got != len(keys) {
		t.Errorf("%d warnings, want %d:\n%s", got, len(keys), readLog(t, mainLog))
	}
	if got := s.proxyConfig.Load().TCP; got.KeepAliveIdle != 6*time.Second || got.KeepAliveCount != 3 {
		t.Errorf("tcp = %+v", got)
	}
}
