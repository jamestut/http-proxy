package advanced

import (
	"math"
	"testing"
	"time"
)

func TestParseAgentLinkDefaults(t *testing.T) {
	want := AgentLinkConfig{MaxTunnels: 250, TunnelBuffer: 1024, PingIdle: 30 * time.Second, PingTimeout: 15 * time.Second}
	for _, raw := range []string{"", `{}`, `{"agent_link": {}}`} {
		cfg, err := parse(t, raw, AgentLink)
		if err != nil || cfg.AgentLink != want {
			t.Errorf("%q: %+v, %v; want %+v", raw, cfg.AgentLink, err, want)
		}
	}
	if got := (AgentLinkConfig{}).WithDefaults(); got != want {
		t.Errorf("WithDefaults() = %+v", got)
	}
}

func TestParseAgentLink(t *testing.T) {
	cfg, err := parse(t, `{"agent_link": {"max_tunnels": 7, "tunnel_buffer": 64, "ping_idle": 4, "ping_timeout": 5}}`, AgentLink)
	want := AgentLinkConfig{MaxTunnels: 7, TunnelBuffer: 64, PingIdle: 4 * time.Second, PingTimeout: 5 * time.Second}
	if err != nil || cfg.AgentLink != want {
		t.Fatalf("%+v, %v; want %+v", cfg.AgentLink, err, want)
	}
	// The product limit is inclusive.
	if _, err := parse(t, `{"agent_link": {"max_tunnels": 2047, "tunnel_buffer": 1024}}`, AgentLink); err != nil {
		t.Errorf("2047 x 1024 KiB: %v", err)
	}
	if _, err := parse(t, `{"agent_link": {"max_tunnels": 1, "tunnel_buffer": 2097151}}`, AgentLink); err != nil {
		t.Errorf("1 x 2097151 KiB: %v", err)
	}
}

func TestParseAgentLinkErrors(t *testing.T) {
	for raw, want := range map[string]string{
		`{"agent_link": {"max_tunnels": 0}}`:                                        "advanced.agent_link.max_tunnels: must be a number greater than 0, not 0",
		`{"agent_link": {"max_tunnels": -3}}`:                                       "advanced.agent_link.max_tunnels: must be a number greater than 0, not -3",
		`{"agent_link": {"max_tunnels": "many"}}`:                                   "advanced.agent_link.max_tunnels: must be a number, not a string",
		`{"agent_link": {"max_tunnels": 2.5}}`:                                      "advanced.agent_link.max_tunnels: must be a whole number, not 2.5",
		`{"agent_link": {"tunnel_buffer": 0}}`:                                      "advanced.agent_link.tunnel_buffer: must be a number greater than 0, not 0",
		`{"agent_link": {"tunnel_buffer": 63}}`:                                     "advanced.agent_link.tunnel_buffer: must be at least 64 KiB, not 63",
		`{"agent_link": {"tunnel_buffer": 1.5}}`:                                    "advanced.agent_link.tunnel_buffer: must be a whole number, not 1.5",
		`{"agent_link": {"ping_idle": 0}}`:                                          "advanced.agent_link.ping_idle: must be a number of seconds greater than 0, not 0",
		`{"agent_link": {"ping_timeout": "x"}}`:                                     "advanced.agent_link.ping_timeout: must be a number, not a string",
		`{"agent_link": {"bogus": 1}}`:                                              `advanced.agent_link: unknown field "bogus"`,
		`{"agent_link": {"max_tunnels": 2049, "tunnel_buffer": 1024}}`:              "advanced.agent_link: max_tunnels x tunnel_buffer must not be more than 2097151 KiB, but is 2049 x 1024 KiB",
		`{"agent_link": {"max_tunnels": 2, "tunnel_buffer": 2097151}}`:              "advanced.agent_link: max_tunnels x tunnel_buffer must not be more than 2097151 KiB, but is 2 x 2097151 KiB",
		`{"agent_link": {"max_tunnels": 9223372036854775807, "tunnel_buffer": 64}}`: "advanced.agent_link: max_tunnels x tunnel_buffer must not be more than 2097151 KiB, but is 9223372036854775807 x 64 KiB",
	} {
		if _, err := parse(t, raw, AgentLink); err == nil || err.Error() != want {
			t.Errorf("%s: error = %v, want %q", raw, err, want)
		}
	}
	// Only the reverse proxy and the agent accept the group.
	if _, err := parse(t, `{"agent_link": {}}`, Listeners|Targets|Upstreams|TCP); err == nil || err.Error() != `advanced: unknown field "agent_link"` {
		t.Errorf("error = %v", err)
	}
}

func TestAgentLinkWindows(t *testing.T) {
	c := AgentLinkConfig{MaxTunnels: 250, TunnelBuffer: 1024}
	if c.StreamWindow() != 1<<20 || c.ConnWindow() != 250<<20 {
		t.Errorf("windows = %d, %d", c.StreamWindow(), c.ConnWindow())
	}
	if got := (AgentLinkConfig{}).ConnWindow(); got != 250<<20 {
		t.Errorf("default conn window = %d", got)
	}
	// The largest accepted product is the largest HTTP/2 window.
	max := AgentLinkConfig{MaxTunnels: 1, TunnelBuffer: MaxLinkWindow}
	if max.ConnWindow() != math.MaxInt32-1023 {
		t.Errorf("largest conn window = %d", max.ConnWindow())
	}
}

func TestAgentLinkChanges(t *testing.T) {
	old := AgentLinkConfig{}.WithDefaults()
	if got := AgentLinkChanges(old, old, true); len(got) != 0 {
		t.Errorf("same config: %v", got)
	}
	changed := AgentLinkConfig{MaxTunnels: 5, TunnelBuffer: 100, PingIdle: time.Second, PingTimeout: time.Second}
	want := []string{"advanced.agent_link.max_tunnels", "advanced.agent_link.tunnel_buffer", "advanced.agent_link.ping_idle", "advanced.agent_link.ping_timeout"}
	if got := AgentLinkChanges(old, changed, true); len(got) != 4 || got[0] != want[0] || got[3] != want[3] {
		t.Errorf("changes = %v", got)
	}
	if got := AgentLinkChanges(old, changed, false); len(got) != 3 || got[0] != want[1] {
		t.Errorf("changes without max_tunnels = %v", got)
	}
	if err := CheckReload(Config{AgentLink: old}, Config{AgentLink: changed}); err != nil {
		t.Errorf("agent_link is reloadable: %v", err)
	}
}

// The group of the reverse proxy has the settings of the agent's, and the time
// that an agent has to exit, which the agent's does not.
func TestParseReverseAgentLink(t *testing.T) {
	defaults := AgentLinkConfig{MaxTunnels: 250, TunnelBuffer: 1024, PingIdle: 30 * time.Second, PingTimeout: 15 * time.Second, ShutdownTimeout: 5 * time.Second}
	changed := defaults
	changed.MaxTunnels, changed.ShutdownTimeout = 7, 2*time.Second
	for raw, want := range map[string]AgentLinkConfig{
		"":                   defaults,
		`{}`:                 defaults,
		`{"agent_link": {}}`: defaults,
		`{"agent_link": {"max_tunnels": 7, "shutdown_timeout": 2}}`: changed,
	} {
		if cfg, err := parse(t, raw, ReverseAgentLink); err != nil || cfg.AgentLink != want {
			t.Errorf("%q: %+v, %v; want %+v", raw, cfg.AgentLink, err, want)
		}
	}
	for raw, want := range map[string]string{
		`{"agent_link": {"max_tunnels": 0}}`:         "advanced.agent_link.max_tunnels: must be a number greater than 0, not 0",
		`{"agent_link": {"shutdown_timeout": 0}}`:    "advanced.agent_link.shutdown_timeout: must be a number of seconds greater than 0, not 0",
		`{"agent_link": {"shutdown_timeout": "5s"}}`: "advanced.agent_link.shutdown_timeout: must be a number, not a string",
		`{"agent_link": {"bogus": 1}}`:               `advanced.agent_link: unknown field "bogus"`,
	} {
		if _, err := parse(t, raw, ReverseAgentLink); err == nil || err.Error() != want {
			t.Errorf("%q: error = %v, want %q", raw, err, want)
		}
	}
	if _, err := parse(t, `{"agent_link": {"shutdown_timeout": 5}}`, AgentLink); err == nil || err.Error() != `advanced.agent_link: unknown field "shutdown_timeout"` {
		t.Errorf("the group of the agent: error = %v", err)
	}
	if got := AgentLinkChanges(defaults, AgentLinkConfig{MaxTunnels: 250, TunnelBuffer: 1024, PingIdle: 30 * time.Second, PingTimeout: 15 * time.Second, ShutdownTimeout: time.Second}, true); len(got) != 0 {
		t.Errorf("a change of the shutdown timeout = %q, want no warning", got)
	}
}
