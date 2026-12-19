package advanced

import (
	"fmt"
	"math"
	"time"

	"http-proxy/internal/configfile"
)

// Defaults and limits of the "agent_link" group.
const (
	DefaultMaxTunnels   = 250
	DefaultTunnelBuffer = 1024
	// MinTunnelBuffer is the smallest tunnel_buffer, in KiB. It is the
	// default HTTP/2 window, which a smaller receive buffer could not use.
	MinTunnelBuffer = 64
	// DefaultShutdownTimeout is how long an agent has to exit.
	DefaultShutdownTimeout = 5 * time.Second
	// MaxLinkWindow is the largest number of KiB that max_tunnels x
	// tunnel_buffer may reach: the largest HTTP/2 window is 2^31-1 bytes.
	MaxLinkWindow = 2097151
)

// AgentLinkConfig tunes the HTTP/2 connection between a reverse proxy and an
// agent, which carries one tunnel per stream. The zero value stands for the
// defaults, see WithDefaults.
type AgentLinkConfig struct {
	// MaxTunnels is how many tunnels may be open on the link at once.
	MaxTunnels int
	// TunnelBuffer is the receive window of each tunnel, in KiB.
	TunnelBuffer int
	// PingIdle is how long the link may be quiet before an HTTP/2 PING frame
	// is sent.
	PingIdle time.Duration
	// PingTimeout is how long to wait for the reply to that frame.
	PingTimeout time.Duration
	// ShutdownTimeout is how long the reverse proxy waits for an agent that it
	// asked to exit. It is zero in the agent, which does not have the setting.
	ShutdownTimeout time.Duration
}

type agentLinkRaw struct {
	MaxTunnels   *int `json:"max_tunnels"`
	TunnelBuffer *int `json:"tunnel_buffer"`
	PingIdle     *int `json:"ping_idle"`
	PingTimeout  *int `json:"ping_timeout"`
}

// reverseAgentLinkRaw is agentLinkRaw with the settings that only the reverse
// proxy has.
type reverseAgentLinkRaw struct {
	agentLinkRaw
	ShutdownTimeout *int `json:"shutdown_timeout"`
}

// WithDefaults fills in the settings that are zero.
func (c AgentLinkConfig) WithDefaults() AgentLinkConfig {
	if c.MaxTunnels <= 0 {
		c.MaxTunnels = DefaultMaxTunnels
	}
	if c.TunnelBuffer <= 0 {
		c.TunnelBuffer = DefaultTunnelBuffer
	}
	if c.PingIdle <= 0 {
		c.PingIdle = DefaultPingIdle
	}
	if c.PingTimeout <= 0 {
		c.PingTimeout = DefaultPingTimeout
	}
	return c
}

// StreamWindow is the receive window of one tunnel in bytes.
func (c AgentLinkConfig) StreamWindow() int {
	return c.WithDefaults().TunnelBuffer << 10
}

// ConnWindow is the receive window of the whole link in bytes: room for every
// tunnel to fill its own window, so that a tunnel that stops reading never
// blocks the others.
func (c AgentLinkConfig) ConnWindow() int {
	c = c.WithDefaults()
	return int(min(int64(c.MaxTunnels)*int64(c.TunnelBuffer)<<10, math.MaxInt32))
}

func parseAgentLink(cfg *Config, raw *agentLinkRaw) error {
	if raw == nil {
		raw = &agentLinkRaw{}
	}
	const field = Field + ".agent_link."
	l := &cfg.AgentLink
	var err error
	if l.MaxTunnels, err = configfile.Count(field+"max_tunnels", raw.MaxTunnels, DefaultMaxTunnels); err != nil {
		return err
	}
	if l.TunnelBuffer, err = configfile.Count(field+"tunnel_buffer", raw.TunnelBuffer, DefaultTunnelBuffer); err != nil {
		return err
	}
	if l.TunnelBuffer < MinTunnelBuffer {
		return fmt.Errorf("%stunnel_buffer: must be at least %d KiB, not %d", field, MinTunnelBuffer, l.TunnelBuffer)
	}
	// Dividing keeps the check from overflowing.
	if l.MaxTunnels > MaxLinkWindow/l.TunnelBuffer {
		return fmt.Errorf("%s: max_tunnels x tunnel_buffer must not be more than %d KiB, but is %d x %d KiB", Field+".agent_link", MaxLinkWindow, l.MaxTunnels, l.TunnelBuffer)
	}
	if l.PingIdle, err = configfile.Seconds(field+"ping_idle", raw.PingIdle, DefaultPingIdle); err != nil {
		return err
	}
	l.PingTimeout, err = configfile.Seconds(field+"ping_timeout", raw.PingTimeout, DefaultPingTimeout)
	return err
}

func parseReverseAgentLink(cfg *Config, raw *reverseAgentLinkRaw) error {
	if raw == nil {
		raw = &reverseAgentLinkRaw{}
	}
	err := parseAgentLink(cfg, &raw.agentLinkRaw)
	if err != nil {
		return err
	}
	cfg.AgentLink.ShutdownTimeout, err = configfile.Seconds(Field+".agent_link.shutdown_timeout", raw.ShutdownTimeout, DefaultShutdownTimeout)
	return err
}

// AgentLinkChanges returns the key paths of the "agent_link" settings that
// differ between two configurations and apply only to agent connections made
// after a reload, which the programs log a warning for, each in its own words.
// The reverse proxy applies max_tunnels to new requests, so it passes
// maxTunnelsLater false, and the agent, which applies it to the next
// connection, passes true. The group has no generic warning in WarnReload for
// this reason. The shutdown timeout applies to every agent that is asked to exit
// later, so it is not among them.
func AgentLinkChanges(old, cur AgentLinkConfig, maxTunnelsLater bool) []string {
	const field = Field + ".agent_link."
	var changed []string
	for _, c := range []struct {
		key  string
		diff bool
	}{
		{"max_tunnels", maxTunnelsLater && old.MaxTunnels != cur.MaxTunnels},
		{"tunnel_buffer", old.TunnelBuffer != cur.TunnelBuffer},
		{"ping_idle", old.PingIdle != cur.PingIdle},
		{"ping_timeout", old.PingTimeout != cur.PingTimeout},
	} {
		if c.diff {
			changed = append(changed, field+c.key)
		}
	}
	return changed
}
