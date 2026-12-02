package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"time"

	"http-proxy/internal/advanced"
	"http-proxy/internal/configfile"
	"http-proxy/internal/logging"
	"http-proxy/internal/proxy"
)

const (
	defaultPort      = 8080
	defaultAgentPort = 8443
)

type agentListenerConfig struct {
	Listen          []configfile.ListenEntry `json:"listen"`
	TLS             *proxy.TLSSettings       `json:"tls"`
	ShutdownTimeout *int                     `json:"shutdown_timeout"`
	PingIdle        *int                     `json:"ping_idle"`
	PingTimeout     *int                     `json:"ping_timeout"`
}

type fileConfig struct {
	Listen        []configfile.ListenEntry `json:"listen"`
	AgentListener *agentListenerConfig     `json:"agent_listener"`
	Log           *logging.Settings        `json:"log"`
	Proxy         json.RawMessage          `json:"proxy"`
	// Advanced is last, as it is in the example.
	Advanced json.RawMessage `json:"advanced"`
}

// advancedGroups are the groups of "advanced" that reverse-proxy accepts.
const advancedGroups = advanced.Listeners | advanced.Targets | advanced.TCP

type config struct {
	listen      configfile.Listen
	agentListen configfile.Listen
	certificate *tls.Certificate
	shutdown    time.Duration
	pingIdle    time.Duration
	pingTimeout time.Duration
	log         logging.Config
	proxy       *proxy.Config
	advanced    advanced.Config
}

func loadConfig(path string) (*config, error) {
	cfg, err := parseConfig(path)
	if err != nil {
		return nil, configfile.Wrap(path, err)
	}
	return cfg, nil
}

func parseConfig(path string) (*config, error) {
	var raw fileConfig
	if err := configfile.Load(path, &raw); err != nil {
		return nil, err
	}
	cfg := &config{}
	var err error
	if cfg.log, err = logging.Parse(raw.Log, path); err != nil {
		return nil, err
	}
	if cfg.listen, err = configfile.ParseListen("listen", raw.Listen, defaultPort); err != nil {
		return nil, err
	}
	agent := raw.AgentListener
	if agent == nil {
		return nil, errors.New("agent_listener: is required")
	}
	if cfg.agentListen, err = configfile.ParseListen("agent_listener.listen", agent.Listen, defaultAgentPort); err != nil {
		return nil, err
	}
	if err = configfile.CheckListenOverlap("listen", cfg.listen, "agent_listener.listen", cfg.agentListen); err != nil {
		return nil, err
	}
	if cfg.certificate, err = proxy.ParseTLS("agent_listener.tls", path, agent.TLS); err != nil {
		return nil, err
	}
	if cfg.shutdown, err = configfile.Seconds("agent_listener.shutdown_timeout", agent.ShutdownTimeout, 5*time.Second); err != nil {
		return nil, err
	}
	if cfg.pingIdle, err = configfile.Seconds("agent_listener.ping_idle", agent.PingIdle, 30*time.Second); err != nil {
		return nil, err
	}
	if cfg.pingTimeout, err = configfile.Seconds("agent_listener.ping_timeout", agent.PingTimeout, 15*time.Second); err != nil {
		return nil, err
	}
	if cfg.proxy, err = proxy.ParseConfig(raw.Proxy, path, proxy.Reverse); err != nil {
		return nil, err
	}
	if cfg.advanced, err = advanced.Parse(raw.Advanced, advancedGroups); err != nil {
		return nil, err
	}
	cfg.proxy.ConnectTimeout = cfg.advanced.Targets.ConnectTimeout
	cfg.proxy.TCP = cfg.advanced.TCP
	return cfg, nil
}

func (cfg *config) logWarnings(log *logging.Logger) {
	if cfg.certificate == nil {
		log.Warnf("agent_listener.tls is not set, so agent credentials and traffic are not encrypted")
	}
}
