package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"time"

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
	Cert            string                   `json:"cert"`
	Key             string                   `json:"key"`
	ShutdownTimeout string                   `json:"shutdown_timeout"`
	PingIdle        string                   `json:"ping_idle"`
	PingTimeout     string                   `json:"ping_timeout"`
}

type fileConfig struct {
	Listen        []configfile.ListenEntry `json:"listen"`
	AgentListener *agentListenerConfig     `json:"agent_listener"`
	Log           *logging.Settings        `json:"log"`
	Proxy         json.RawMessage          `json:"proxy"`
}

type config struct {
	listen      configfile.Listen
	agentListen configfile.Listen
	certificate *tls.Certificate
	shutdown    time.Duration
	pingIdle    time.Duration
	pingTimeout time.Duration
	log         logging.Config
	proxy       *proxy.Config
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
	if agent.Cert == "" {
		return nil, errors.New("agent_listener.cert: is required")
	}
	if agent.Key == "" {
		return nil, errors.New("agent_listener.key: is required")
	}
	if cfg.certificate, err = proxy.LoadCertificate(configfile.Resolve(path, agent.Cert), configfile.Resolve(path, agent.Key)); err != nil {
		return nil, configfile.At("agent_listener.cert", err)
	}
	if cfg.shutdown, err = configfile.Duration("agent_listener.shutdown_timeout", agent.ShutdownTimeout, 5*time.Second); err != nil {
		return nil, err
	}
	if cfg.pingIdle, err = configfile.Duration("agent_listener.ping_idle", agent.PingIdle, 30*time.Second); err != nil {
		return nil, err
	}
	if cfg.pingTimeout, err = configfile.Duration("agent_listener.ping_timeout", agent.PingTimeout, 15*time.Second); err != nil {
		return nil, err
	}
	if cfg.proxy, err = proxy.ParseConfig(raw.Proxy, path, proxy.Reverse); err != nil {
		return nil, err
	}
	return cfg, nil
}
