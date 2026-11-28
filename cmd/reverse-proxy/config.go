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
	defaultListen      = "127.0.0.1:8080"
	defaultAgentListen = "127.0.0.1:8443"
)

type agentListenerConfig struct {
	Listen          string `json:"listen"`
	Cert            string `json:"cert"`
	Key             string `json:"key"`
	ShutdownTimeout string `json:"shutdown_timeout"`
	PingIdle        string `json:"ping_idle"`
	PingTimeout     string `json:"ping_timeout"`
}

type fileConfig struct {
	Listen        string               `json:"listen"`
	AgentListener *agentListenerConfig `json:"agent_listener"`
	Log           *logging.Settings    `json:"log"`
	Proxy         json.RawMessage      `json:"proxy"`
}

type config struct {
	listen      string
	agentListen string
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
	if cfg.listen, err = configfile.ListenAddress("listen", raw.Listen, defaultListen); err != nil {
		return nil, err
	}
	agent := raw.AgentListener
	if agent == nil {
		return nil, errors.New("agent_listener: is required")
	}
	if cfg.agentListen, err = configfile.ListenAddress("agent_listener.listen", agent.Listen, defaultAgentListen); err != nil {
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
