package main

import (
	"crypto/tls"
	"encoding/json"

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
	Listen []configfile.ListenEntry `json:"listen"`
	TLS    []*proxy.TLSSettings     `json:"tls"`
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
const advancedGroups = advanced.Listeners | advanced.Targets | advanced.ReverseAgentLink | advanced.TCP

type config struct {
	listen configfile.Listen
	// shared says that agents connect to the addresses of listen, which have
	// the certificates of the proxy, because there is no agent listener.
	// agentListen and certificates are then empty.
	shared       bool
	agentListen  configfile.Listen
	certificates []tls.Certificate
	log          logging.Config
	proxy        *proxy.Config
	advanced     advanced.Config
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
	if agent := raw.AgentListener; agent == nil {
		cfg.shared = true
	} else {
		if cfg.agentListen, err = configfile.ParseListen("agent_listener.listen", agent.Listen, defaultAgentPort); err != nil {
			return nil, err
		}
		if err = configfile.CheckListenOverlap("listen", cfg.listen, "agent_listener.listen", cfg.agentListen); err != nil {
			return nil, err
		}
		if cfg.certificates, err = proxy.ParseTLS("agent_listener.tls", path, agent.TLS); err != nil {
			return nil, err
		}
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

// peers says who connects to the addresses of listen.
func (cfg *config) peers() string {
	if cfg.shared {
		return "clients and agents"
	}
	return "clients"
}

func (cfg *config) logWarnings(log *logging.Logger) {
	field, certificates := "agent_listener.tls", cfg.certificates
	if cfg.shared {
		field, certificates = "proxy.tls", cfg.proxy.Certificates
	}
	if len(certificates) == 0 {
		log.Warnf("%s is not set, so agent credentials and traffic are not encrypted", field)
	}
}
