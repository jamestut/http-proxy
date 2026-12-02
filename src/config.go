package main

import (
	"encoding/json"

	"http-proxy/internal/advanced"
	"http-proxy/internal/configfile"
	"http-proxy/internal/logging"
	"http-proxy/internal/proxy"
)

const defaultPort = 8080

type fileConfig struct {
	Listen []configfile.ListenEntry `json:"listen"`
	Log    *logging.Settings        `json:"log"`
	Proxy  json.RawMessage          `json:"proxy"`
	// Advanced is last, as it is in the example.
	Advanced json.RawMessage `json:"advanced"`
}

// advancedGroups are the groups of "advanced" that http-proxy accepts.
const advancedGroups = advanced.Listeners | advanced.Targets | advanced.Upstreams | advanced.TCP

type config struct {
	listen   configfile.Listen
	log      logging.Config
	proxy    *proxy.Config
	advanced advanced.Config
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
	logConfig, err := logging.Parse(raw.Log, path)
	if err != nil {
		return nil, err
	}
	listen, err := configfile.ParseListen("listen", raw.Listen, defaultPort)
	if err != nil {
		return nil, err
	}
	p, err := proxy.ParseConfig(raw.Proxy, path, proxy.Standalone)
	if err != nil {
		return nil, err
	}
	adv, err := advanced.Parse(raw.Advanced, advancedGroups)
	if err != nil {
		return nil, err
	}
	p.ConnectTimeout = adv.Targets.ConnectTimeout
	p.TCP = adv.TCP
	p.UpstreamPing = adv.Upstreams
	return &config{listen: listen, log: logConfig, proxy: p, advanced: adv}, nil
}
