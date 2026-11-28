package main

import (
	"encoding/json"

	"http-proxy/internal/configfile"
	"http-proxy/internal/logging"
	"http-proxy/internal/proxy"
)

const defaultListen = "127.0.0.1:8080"

type fileConfig struct {
	Listen string            `json:"listen"`
	Log    *logging.Settings `json:"log"`
	Proxy  json.RawMessage   `json:"proxy"`
}

type config struct {
	listen string
	log    logging.Config
	proxy  *proxy.Config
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
	listen, err := configfile.ListenAddress("listen", raw.Listen, defaultListen)
	if err != nil {
		return nil, err
	}
	p, err := proxy.ParseConfig(raw.Proxy, path, proxy.Standalone)
	if err != nil {
		return nil, err
	}
	return &config{listen: listen, log: logConfig, proxy: p}, nil
}
