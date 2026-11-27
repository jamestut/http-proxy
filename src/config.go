package main

import (
	"encoding/json"

	"http-proxy/internal/configfile"
	"http-proxy/internal/proxy"
)

type fileConfig struct {
	Proxy json.RawMessage `json:"proxy"`
}

func loadConfig(path string) (*proxy.Config, error) {
	cfg, err := parseConfig(path)
	if err != nil {
		return nil, configfile.Wrap(path, err)
	}
	return cfg, nil
}

func parseConfig(path string) (*proxy.Config, error) {
	var raw fileConfig
	if err := configfile.Load(path, &raw); err != nil {
		return nil, err
	}
	return proxy.ParseConfig(raw.Proxy, path, proxy.Standalone)
}
