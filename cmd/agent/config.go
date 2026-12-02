package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"http-proxy/internal/advanced"
	"http-proxy/internal/configfile"
	"http-proxy/internal/logging"
	"http-proxy/internal/proxy"
	"http-proxy/internal/reverse"
)

type rawConnectProxy struct {
	Host string           `json:"host"`
	Auth *proxy.BasicAuth `json:"auth"`
}

type rawAgent struct {
	Address        string           `json:"address"`
	Auth           *proxy.BasicAuth `json:"auth"`
	ConnectProxy   *rawConnectProxy `json:"connect_proxy"`
	CA             *string          `json:"ca"`
	ConnectTimeout *int             `json:"connect_timeout"`
	RetryDelay     *int             `json:"retry_delay"`
	PingIdle       *int             `json:"ping_idle"`
	PingTimeout    *int             `json:"ping_timeout"`
}

type fileConfig struct {
	Agent *rawAgent         `json:"agent"`
	Log   *logging.Settings `json:"log"`
	Proxy json.RawMessage   `json:"proxy"`
	// Advanced is last, as it is in the example.
	Advanced json.RawMessage `json:"advanced"`
}

// advancedGroups are the groups of "advanced" that the agent accepts.
const advancedGroups = advanced.Targets | advanced.Upstreams | advanced.TCP

type snapshot struct {
	log      logging.Config
	proxy    *proxy.Config
	options  reverse.ClientOptions
	advanced advanced.Config
	plain    bool
}

func loadConfig(path string) (*snapshot, error) {
	cfg, err := parseConfig(path)
	if err != nil {
		return nil, configfile.Wrap(path, err)
	}
	return cfg, nil
}

func parseConfig(path string) (*snapshot, error) {
	var raw fileConfig
	if err := configfile.Load(path, &raw); err != nil {
		return nil, err
	}
	logConfig, err := logging.Parse(raw.Log, path)
	if err != nil {
		return nil, err
	}
	a := raw.Agent
	if a == nil {
		return nil, errors.New("agent: is required")
	}
	u, err := url.Parse(a.Address)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New(`agent.address: must be an HTTP or HTTPS URL without credentials, path, query, or fragment, such as "https://proxy.example.net:8443"`)
	}
	if err := proxy.ValidateURLHost(u); err != nil {
		return nil, configfile.At("agent.address", err)
	}
	if a.Auth == nil {
		return nil, errors.New("agent.auth: is required")
	}
	cred, err := proxy.ParseBasicAuth("agent.auth", a.Auth)
	if err != nil {
		return nil, err
	}
	opts := reverse.ClientOptions{Address: a.Address, Username: cred.Username, Password: cred.Password}
	if p := a.ConnectProxy; p != nil {
		proxyURL, err := proxy.ParseProxyURL(p.Host, false)
		if err != nil {
			return nil, configfile.At("agent.connect_proxy.host", err)
		}
		if p.Auth != nil {
			cred, err := proxy.ParseBasicAuth("agent.connect_proxy.auth", p.Auth)
			if err != nil {
				return nil, err
			}
			proxyURL.User = url.UserPassword(cred.Username, cred.Password)
		}
		opts.ProxyURL = proxyURL
	}
	if a.CA != nil && u.Scheme != "https" {
		return nil, errors.New("agent.ca: requires an https:// address")
	}
	if opts.Roots, err = proxy.LoadCA(path, a.CA); err != nil {
		return nil, configfile.At("agent.ca", err)
	}
	for _, d := range []struct {
		field    string
		value    *int
		fallback time.Duration
		dest     *time.Duration
	}{
		{"agent.connect_timeout", a.ConnectTimeout, 30 * time.Second, &opts.ConnectTimeout},
		{"agent.retry_delay", a.RetryDelay, 5 * time.Second, &opts.RetryDelay},
		{"agent.ping_idle", a.PingIdle, 30 * time.Second, &opts.PingIdle},
		{"agent.ping_timeout", a.PingTimeout, 15 * time.Second, &opts.PingTimeout},
	} {
		if *d.dest, err = configfile.Seconds(d.field, d.value, d.fallback); err != nil {
			return nil, err
		}
	}
	cfg, err := proxy.ParseConfig(raw.Proxy, path, proxy.Agent)
	if err != nil {
		return nil, err
	}
	adv, err := advanced.Parse(raw.Advanced, advancedGroups)
	if err != nil {
		return nil, err
	}
	cfg.ConnectTimeout = adv.Targets.ConnectTimeout
	cfg.TCP = adv.TCP
	cfg.UpstreamPing = adv.Upstreams
	opts.TCP = adv.TCP
	return &snapshot{log: logConfig, proxy: cfg, options: opts, advanced: adv, plain: u.Scheme == "http"}, nil
}

// describe summarises the connection target for log messages.
func (s *snapshot) describe() string {
	text := fmt.Sprintf("%s as %q", s.options.Address, s.options.Username)
	if s.options.ProxyURL != nil {
		text += " via " + (&url.URL{Scheme: s.options.ProxyURL.Scheme, Host: s.options.ProxyURL.Host}).String()
	}
	return text
}

func (s *snapshot) logWarnings(log *logging.Logger) {
	if s.plain {
		log.Warnf("agent.address uses plain HTTP, so agent credentials and traffic are not encrypted")
	}
}
