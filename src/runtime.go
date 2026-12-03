package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"os"
	"sync"
	"sync/atomic"

	"http-proxy/internal/advanced"
	"http-proxy/internal/authlimit"
	"http-proxy/internal/cli"
	"http-proxy/internal/configfile"
	"http-proxy/internal/inflight"
	"http-proxy/internal/listen"
	"http-proxy/internal/logging"
	"http-proxy/internal/proxy"
)

type service struct {
	path        string
	current     atomic.Pointer[config]
	proxyConfig atomic.Pointer[proxy.Config]
	listeners   *listen.Group
	authLimit   *authlimit.Limiter
	http        *http.Server
	handler     proxy.Handler
	log         *logging.Logger
	mu          sync.Mutex
}

func start(path string) (cli.Service, error) {
	return newService(path)
}

func (s *service) Logger() *logging.Logger { return s.log }

func newService(path string) (_ *service, err error) {
	cfg, err := loadConfig(path)
	if err != nil {
		return nil, err
	}
	s := &service{path: path}
	if s.log, err = logging.Open(cfg.log, os.Stderr); err != nil {
		return nil, configfile.Wrap(path, err)
	}
	defer func() {
		if err != nil {
			s.log.Close()
		}
	}()
	s.current.Store(cfg)
	s.proxyConfig.Store(cfg.proxy)
	s.listeners, err = listen.Open(listen.Options{Field: "listen", Scheme: scheme(cfg.proxy), AuthTimeout: cfg.advanced.Listeners.AuthTimeout, TCP: cfg.advanced.TCP, Limits: listen.LimitsOf(cfg.advanced.Listeners)}, cfg.listen, s.log)
	if err != nil {
		return nil, err
	}
	s.handler = proxy.NewProxyHandler(&s.proxyConfig, s.log)
	s.authLimit = authlimit.New(s.log, "client", cfg.advanced.Listeners.LimitAuthFailures)
	s.handler.SetAuthLimiter(s.authLimit)
	s.http = listen.NewServer(s.handler, cfg.advanced.Listeners, s.log)
	if cfg.proxy.Certificate != nil {
		s.http.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				return s.proxyConfig.Load().Certificate, nil
			},
		}
	}
	s.listeners.LogListening()
	cfg.log.LogWarnings(s.log)
	cfg.proxy.LogWarnings(s.log)
	return s, nil
}

func scheme(cfg *proxy.Config) string {
	if cfg.Certificate != nil {
		return "HTTPS"
	}
	return "HTTP"
}

func (s *service) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := loadConfig(s.path)
	if err != nil {
		return err
	}
	old := s.current.Load()
	if (cfg.proxy.Certificate == nil) != (old.proxy.Certificate == nil) {
		return configfile.Wrap(s.path, errors.New("proxy.tls: switching the client listener between HTTP and HTTPS requires a restart"))
	}
	if err := advanced.CheckReload(old.advanced, cfg.advanced); err != nil {
		return configfile.Wrap(s.path, err)
	}
	// The log reload is the last step that can fail, and it changes nothing when it does.
	if err := s.log.Reload(cfg.log); err != nil {
		return configfile.Wrap(s.path, err)
	}
	s.current.Store(cfg)
	s.proxyConfig.Store(cfg.proxy)
	cfg.log.LogWarnings(s.log)
	cfg.proxy.LogWarnings(s.log)
	advanced.WarnReload(s.log, old.advanced, cfg.advanced)
	s.listeners.SetAuthTimeout(cfg.advanced.Listeners.AuthTimeout)
	s.listeners.SetTCP(cfg.advanced.TCP)
	s.listeners.SetLimits(listen.LimitsOf(cfg.advanced.Listeners))
	s.authLimit.SetEnabled(cfg.advanced.Listeners.LimitAuthFailures)
	proxy.WarnCertificateChange(s.log, "proxy.tls", "clients", old.proxy.Certificate, cfg.proxy.Certificate)
	// Opening the listen addresses is the only step that can fail without
	// rejecting the reload.
	listen.ReloadGroups(listen.Change{Group: s.listeners, Listen: cfg.listen})
	return nil
}

func (s *service) Serve(ctx context.Context) error {
	defer s.listeners.Close()
	err := s.listeners.Serve(ctx, s.http, s.proxyConfig.Load().Certificate != nil)
	// The connections are closed, so the requests that ran on them end and
	// write their access log lines before the log is closed. They have what
	// is left of the time that the connections had.
	s.handler.WaitIdle(inflight.ShutdownEvent, s.listeners.ShutdownDeadline())
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
