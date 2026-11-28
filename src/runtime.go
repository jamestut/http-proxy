package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"http-proxy/internal/cli"
	"http-proxy/internal/configfile"
	"http-proxy/internal/logging"
	"http-proxy/internal/proxy"
)

type service struct {
	path        string
	current     atomic.Pointer[config]
	proxyConfig atomic.Pointer[proxy.Config]
	listener    net.Listener
	http        *http.Server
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
	s.listener, err = net.Listen("tcp", cfg.listen)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	s.http = &http.Server{Handler: proxy.NewProxyHandler(&s.proxyConfig, s.log), ReadHeaderTimeout: 10 * time.Second, ErrorLog: s.log.ErrorLog()}
	if cfg.proxy.Certificate != nil {
		s.http.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				return s.proxyConfig.Load().Certificate, nil
			},
		}
	}
	s.log.Infof("listening on %s (%s)", s.listener.Addr(), scheme(cfg.proxy))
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
	if cfg.listen != old.listen {
		return configfile.Wrap(s.path, errors.New("listen: changing the listen address requires a restart"))
	}
	if (cfg.proxy.Certificate == nil) != (old.proxy.Certificate == nil) {
		return configfile.Wrap(s.path, errors.New("proxy.tls: switching the client listener between HTTP and HTTPS requires a restart"))
	}
	// The log reload is the last step that can fail, and it changes nothing when it does.
	if err := s.log.Reload(cfg.log); err != nil {
		return configfile.Wrap(s.path, err)
	}
	s.current.Store(cfg)
	s.proxyConfig.Store(cfg.proxy)
	cfg.proxy.LogWarnings(s.log)
	return nil
}

func (s *service) Serve(ctx context.Context) error {
	defer s.listener.Close()
	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		select {
		case <-ctx.Done():
			_ = s.http.Close()
		case <-stopped:
		}
	}()
	var err error
	if s.proxyConfig.Load().Certificate != nil {
		err = s.http.ServeTLS(s.listener, "", "")
	} else {
		err = s.http.Serve(s.listener)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
