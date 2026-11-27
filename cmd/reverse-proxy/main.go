package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"http-proxy/internal/cli"
	"http-proxy/internal/configfile"
	"http-proxy/internal/proxy"
	"http-proxy/internal/reverse"
)

var program = cli.Program{
	Name:        "reverse-proxy",
	Description: "Reverse proxy that accepts proxy clients and forwards their traffic through connected agents.",
	RunSummary:  "Start the reverse proxy",
	Start:       start,
}

func main() {
	program.Main()
}

type service struct {
	path           string
	current        atomic.Pointer[config]
	proxyConfig    atomic.Pointer[proxy.Config]
	reverse        *reverse.Server
	clientHTTP     *http.Server
	agentHTTP      *http.Server
	clientListener net.Listener
	agentListener  net.Listener
	mu             sync.Mutex
}

func start(path string) (cli.Service, error) {
	return newService(path)
}

func newService(path string) (_ *service, err error) {
	cfg, err := loadConfig(path)
	if err != nil {
		return nil, err
	}
	s := &service{path: path}
	s.current.Store(cfg)
	s.proxyConfig.Store(cfg.proxy)
	s.clientListener, err = net.Listen("tcp", cfg.listen)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	defer func() {
		if err != nil {
			s.clientListener.Close()
		}
	}()
	s.agentListener, err = net.Listen("tcp", cfg.agentListen)
	if err != nil {
		return nil, fmt.Errorf("agent_listener.listen: %w", err)
	}
	s.reverse = reverse.NewServer(s.authenticate, cfg.shutdown)
	s.reverse.SetPing(cfg.pingIdle, cfg.pingTimeout)
	s.clientHTTP = &http.Server{Handler: proxy.NewReverseProxyHandler(&s.proxyConfig, s.reverse.Dial), ReadHeaderTimeout: 10 * time.Second}
	if cfg.proxy.Certificate != nil {
		s.clientHTTP.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.proxyConfig.Load().Certificate, nil }}
	}
	s.agentHTTP = &http.Server{Handler: s.reverse.Handler(), ReadHeaderTimeout: 10 * time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.current.Load().certificate, nil }}}
	clientScheme := "HTTP"
	if cfg.proxy.Certificate != nil {
		clientScheme = "HTTPS"
	}
	log.Printf("listening for clients on %s (%s)", s.clientListener.Addr(), clientScheme)
	log.Printf("listening for agents on %s (HTTPS)", s.agentListener.Addr())
	logWarnings(cfg.proxy)
	return s, nil
}

func logWarnings(cfg *proxy.Config) {
	for _, warning := range cfg.Warnings() {
		log.Printf("warning: %s", warning)
	}
}

func (s *service) authenticate(username, password string) (string, bool) {
	for name, up := range s.current.Load().proxy.Upstreams {
		cred := up.Auth
		if cred != nil && subtle.ConstantTimeCompare([]byte(username), []byte(cred.Username))&subtle.ConstantTimeCompare([]byte(password), []byte(cred.Password)) == 1 {
			return name, true
		}
	}
	return "", false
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
	if cfg.agentListen != old.agentListen {
		return configfile.Wrap(s.path, errors.New("agent_listener.listen: changing the listen address requires a restart"))
	}
	if (cfg.proxy.Certificate == nil) != (old.proxy.Certificate == nil) {
		return configfile.Wrap(s.path, errors.New("proxy.tls: switching the client listener between HTTP and HTTPS requires a restart"))
	}
	s.current.Store(cfg)
	s.proxyConfig.Store(cfg.proxy)
	s.reverse.SetPing(cfg.pingIdle, cfg.pingTimeout)
	s.reverse.SetShutdownTimeout(cfg.shutdown)
	for name := range old.proxy.Upstreams {
		if _, ok := cfg.proxy.Upstreams[name]; !ok {
			s.reverse.Remove(name)
		}
	}
	logWarnings(cfg.proxy)
	return nil
}

func (s *service) Serve(ctx context.Context) error {
	defer s.clientListener.Close()
	defer s.agentListener.Close()
	defer s.reverse.Close()
	errs := make(chan error, 2)
	go func() {
		if s.proxyConfig.Load().Certificate != nil {
			errs <- s.clientHTTP.ServeTLS(s.clientListener, "", "")
		} else {
			errs <- s.clientHTTP.Serve(s.clientListener)
		}
	}()
	go func() { errs <- s.agentHTTP.ServeTLS(s.agentListener, "", "") }()
	var err error
	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	_ = s.clientHTTP.Close()
	_ = s.agentHTTP.Close()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
