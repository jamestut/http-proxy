package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type logTestEnv struct {
	t       *testing.T
	dir     string
	path    string
	mainLog string
	cert    string
	key     string
	clients string
	agents  string
}

func newLogTestEnv(t *testing.T) *logTestEnv {
	t.Helper()
	dir := t.TempDir()
	runtimeDir, err := os.MkdirTemp("/tmp", "rp-log-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(runtimeDir) })
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	cert, key, _ := testCertificate(t, dir)
	return &logTestEnv{t: t, dir: dir, path: filepath.Join(dir, "config.json"), mainLog: filepath.Join(dir, "main.log"), cert: cert, key: key, clients: freeAddress(t), agents: freeAddress(t)}
}

// write writes a configuration with the given agent_listener settings and log
// object.
func (e *logTestEnv) write(agentListener map[string]any, log map[string]any) {
	e.t.Helper()
	listener := map[string]any{"listen": e.agents, "cert": e.cert, "key": e.key}
	for k, v := range agentListener {
		listener[k] = v
	}
	value := map[string]any{"listen": e.clients, "agent_listener": listener, "log": log, "proxy": map[string]any{}}
	data, err := json.Marshal(value)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(e.path, data, 0600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *logTestEnv) start() *service {
	e.t.Helper()
	s, err := newService(e.path)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() {
		s.clientListener.Close()
		s.agentListener.Close()
		s.reverse.Close()
		s.log.Close()
	})
	return s
}

func (e *logTestEnv) log() string {
	e.t.Helper()
	data, err := os.ReadFile(e.mainLog)
	if err != nil {
		e.t.Fatal(err)
	}
	return string(data)
}

func TestLogConfigParsing(t *testing.T) {
	e := newLogTestEnv(t)
	e.write(nil, map[string]any{"level": "debug", "file": "main.log", "access": map[string]any{"enabled": true, "file": "access.log"}})
	cfg, err := loadConfig(e.path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.log.Level.String() != "DEBUG" || cfg.log.File != e.mainLog || !cfg.log.Access.Enabled || cfg.log.Access.File != filepath.Join(e.dir, "access.log") {
		t.Errorf("log config = %+v", cfg.log)
	}
	e.write(nil, map[string]any{"file": ""})
	if _, err := loadConfig(e.path); err == nil || err.Error() != "config "+e.path+": log.file: must not be empty" {
		t.Errorf("error = %v", err)
	}
}

func TestReloadLogSettingsAndLogFileRejection(t *testing.T) {
	e := newLogTestEnv(t)
	e.write(nil, map[string]any{"level": "warn", "file": e.mainLog})
	s := e.start()
	e.write(map[string]any{"ping_idle": "10s"}, map[string]any{"level": "info", "file": e.mainLog, "access": map[string]any{"enabled": true}})
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if !s.log.AccessEnabled() {
		t.Error("access log not enabled by reload")
	}
	s.log.Infof("visible at info")
	if !strings.Contains(e.log(), "[info] visible at info\n") {
		t.Errorf("level did not change:\n%s", e.log())
	}

	before := s.current.Load()
	e.write(map[string]any{"ping_idle": "20s"}, map[string]any{"file": filepath.Join(e.dir, "other.log")})
	if err := s.Reload(); err == nil || err.Error() != "config "+e.path+": log.file: changing the log file requires a restart" {
		t.Fatalf("error = %v", err)
	}
	if s.current.Load() != before || strings.Count(e.log(), "agent_listener.ping_idle changed") != 1 {
		t.Errorf("rejected reload applied changes:\n%s", e.log())
	}
}

func TestReloadWarnsAboutAgentListenerSettings(t *testing.T) {
	e := newLogTestEnv(t)
	e.write(nil, map[string]any{"file": e.mainLog})
	s := e.start()

	// A reload that changes nothing is silent.
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(e.log(), "[warn]") {
		t.Fatalf("unchanged reload warned:\n%s", e.log())
	}

	e.write(map[string]any{"ping_idle": "10s"}, map[string]any{"file": e.mainLog})
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	e.write(map[string]any{"ping_idle": "10s", "ping_timeout": "5s"}, map[string]any{"file": e.mainLog})
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	log := e.log()
	for _, want := range []string{
		" [warn] agent_listener.ping_idle changed; the new value applies to agents that connect afterwards\n",
		" [warn] agent_listener.ping_timeout changed; the new value applies to agents that connect afterwards\n",
	} {
		if strings.Count(log, want) != 1 {
			t.Errorf("log lacks exactly one %q:\n%s", want, log)
		}
	}

	// A new certificate applies to new TLS handshakes, like proxy.tls, and
	// needs no warning. Nor do the settings that apply immediately.
	otherDir := filepath.Join(e.dir, "other")
	if err := os.Mkdir(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cert, key, _ := testCertificate(t, otherDir)
	e.write(map[string]any{"ping_idle": "10s", "ping_timeout": "5s", "shutdown_timeout": "2s", "cert": cert, "key": key}, map[string]any{"file": e.mainLog})
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(e.log(), "[warn]"); n != 2 {
		t.Errorf("%d warnings, want 2:\n%s", n, e.log())
	}
}

func TestRejectedReloadDoesNotWarn(t *testing.T) {
	e := newLogTestEnv(t)
	e.write(nil, map[string]any{"file": e.mainLog})
	s := e.start()
	e.write(map[string]any{"ping_idle": "10s", "listen": freeAddress(t)}, map[string]any{"file": e.mainLog})
	if err := s.Reload(); err == nil {
		t.Fatal("changed agent listen address accepted")
	}
	e.write(map[string]any{"ping_idle": "bogus"}, map[string]any{"file": e.mainLog})
	if err := s.Reload(); err == nil {
		t.Fatal("invalid duration accepted")
	}
	if strings.Contains(e.log(), "[warn]") {
		t.Errorf("rejected reload warned:\n%s", e.log())
	}
	if s.current.Load().pingIdle == 10*time.Second {
		t.Error("rejected reload changed the ping setting")
	}
}
