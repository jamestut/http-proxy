package cli

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"http-proxy/internal/control"
	"http-proxy/internal/logging"
)

type fakeService struct {
	started chan struct{}
	reloads atomic.Int32
	fail    atomic.Bool
	logger  *logging.Logger
	// stopWith, if set, makes Serve return it as soon as it starts.
	stopWith error
}

func (f *fakeService) Logger() *logging.Logger { return f.logger }

func (f *fakeService) Serve(ctx context.Context) error {
	close(f.started)
	if f.stopWith != nil {
		return f.stopWith
	}
	<-ctx.Done()
	return nil
}

func (f *fakeService) Reload() error {
	f.reloads.Add(1)
	if f.fail.Load() {
		return errors.New("config /x: proxy: is required")
	}
	return nil
}

func testProgram(service *fakeService) Program {
	return Program{
		Name:        "tool",
		Description: "Test tool.",
		RunSummary:  "Start the tool",
		Start:       func(string) (Service, error) { return service, nil },
	}
}

func TestExecUsage(t *testing.T) {
	p := testProgram(nil)
	for _, tc := range []struct {
		args           []string
		code           int
		stdout, stderr string
	}{
		{nil, exitUsage, "", "Test tool.\n\nUsage:\n  tool run -c <path>"},
		{[]string{"help"}, exitOK, "Test tool.\n\nUsage:", ""},
		{[]string{"-h"}, exitOK, "Test tool.\n\nUsage:", ""},
		{[]string{"--help"}, exitOK, "Test tool.\n\nUsage:", ""},
		{[]string{"run", "-h"}, exitOK, "Test tool.\n\nUsage:", ""},
		{[]string{"reload", "--help"}, exitOK, "Test tool.\n\nUsage:", ""},
		{[]string{"version"}, exitOK, "version: dev\nbuild date: unknown\ngolang: " + runtime.Version() + "\n", ""},
		{[]string{"version", "extra"}, exitUsage, "", "tool: version does not accept arguments\nRun 'tool help' for usage.\n"},
		{[]string{"help", "extra"}, exitUsage, "", "tool: help does not accept arguments\n"},
		{[]string{"bogus"}, exitUsage, "", "tool: unknown command \"bogus\"\nRun 'tool help' for usage.\n"},
		{[]string{"run"}, exitUsage, "", "tool: run: --config is required\nRun 'tool help' for usage.\n"},
		{[]string{"reload"}, exitUsage, "", "tool: reload: --config is required\n"},
		{[]string{"run", "-c", "x", "extra"}, exitUsage, "", "tool: run: unexpected argument \"extra\"\n"},
		{[]string{"run", "--port", "1"}, exitUsage, "", "tool: run: flag provided but not defined: -port\n"},
		{[]string{"run", "-c"}, exitUsage, "", "tool: run: flag needs an argument: -c\n"},
	} {
		var stdout, stderr strings.Builder
		code := p.Exec(tc.args, &stdout, &stderr)
		if code != tc.code || !strings.HasPrefix(stdout.String(), tc.stdout) || !strings.HasPrefix(stderr.String(), tc.stderr) {
			t.Errorf("%q: exit %d, stdout %q, stderr %q; want exit %d, stdout prefix %q, stderr prefix %q", tc.args, code, stdout.String(), stderr.String(), tc.code, tc.stdout, tc.stderr)
		}
	}
}

func shortRuntimeDir(t *testing.T) string {
	t.Helper()
	// Keep Unix socket paths short on systems with a small sockaddr_un limit.
	dir, err := os.MkdirTemp("/tmp", "cli-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	t.Setenv("XDG_RUNTIME_DIR", dir)
	return dir
}

func TestRunReloadAndSignals(t *testing.T) {
	dir := shortRuntimeDir(t)
	path := filepath.Join(dir, "config.json")
	logPath := filepath.Join(dir, "main.log")
	logger, err := logging.Open(logging.Config{Level: slog.LevelInfo, File: logPath}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	service := &fakeService{started: make(chan struct{}), logger: logger}
	p := testProgram(service)

	var reloadOut, reloadErr strings.Builder
	if code := p.Exec([]string{"reload", "-c", path}, &reloadOut, &reloadErr); code != exitError || reloadErr.String() != "tool: reload: no running instance uses config "+path+"\n" {
		t.Fatalf("reload without instance: exit %d, stderr %q", code, reloadErr.String())
	}

	done := make(chan int, 1)
	var runErr strings.Builder
	go func() { done <- p.Exec([]string{"run", "--config", path}, new(strings.Builder), &runErr) }()
	select {
	case <-service.started:
	case <-time.After(5 * time.Second):
		t.Fatal("service did not start")
	}

	var second strings.Builder
	if code := p.Exec([]string{"run", "-c", path}, new(strings.Builder), &second); code != exitError || second.String() != "tool: run: another instance is already running with config "+path+"\n" {
		t.Fatalf("second instance: exit %d, stderr %q", code, second.String())
	}

	var stdout, stderr strings.Builder
	if code := p.Exec([]string{"reload", "-c", path}, &stdout, &stderr); code != exitOK || stdout.String() != "configuration reloaded\n" {
		t.Fatalf("reload: exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	service.fail.Store(true)
	stderr.Reset()
	if code := p.Exec([]string{"reload", "-c", path}, new(strings.Builder), &stderr); code != exitError || stderr.String() != "tool: reload: config /x: proxy: is required\n" {
		t.Fatalf("failed reload: exit %d, stderr %q", code, stderr.String())
	}
	service.fail.Store(false)

	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for service.reloads.Load() != 3 {
		if time.Now().After(deadline) {
			t.Fatalf("SIGHUP did not reload: %d reloads", service.reloads.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != exitOK {
			t.Fatalf("run exit %d, stderr %q", code, runErr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SIGTERM did not stop the program")
	}
	socket, _ := control.Paths(p.Name, path)
	if _, err := os.Stat(socket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("control socket left after exit: %v", err)
	}

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		" [info] configuration reloaded (reload command)\n",
		" [error] configuration reload failed (reload command): config /x: proxy: is required\n",
		" [info] configuration reloaded (SIGHUP)\n",
		" [info] received SIGTERM; shutting down\n",
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("log lacks %q:\n%s", want, data)
		}
	}
}

func TestRunLogsStopInFile(t *testing.T) {
	dir := shortRuntimeDir(t)
	path := filepath.Join(dir, "config.json")
	for _, tc := range []struct {
		name    string
		file    string
		want    string
		wantErr string
	}{
		{"file", filepath.Join(dir, "main.log"), "[error] stopped: listener failed\n", "tool: run: listener failed\n"},
		{"stderr", "", "", "tool: run: listener failed\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr strings.Builder
			logger, err := logging.Open(logging.Config{Level: slog.LevelInfo, File: tc.file}, &stderr)
			if err != nil {
				t.Fatal(err)
			}
			service := &fakeService{started: make(chan struct{}), logger: logger, stopWith: errors.New("listener failed")}
			var out strings.Builder
			if code := testProgram(service).Exec([]string{"run", "-c", path}, &out, &stderr); code != exitError {
				t.Fatalf("exit %d", code)
			}
			if tc.file == "" {
				if got := stderr.String(); got != tc.wantErr {
					t.Fatalf("stderr = %q, want only %q", got, tc.wantErr)
				}
				return
			}
			if got := stderr.String(); got != tc.wantErr {
				t.Fatalf("stderr = %q, want %q", got, tc.wantErr)
			}
			data, err := os.ReadFile(tc.file)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasSuffix(string(data), tc.want) {
				t.Fatalf("log = %q, want a final line %q", data, tc.want)
			}
		})
	}
}
