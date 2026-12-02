package control

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func shortRuntimeDir(t *testing.T) string {
	t.Helper()
	// Keep Unix socket paths short on systems with a small sockaddr_un limit.
	dir, err := os.MkdirTemp("/tmp", "control-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	t.Setenv("XDG_RUNTIME_DIR", dir)
	return dir
}

func withReadTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	prev := readTimeout
	readTimeout = d
	t.Cleanup(func() { readTimeout = prev })
}

func TestSendReloadWaitsForSlowReload(t *testing.T) {
	dir := shortRuntimeDir(t)
	withReadTimeout(t, 50*time.Millisecond)

	cfg := filepath.Join(dir, "config.json")
	inst, err := Acquire("test-prog", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	var reloadErr error
	go inst.Serve(func() error {
		time.Sleep(150 * time.Millisecond)
		return reloadErr
	})

	if err := SendReload("test-prog", cfg); err != nil {
		t.Fatalf("slow reload failed: %v", err)
	}

	reloadErr = errors.New("config invalid")
	if err := SendReload("test-prog", cfg); err == nil || err.Error() != "config invalid" {
		t.Fatalf("slow failed reload = %v, want %q", err, "config invalid")
	}
}

func TestIdleClientTimesOutReadingRequest(t *testing.T) {
	dir := shortRuntimeDir(t)
	withReadTimeout(t, 50*time.Millisecond)

	cfg := filepath.Join(dir, "config.json")
	inst, err := Acquire("test-prog", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	go inst.Serve(func() error {
		t.Error("reload should not be called for an idle client")
		return nil
	})

	conn, err := net.DialTimeout("unix", inst.Socket(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var res response
	if err := json.NewDecoder(conn).Decode(&res); err != nil {
		t.Fatalf("read error response: %v", err)
	}
	if res.OK || res.Error != "invalid control request" {
		t.Fatalf("got response %+v, want invalid control request", res)
	}
}

func TestSendReloadNoRunningInstance(t *testing.T) {
	dir := shortRuntimeDir(t)
	cfg := filepath.Join(dir, "missing.json")
	want := "no running instance uses config " + cfg
	if err := SendReload("test-prog", cfg); err == nil || err.Error() != want {
		t.Fatalf("SendReload = %v, want %q", err, want)
	}
}
