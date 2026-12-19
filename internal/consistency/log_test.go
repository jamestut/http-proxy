package consistency

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"http-proxy/internal/listen/listentest"
)

// TestLogConfigErrors checks that all programs reject the same invalid log
// settings in the same words.
func TestLogConfigErrors(t *testing.T) {
	trackSources(t)
	binaries := build(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	for _, tc := range []struct{ config, want string }{
		{`{"log": {"level": "loud"}}`, `log.level: must be one of "error", "warn", "info", or "debug"`},
		{`{"log": {"file": ""}}`, `log.file: must not be empty`},
		{`{"log": {"access": {"file": ""}}}`, `log.access.file: must not be empty`},
		{`{"log": {"access": {"enabled": "yes"}}}`, `log.access.enabled: must be a boolean, not a string`},
		{`{"log": {"output": "stderr"}}`, `log: unknown field "output"`},
		{`{"log": []}`, `log: must be an object, not an array`},
	} {
		if err := os.WriteFile(path, []byte(tc.config), 0o600); err != nil {
			t.Fatal(err)
		}
		for i, p := range programs {
			got := run(t, binaries[i], []string{"run", "-c", path})
			want := fmt.Sprintf("<program>: run: config %s: %s\n", path, tc.want)
			if stderr := normalize(p.name, got.stderr); got.code != 1 || stderr != want {
				t.Errorf("%s %s: exit %d, stderr %q, want exit 1 and %q", p.name, tc.config, got.code, stderr, want)
			}
		}
	}
}

// listenObject returns the "listen" list for "host:port" addresses.
func listenObject(t *testing.T, addresses ...string) []any {
	t.Helper()
	list := []any{}
	for _, address := range addresses {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			t.Fatal(err)
		}
		n, err := strconv.Atoi(port)
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, map[string]any{"host": host, "port": n})
	}
	return list
}

func freeAddress(t *testing.T) string {
	t.Helper()
	return listentest.FreeAddress(t)
}

func writeCertificate(t *testing.T, dir string) (cert, key string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, key = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// TestLogFilesAndReload runs every program with log files, and checks the
// format of the log, that a reload can change the verbosity but not the file,
// and that shutdown is logged.
func TestLogFilesAndReload(t *testing.T) {
	trackSources(t)
	binaries := build(t)
	runtimeDir, err := os.MkdirTemp("/tmp", "consistency-log-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(runtimeDir) })
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	cert, key := writeCertificate(t, runtimeDir)

	// What each program needs besides the log object.
	configs := map[string]func(log map[string]any) map[string]any{
		"http-proxy": func(log map[string]any) map[string]any {
			return map[string]any{"listen": listenObject(t, freeAddress(t)), "log": log, "proxy": map[string]any{}}
		},
		"reverse-proxy": func(log map[string]any) map[string]any {
			return map[string]any{"listen": listenObject(t, freeAddress(t)), "log": log, "agent_listener": map[string]any{"listen": listenObject(t, freeAddress(t)), "tls": []any{map[string]any{"cert": cert, "key": key}}}, "proxy": map[string]any{}}
		},
		"agent": func(log map[string]any) map[string]any {
			return map[string]any{"log": log, "agent": map[string]any{"address": "https://" + freeAddress(t), "auth": map[string]any{"type": "basic", "username": "agent1", "password": "secret"}}, "proxy": map[string]any{}}
		},
	}
	timestamp := `\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}(Z|[+-]\d{2}:\d{2})`
	first := regexp.MustCompile(`^` + timestamp + ` \[info\] (listening|connecting) `)

	for i, p := range programs {
		dir := filepath.Join(runtimeDir, p.name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "config.json")
		mainLog, accessLog := filepath.Join(dir, "main.log"), filepath.Join(dir, "access.log")
		logObject := func(level, file string) map[string]any {
			return map[string]any{"level": level, "file": file, "access": map[string]any{"enabled": true, "file": accessLog}}
		}
		// Addresses are chosen once, because a reload cannot change them.
		base := configs[p.name](nil)
		withLog := func(log map[string]any) map[string]any {
			config := map[string]any{}
			for k, v := range base {
				config[k] = v
			}
			config["log"] = log
			return config
		}
		write := func(config map[string]any) {
			t.Helper()
			data, err := json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write(withLog(logObject("info", "main.log")))

		cmd := exec.Command(binaries[i], "run", "-c", path)
		var stderr strings.Builder
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		exited := make(chan error, 1)
		go func() { exited <- cmd.Wait() }()
		t.Cleanup(func() { cmd.Process.Kill() })
		readLog := func() string {
			data, _ := os.ReadFile(mainLog)
			return string(data)
		}
		waitFor := func(want string) {
			t.Helper()
			deadline := time.Now().Add(10 * time.Second)
			for !strings.Contains(readLog(), want) {
				select {
				case err := <-exited:
					t.Fatalf("%s exited: %v\nstderr: %s\nlog: %s", p.name, err, stderr.String(), readLog())
				default:
				}
				if time.Now().After(deadline) {
					t.Fatalf("%s: log lacks %q\nstderr: %s\nlog: %s", p.name, want, stderr.String(), readLog())
				}
				time.Sleep(20 * time.Millisecond)
			}
		}
		waitFor("[info] ")
		if line := strings.SplitN(readLog(), "\n", 2)[0]; !first.MatchString(line) {
			t.Errorf("%s: first log line = %q", p.name, line)
		}
		if stderr.String() != "" {
			t.Errorf("%s: wrote to stderr although logging to a file: %q", p.name, stderr.String())
		}

		// A different log file needs a restart.
		write(withLog(logObject("debug", "moved.log")))
		got := run(t, binaries[i], []string{"reload", "-c", path})
		want := fmt.Sprintf("<program>: reload: config %s: log.file: changing the log file requires a restart\n", path)
		if got.code != 1 || normalize(p.name, got.stderr) != want {
			t.Errorf("%s: moving the log file: exit %d, stderr %q, want exit 1 and %q", p.name, got.code, normalize(p.name, got.stderr), want)
		}
		waitFor(fmt.Sprintf("[error] configuration reload failed (reload command): config %s: log.file: changing the log file requires a restart\n", path))

		// The level can change.
		write(withLog(logObject("debug", "main.log")))
		got = run(t, binaries[i], []string{"reload", "-c", path})
		if got.code != 0 || got.stdout != "configuration reloaded\n" {
			t.Errorf("%s: reload: exit %d, stdout %q, stderr %q", p.name, got.code, got.stdout, got.stderr)
		}
		waitFor("[info] configuration reloaded (reload command)\n")
		if _, err := os.Stat(filepath.Join(dir, "moved.log")); err == nil {
			t.Errorf("%s: a rejected reload created the new log file", p.name)
		}

		// Disabling access logging logs a warning on reload.
		write(withLog(map[string]any{"level": "debug", "file": "main.log", "access": map[string]any{"enabled": false, "file": accessLog}}))
		got = run(t, binaries[i], []string{"reload", "-c", path})
		if got.code != 0 || got.stdout != "configuration reloaded\n" {
			t.Errorf("%s: reload disable access: exit %d, stdout %q, stderr %q", p.name, got.code, got.stdout, got.stderr)
		}
		waitFor("[warn] log.access.enabled is false, so access logs (including request and authentication failures) are not written\n")

		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-exited:
			if err != nil {
				t.Errorf("%s: exit after SIGTERM: %v\nstderr: %s", p.name, err, stderr.String())
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s did not stop", p.name)
		}
		waitFor("[info] received SIGTERM; shutting down\n")
		if _, err := os.Stat(accessLog); err != nil {
			t.Errorf("%s: access log not created: %v", p.name, err)
		}
	}
}
