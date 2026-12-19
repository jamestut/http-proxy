package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func logConfig(addr, log string) string {
	return fmt.Sprintf(`{"listen":%s,"log":%s,"proxy":{}}`, runtimeListen(addr), log)
}

func readLog(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func waitLog(t *testing.T, path, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(readLog(t, path), want) {
		if time.Now().After(deadline) {
			t.Fatalf("%s lacks %q:\n%s", path, want, readLog(t, path))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestLogConfigParsing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	runtimeWrite(t, path, `{"log":{"level":"warn","file":"error.log","access":{"enabled":true,"file":"access.log"}},"proxy":{}}`)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.log.Level.String() != "WARN" || cfg.log.File != filepath.Join(dir, "error.log") || !cfg.log.Access.Enabled || cfg.log.Access.File != filepath.Join(dir, "access.log") {
		t.Errorf("log config = %+v", cfg.log)
	}
	runtimeWrite(t, path, `{"log":{"level":"loud"},"proxy":{}}`)
	if _, err := loadConfig(path); err == nil || err.Error() != "config "+path+`: log.level: must be one of "error", "warn", "info", or "debug"` {
		t.Errorf("error = %v", err)
	}
}

func TestRuntimeLogsToConfiguredFiles(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	mainLog, accessLog := filepath.Join(dir, "main.log"), filepath.Join(dir, "access.log")
	addr := runtimeTestAddress(t)
	runtimeWrite(t, path, logConfig(addr, fmt.Sprintf(`{"file":%q,"access":{"enabled":true,"file":%q}}`, mainLog, accessLog)))
	runtimeStart(t, path)
	waitLog(t, mainLog, " [info] listening on "+addr+" (HTTP)\n")

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	defer client.CloseIdleConnections()
	resp, err := client.Get("http://127.0.0.1:1/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	waitLog(t, accessLog, `"GET http://127.0.0.1:1/ HTTP/1.1" 502 sent=`)
	if got := readLog(t, mainLog); strings.Contains(got, "sent=") || strings.Contains(got, "request failed:") || strings.Contains(got, "[warn]") {
		t.Errorf("main log has access/request failure:\nmain:\n%s\naccess:\n%s", got, readLog(t, accessLog))
	}
	if strings.Contains(readLog(t, accessLog), "[") {
		t.Errorf("access log has main log level:\n%s", readLog(t, accessLog))
	}
}

func TestRuntimeLogReload(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	mainLog, accessLog := filepath.Join(dir, "main.log"), filepath.Join(dir, "access.log")
	addr := runtimeTestAddress(t)
	files := fmt.Sprintf(`"file":%q,"access":{"file":%q`, mainLog, accessLog)
	runtimeWrite(t, path, logConfig(addr, `{"level":"warn",`+files+`}}`))
	r := runtimeStart(t, path)
	if _, err := os.Stat(accessLog); err != nil {
		t.Fatalf("access log not opened while disabled: %v", err)
	}
	r.log.Infof("hidden at warn")

	// The level and the access log can change.
	runtimeWrite(t, path, logConfig(addr, `{"level":"debug",`+files+`,"enabled":true}}`))
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	r.log.Debugf("visible at debug")
	if got := readLog(t, mainLog); strings.Contains(got, "hidden") || !strings.Contains(got, "[debug] visible at debug\n") {
		t.Errorf("main log:\n%s", got)
	}
	if !r.log.AccessEnabled() {
		t.Error("access log not enabled by reload")
	}

	// Moving a log file is rejected, and nothing else in the file applies.
	active := r.current.Load()
	runtimeWrite(t, path, fmt.Sprintf(`{"listen":%s,"log":{"level":"error","file":%q},"proxy":{"auth":{"type":"basic","credentials":[{"username":"newuser","password":"secret"}]}}}`, runtimeListen(addr), filepath.Join(dir, "moved.log")))
	if err := runtimeReload(t, path); err == nil || err.Error() != "config "+path+": log.file: changing the log file requires a restart" {
		t.Fatalf("log.file change: %v", err)
	}
	runtimeWrite(t, path, fmt.Sprintf(`{"listen":%s,"log":{"level":"error","file":%q,"access":{"file":%q}},"proxy":{}}`, runtimeListen(addr), mainLog, filepath.Join(dir, "moved.log")))
	if err := runtimeReload(t, path); err == nil || err.Error() != "config "+path+": log.access.file: changing the access log file requires a restart" {
		t.Fatalf("log.access.file change: %v", err)
	}
	if r.current.Load() != active {
		t.Error("rejected reload replaced configuration")
	}
	r.log.Debugf("still debug")
	if !strings.Contains(readLog(t, mainLog), "still debug") || !r.log.AccessEnabled() {
		t.Error("rejected reload changed the log settings")
	}

	// A reload reopens the files, so rotation works.
	if err := os.Rename(mainLog, mainLog+".1"); err != nil {
		t.Fatal(err)
	}
	runtimeWrite(t, path, logConfig(addr, `{"level":"info",`+files+`}}`))
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	r.log.Infof("after rotation")
	if got := readLog(t, mainLog); !strings.Contains(got, "[info] after rotation\n") || strings.Contains(got, "still debug") {
		t.Errorf("new main log:\n%s", got)
	}
	if got := readLog(t, mainLog+".1"); strings.Contains(got, "after rotation") {
		t.Errorf("rotated log still written:\n%s", got)
	}
}

func TestRuntimeStdlibServerErrorsGoToAccessLog(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	mainLog, accessLog := filepath.Join(dir, "main.log"), filepath.Join(dir, "access.log")
	addr := runtimeTestAddress(t)
	cert, key := runtimeCert(t, dir, "server")
	config := func(level string, accessEnabled bool) string {
		return fmt.Sprintf(`{"listen":%s,"log":{"level":%q,"file":%q,"access":{"enabled":%t,"file":%q}},"proxy":{"tls":[{"cert":%q,"key":%q}]}}`, runtimeListen(addr), level, mainLog, accessEnabled, accessLog, cert, key)
	}
	runtimeWrite(t, path, config("debug", false))
	runtimeStart(t, path)
	handshake := func() {
		t.Helper()
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		// Not a TLS ClientHello.
		io.WriteString(conn, "garbage\r\n\r\n")
		io.Copy(io.Discard, conn)
		conn.Close()
	}
	handshake()
	time.Sleep(100 * time.Millisecond)
	if strings.Contains(readLog(t, mainLog), "TLS handshake error") || readLog(t, accessLog) != "" {
		t.Fatalf("handshake error logged with access disabled:\nmain:\n%s\naccess:\n%s", readLog(t, mainLog), readLog(t, accessLog))
	}
	runtimeWrite(t, path, config("info", true))
	if err := runtimeReload(t, path); err != nil {
		t.Fatal(err)
	}
	handshake()
	waitLog(t, accessLog, `error="TLS handshake error: `)
	if strings.Contains(readLog(t, mainLog), "TLS handshake error") {
		t.Fatalf("handshake error leaked to main log:\n%s", readLog(t, mainLog))
	}
}

// TestReloadWarnsAboutNewCertificate checks that a reload that changes the
// certificate that clients get, by new files or by renewing the files in place,
// warns once, and that a reload that serves the same certificate is silent.
func TestReloadWarnsAboutNewCertificate(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	mainLog, accessLog := filepath.Join(dir, "main.log"), filepath.Join(dir, "access.log")
	addr := runtimeTestAddress(t)
	cert, key := runtimeCert(t, dir, "first")
	otherCert, otherKey := runtimeCert(t, dir, "second")
	config := func(cert, key string) string {
		return fmt.Sprintf(`{"listen":%s,"log":{"file":%q,"access":{"enabled":true,"file":%q}},"proxy":{"tls":[{"cert":%q,"key":%q}]}}`, runtimeListen(addr), mainLog, accessLog, cert, key)
	}
	runtimeWrite(t, path, config(cert, key))
	runtimeStart(t, path)
	const warning = " [warn] proxy.tls changed; the new certificates apply to clients that connect afterwards, and connections already open keep the one they have\n"
	reload := func() {
		t.Helper()
		if err := runtimeReload(t, path); err != nil {
			t.Fatal(err)
		}
	}

	reload()
	if strings.Contains(readLog(t, mainLog), "[warn]") {
		t.Fatalf("a reload with the same certificate warned:\n%s", readLog(t, mainLog))
	}

	runtimeWrite(t, path, config(otherCert, otherKey))
	reload()
	if got := readLog(t, mainLog); strings.Count(got, warning) != 1 || strings.Count(got, "[warn]") != 1 {
		t.Fatalf("new certificate:\n%s", got)
	}
	reload()
	if got := readLog(t, mainLog); strings.Count(got, "[warn]") != 1 {
		t.Fatalf("an unchanged reload warned again:\n%s", got)
	}

	// The same file names with a renewed certificate.
	runtimeCert(t, dir, "second")
	reload()
	if got := readLog(t, mainLog); strings.Count(got, warning) != 2 || strings.Count(got, "[warn]") != 2 || strings.Contains(got, "PRIVATE") {
		t.Fatalf("renewed certificate:\n%s", got)
	}

	// Removing proxy.tls is still rejected, and warns about nothing.
	runtimeWrite(t, path, fmt.Sprintf(`{"listen":%s,"log":{"file":%q},"proxy":{}}`, runtimeListen(addr), mainLog))
	if err := runtimeReload(t, path); err == nil || err.Error() != "config "+path+": proxy.tls: switching the client listener between HTTP and HTTPS requires a restart" {
		t.Errorf("removing proxy.tls: error = %v", err)
	}
	if got := readLog(t, mainLog); strings.Count(got, "[warn]") != 2 {
		t.Errorf("rejected reload warned:\n%s", got)
	}
}
