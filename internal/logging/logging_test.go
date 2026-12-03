package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"http-proxy/internal/configfile"
)

const timestamp = `\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}(Z|[+-]\d{2}:\d{2})`

func parse(t *testing.T, body, dir string) (Config, error) {
	t.Helper()
	var raw struct {
		Log *Settings `json:"log"`
	}
	if err := configfile.Decode([]byte(body), "", &raw); err != nil {
		return Config{}, err
	}
	return Parse(raw.Log, filepath.Join(dir, "config.json"))
}

func TestParse(t *testing.T) {
	dir := t.TempDir()
	cfg, err := parse(t, `{}`, dir)
	if err != nil || cfg != (Config{Level: slog.LevelInfo}) {
		t.Fatalf("defaults: %+v, %v", cfg, err)
	}
	cfg, err = parse(t, `{"log": null}`, dir)
	if err != nil || cfg != (Config{Level: slog.LevelInfo}) {
		t.Fatalf("null: %+v, %v", cfg, err)
	}
	cfg, err = parse(t, `{"log": {"level": "debug", "file": "main.log", "access": {"enabled": true, "file": "/var/log/access.log"}}}`, dir)
	want := Config{Level: slog.LevelDebug, File: filepath.Join(dir, "main.log"), Access: AccessConfig{Enabled: true, File: "/var/log/access.log"}}
	if err != nil || cfg != want {
		t.Fatalf("full: %+v, %v; want %+v", cfg, err, want)
	}
	for level, want := range map[string]slog.Level{"error": slog.LevelError, "warn": slog.LevelWarn, "info": slog.LevelInfo, "debug": slog.LevelDebug} {
		if cfg, err := parse(t, `{"log": {"level": "`+level+`"}}`, dir); err != nil || cfg.Level != want {
			t.Errorf("level %q: %v, %v", level, cfg.Level, err)
		}
	}
	cfg, err = parse(t, `{"log": {"access": {}}}`, dir)
	if err != nil || cfg.Access.Enabled || cfg.Access.File != "" {
		t.Errorf("empty access: %+v, %v", cfg, err)
	}
}

func TestParseErrors(t *testing.T) {
	dir := t.TempDir()
	for body, want := range map[string]string{
		`{"log": {"level": "verbose"}}`:         `log.level: must be one of "error", "warn", "info", or "debug"`,
		`{"log": {"level": ""}}`:                `log.level: must be one of "error", "warn", "info", or "debug"`,
		`{"log": {"level": "INFO"}}`:            `log.level: must be one of "error", "warn", "info", or "debug"`,
		`{"log": {"file": ""}}`:                 `log.file: must not be empty`,
		`{"log": {"access": {"file": ""}}}`:     `log.access.file: must not be empty`,
		`{"log": {"level": 3}}`:                 `log.level: must be a string, not a number`,
		`{"log": {"file": true}}`:               `log.file: must be a string, not a boolean`,
		`{"log": {"access": {"enabled": "1"}}}`: `log.access.enabled: must be a boolean, not a string`,
		`{"log": {"access": {"path": "x"}}}`:    `log.access: unknown field "path"`,
		`{"log": {"output": "x"}}`:              `log: unknown field "output"`,
		`{"log": "info"}`:                       `log: must be an object, not a string`,
	} {
		_, err := parse(t, body, dir)
		if err == nil || err.Error() != want {
			t.Errorf("%s: error %v, want %q", body, err, want)
		}
	}
}

// safeBuffer is a stderr that is safe for concurrent use.
type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func open(t *testing.T, cfg Config) (*Logger, *safeBuffer) {
	t.Helper()
	stderr := new(safeBuffer)
	l, err := Open(cfg, stderr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, stderr
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestMainLogFormatAndLevels(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo})
	l.Errorf("failed %d", 1)
	l.Warnf("careful")
	l.Infof("listening on %s (HTTP)", "127.0.0.1:8080")
	l.Debugf("hidden")
	lines := strings.Split(strings.TrimSuffix(stderr.String(), "\n"), "\n")
	want := []string{
		`^` + timestamp + ` \[error\] failed 1$`,
		`^` + timestamp + ` \[warn\] careful$`,
		`^` + timestamp + ` \[info\] listening on 127\.0\.0\.1:8080 \(HTTP\)$`,
	}
	if len(lines) != len(want) {
		t.Fatalf("lines = %q", lines)
	}
	for i, pattern := range want {
		if !regexp.MustCompile(pattern).MatchString(lines[i]) {
			t.Errorf("line %d = %q, want match for %s", i, lines[i], pattern)
		}
	}

	l, stderr = open(t, Config{Level: slog.LevelError})
	l.Warnf("hidden")
	l.Errorf("shown")
	if got := stderr.String(); strings.Contains(got, "hidden") || !strings.Contains(got, "[error] shown") {
		t.Errorf("error level wrote %q", got)
	}
	l, stderr = open(t, Config{Level: slog.LevelDebug})
	l.Debugf("shown")
	if got := stderr.String(); !strings.Contains(got, "[debug] shown") {
		t.Errorf("debug level wrote %q", got)
	}
}

func TestMessagesStayOnOneLine(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo})
	l.Infof("client said %q", "a")
	l.Infof("forged\n2026-01-01T00:00:00.000Z [error] fake\r\x00")
	got := stderr.String()
	if strings.Count(got, "\n") != 2 || !strings.Contains(got, `forged\n2026-01-01T00:00:00.000Z [error] fake\r\x00`) {
		t.Errorf("output = %q", got)
	}
}

func TestErrorLogRoutesConnectionErrorsToAccessLog(t *testing.T) {
	dir := t.TempDir()
	mainFile := filepath.Join(dir, "main.log")
	accessFile := filepath.Join(dir, "access.log")

	// When the access log is disabled, connection errors are discarded.
	l, _ := open(t, Config{Level: slog.LevelDebug, File: mainFile, Access: AccessConfig{Enabled: false, File: accessFile}})
	l.ErrorLog().Printf("http: TLS handshake error from 10.0.0.1:5000: EOF")
	if got := read(t, mainFile); got != "" {
		t.Fatalf("main log wrote %q", got)
	}
	if got := read(t, accessFile); got != "" {
		t.Fatalf("disabled access log wrote %q", got)
	}

	// When enabled, connection errors go to the access log and never the main log.
	l, _ = open(t, Config{Level: slog.LevelInfo, File: mainFile, Access: AccessConfig{Enabled: true, File: accessFile}})
	l.ErrorLog().Printf("http: TLS handshake error from 10.0.0.1:5000: EOF")
	l.ErrorLogFor("(agent)").Printf("http2: server: error reading preface from client 10.0.0.2:6000: EOF")
	if got := read(t, mainFile); got != "" {
		t.Fatalf("main log wrote %q", got)
	}
	lines := strings.Split(strings.TrimSuffix(read(t, accessFile), "\n"), "\n")
	want := []string{
		`^` + timestamp + ` 10\.0\.0\.1:5000 - - - sent=0 received=0 duration=0s route=\(undef\) error="TLS handshake error: EOF"$`,
		`^` + timestamp + ` 10\.0\.0\.2:6000 - - - sent=0 received=0 duration=0s route=\(agent\) error="HTTP/2 preface error: EOF"$`,
	}
	if len(lines) != len(want) {
		t.Fatalf("access lines = %q", lines)
	}
	for i, pattern := range want {
		if !regexp.MustCompile(pattern).MatchString(lines[i]) {
			t.Errorf("line %d = %q, want match for %s", i, lines[i], pattern)
		}
	}
}

// Messages of net/http that are not about the connection of a client, such as
// the report of a handler that misuses the response, are not access events.
func TestErrorLogSendsOtherMessagesToTheMainLogAtDebug(t *testing.T) {
	dir := t.TempDir()
	mainFile := filepath.Join(dir, "main.log")
	accessFile := filepath.Join(dir, "access.log")
	cfg := Config{Level: slog.LevelDebug, File: mainFile, Access: AccessConfig{Enabled: true, File: accessFile}}
	l, _ := open(t, cfg)
	for _, msg := range []string{
		"http: superfluous response.WriteHeader call from example.com/x.handler (x.go:12)",
		"http: response.Write on hijacked connection from example.com/x.handler (x.go:13)",
	} {
		l.ErrorLog().Print(msg)
		l.ErrorLogFor("(agent)").Print(msg)
	}
	if got := read(t, accessFile); got != "" {
		t.Errorf("access log wrote %q", got)
	}
	got := read(t, mainFile)
	if strings.Count(got, "\n") != 2 || strings.Count(got, "[debug] http: superfluous response.WriteHeader call from") != 1 || strings.Count(got, "[debug] http: response.Write on hijacked connection from") != 1 {
		t.Errorf("main log = %q, want each message once at debug", got)
	}

	// Below the debug level they are not written, and the access log stays empty.
	cfg.Level = slog.LevelInfo
	if err := l.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	l.ErrorLog().Print("http: superfluous response.WriteHeader call from example.com/y.handler (y.go:1)")
	if again := read(t, mainFile); again != got {
		t.Errorf("main log changed at info: %q", again)
	}
	if got := read(t, accessFile); got != "" {
		t.Errorf("access log wrote %q", got)
	}
}

func TestMainErrorLogNeverWritesToTheAccessLog(t *testing.T) {
	dir := t.TempDir()
	mainFile := filepath.Join(dir, "main.log")
	accessFile := filepath.Join(dir, "access.log")
	l, _ := open(t, Config{Level: slog.LevelDebug, File: mainFile, Access: AccessConfig{Enabled: true, File: accessFile}})
	e := l.MainErrorLog()
	e.Print("http2: server: error reading preface from client 10.0.0.2:6000: EOF")
	e.Print("http: superfluous response.WriteHeader call from example.com/x.handler (x.go:12)")
	e.Print("http: panic serving 10.0.0.1:1: boom")
	e.Print("http: Accept error: too many open files; retrying in 5ms")
	if got := read(t, accessFile); got != "" {
		t.Errorf("access log wrote %q", got)
	}
	got := read(t, mainFile)
	for _, want := range []string{
		"[debug] http2: server: error reading preface from client 10.0.0.2:6000: EOF\n",
		"[debug] http: superfluous response.WriteHeader call from example.com/x.handler (x.go:12)\n",
		"[error] http: panic serving 10.0.0.1:1: boom\n",
		"[error] http: Accept error: too many open files; retrying in 5ms\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("main log = %q, want it to contain %q", got, want)
		}
	}
}

func TestErrorLogKeepsPanicsAndAcceptFailures(t *testing.T) {
	dir := t.TempDir()
	mainFile := filepath.Join(dir, "main.log")
	accessFile := filepath.Join(dir, "access.log")
	l, _ := open(t, Config{Level: slog.LevelInfo, File: mainFile, Access: AccessConfig{Enabled: true, File: accessFile}})
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic("boom") }))
	ts.Config.ErrorLog = l.ErrorLog()
	ts.Start()
	defer ts.Close()
	if resp, err := http.Get(ts.URL); err == nil {
		resp.Body.Close()
	}
	// A handshake error goes only to the access log.
	l.ErrorLog().Printf("http: TLS handshake error from 10.0.0.1:5000: EOF")
	l.ErrorLog().Printf("http: Accept error: too many open files; retrying in 5ms")
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(read(t, mainFile), "[error] http: Accept error: too many open files; retrying in 5ms\n") {
		if time.Now().After(deadline) {
			t.Fatalf("no accept error line:\n%s", read(t, mainFile))
		}
		time.Sleep(10 * time.Millisecond)
	}
	got := read(t, mainFile)
	if !regexp.MustCompile(timestamp + ` \[error\] http: panic serving 127\.0\.0\.1:\d+: boom\\ngoroutine `).MatchString(got) {
		t.Errorf("no panic line at the error level:\n%s", got)
	}
	if strings.Contains(got, "TLS handshake") || strings.Count(got, "\n") != 2 {
		t.Errorf("unexpected main log output:\n%s", got)
	}
	if acc := read(t, accessFile); !strings.Contains(acc, `error="TLS handshake error: EOF"`) || strings.Count(acc, "\n") != 1 {
		t.Errorf("unexpected access log output:\n%s", acc)
	}
}

func TestRedirectStdlib(t *testing.T) {
	var before bytes.Buffer
	log.SetOutput(&before)
	log.SetFlags(log.Lshortfile)
	defer log.SetOutput(os.Stderr)
	defer log.SetFlags(log.LstdFlags)

	l, stderr := open(t, Config{Level: slog.LevelInfo})
	restore := l.RedirectStdlib()
	log.Printf("http2: Transport failed to get client conn for example.com:443: dial failed")
	log.Printf("http2: panic serving 10.0.0.1:1: boom")
	if got := stderr.String(); strings.Contains(got, "Transport failed") || !regexp.MustCompile(timestamp+` \[error\] http2: panic serving 10\.0\.0\.1:1: boom\n$`).MatchString(got) {
		t.Errorf("info level wrote %q", got)
	}
	if before.Len() != 0 {
		t.Errorf("the previous output was written: %q", before.String())
	}

	l2, stderr2 := open(t, Config{Level: slog.LevelDebug})
	restore2 := l2.RedirectStdlib()
	log.Printf("http2: Transport failed to get client conn for example.com:443: dial failed")
	if got := stderr2.String(); !regexp.MustCompile(`^` + timestamp + ` \[debug\] http2: Transport failed`).MatchString(got) {
		t.Errorf("debug level wrote %q", got)
	}
	restore2()
	restore()
	log.Print("restored")
	if got := before.String(); !strings.HasSuffix(got, "restored\n") || log.Flags() != log.Lshortfile {
		t.Errorf("output not restored: %q, flags %d", got, log.Flags())
	}
}

func TestNilLoggerDiscards(t *testing.T) {
	var l *Logger
	l.Errorf("x")
	l.Warnf("x")
	l.Infof("x")
	l.Debugf("x")
	l.Access(AccessRecord{})
	l.AccessAfterOpen(AccessRecord{})
	if l.AccessOpen(AccessRecord{}) {
		t.Error("a nil logger wrote an open line")
	}
	l.ErrorLog().Print("x")
	l.ErrorLogFor("(agent)").Print("x")
	l.MainErrorLog().Print("x")
	l.RedirectStdlib()()
	if l.AccessEnabled() || l.MainIsFile() || l.Reload(Config{}) != nil || l.Close() != nil {
		t.Fatal("nil logger misbehaves")
	}
}

func TestFilesAndStderrDefault(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{Level: slog.LevelInfo, File: filepath.Join(dir, "main.log"), Access: AccessConfig{Enabled: true, File: filepath.Join(dir, "access.log")}}
	l, stderr := open(t, cfg)
	l.Infof("to file")
	l.Access(AccessRecord{Request: "GET / HTTP/1.1", Status: 200})
	if !strings.Contains(read(t, cfg.File), "[info] to file\n") || !strings.Contains(read(t, cfg.Access.File), `"GET / HTTP/1.1" 200`) || stderr.String() != "" {
		t.Errorf("main %q access %q stderr %q", read(t, cfg.File), read(t, cfg.Access.File), stderr.String())
	}
	if !l.MainIsFile() {
		t.Error("MainIsFile = false")
	}

	// Without files, both logs share stderr.
	l, stderr = open(t, Config{Level: slog.LevelInfo, Access: AccessConfig{Enabled: true}})
	l.Infof("main")
	l.Access(AccessRecord{Request: "GET / HTTP/1.1", Status: 200})
	if got := stderr.String(); !strings.Contains(got, "[info] main\n") || !strings.Contains(got, `"GET / HTTP/1.1" 200`) || l.MainIsFile() {
		t.Errorf("stderr = %q", got)
	}

	// Appends to an existing file.
	l, _ = open(t, cfg)
	l.Infof("second")
	if got := read(t, cfg.File); !strings.Contains(got, "to file") || !strings.Contains(got, "second") {
		t.Errorf("file was not appended to: %q", got)
	}
}

func TestOpenErrors(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.log")
	missing := filepath.Join(dir, "missing", "x.log")
	for _, tc := range []struct {
		cfg  Config
		want string
	}{
		{Config{File: missing}, "log.file: open " + missing + ": "},
		{Config{File: good, Access: AccessConfig{File: missing}}, "log.access.file: open " + missing + ": "},
	} {
		if _, err := Open(tc.cfg, new(safeBuffer)); err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("Open(%+v) error = %v, want prefix %q", tc.cfg, err, tc.want)
		}
	}
}

func TestReloadChangesLevelAndAccess(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{Level: slog.LevelWarn, File: filepath.Join(dir, "main.log"), Access: AccessConfig{File: filepath.Join(dir, "access.log")}}
	l, _ := open(t, cfg)
	l.Infof("before")
	l.Access(AccessRecord{Request: "GET /before HTTP/1.1"})
	if l.AccessEnabled() {
		t.Fatal("access enabled by default")
	}
	// The access file is opened even while disabled.
	if _, err := os.Stat(cfg.Access.File); err != nil {
		t.Fatalf("access file not opened at startup: %v", err)
	}

	cfg.Level = slog.LevelDebug
	cfg.Access.Enabled = true
	if err := l.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	l.Debugf("after")
	l.Access(AccessRecord{Request: "GET /after HTTP/1.1"})
	if got := read(t, cfg.File); strings.Contains(got, "before") || !strings.Contains(got, "[debug] after\n") {
		t.Errorf("main log = %q", got)
	}
	if got := read(t, cfg.Access.File); strings.Contains(got, "/before") || !strings.Contains(got, "/after") {
		t.Errorf("access log = %q", got)
	}

	cfg.Level = slog.LevelError
	cfg.Access.Enabled = false
	if err := l.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	l.Warnf("quiet")
	l.Access(AccessRecord{Request: "GET /off HTTP/1.1"})
	if strings.Contains(read(t, cfg.File), "quiet") || strings.Contains(read(t, cfg.Access.File), "/off") {
		t.Error("reload did not lower the verbosity")
	}
}

func TestReloadRejectsFileChanges(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{Level: slog.LevelInfo, File: filepath.Join(dir, "main.log"), Access: AccessConfig{File: filepath.Join(dir, "access.log")}}
	for _, tc := range []struct {
		name   string
		change func(*Config)
		want   string
	}{
		{"main file", func(c *Config) { c.File = filepath.Join(dir, "other.log") }, "log.file: changing the log file requires a restart"},
		{"main file to stderr", func(c *Config) { c.File = "" }, "log.file: changing the log file requires a restart"},
		{"access file", func(c *Config) { c.Access.File = filepath.Join(dir, "other.log") }, "log.access.file: changing the access log file requires a restart"},
		{"access file to stderr", func(c *Config) { c.Access.File = "" }, "log.access.file: changing the access log file requires a restart"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, _ := open(t, cfg)
			changed := cfg
			changed.Level = slog.LevelDebug
			changed.Access.Enabled = true
			tc.change(&changed)
			if err := l.Reload(changed); err == nil || err.Error() != tc.want {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			// A rejected reload changes nothing.
			l.Debugf("debug")
			if strings.Contains(read(t, cfg.File), "debug") || l.AccessEnabled() {
				t.Error("rejected reload changed the level or the access log")
			}
		})
	}

	// Stderr cannot become a file either.
	l, _ := open(t, Config{Level: slog.LevelInfo})
	if err := l.Reload(Config{Level: slog.LevelInfo, File: cfg.File}); err == nil || !strings.HasPrefix(err.Error(), "log.file: changing") {
		t.Errorf("stderr to file: %v", err)
	}
}

func TestReloadFailureLeavesLoggerUnchanged(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{Level: slog.LevelInfo, File: filepath.Join(dir, "main.log")}
	l, _ := open(t, cfg)
	// Make reopening fail by replacing the file with a directory.
	if err := os.Remove(cfg.File); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cfg.File, 0o755); err != nil {
		t.Fatal(err)
	}
	changed := cfg
	changed.Level = slog.LevelDebug
	err := l.Reload(changed)
	if err == nil || !strings.HasPrefix(err.Error(), "log.file: open "+cfg.File+": ") {
		t.Fatalf("error = %v", err)
	}
	var pathErr *os.PathError
	if !errors.As(err, &pathErr) {
		t.Errorf("error %v does not wrap the open error", err)
	}
	l.Debugf("hidden")
	l.Infof("still logging")
}

func TestReloadReopensFiles(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{Level: slog.LevelInfo, File: filepath.Join(dir, "main.log"), Access: AccessConfig{Enabled: true, File: filepath.Join(dir, "access.log")}}
	l, _ := open(t, cfg)
	l.Infof("one")
	l.Access(AccessRecord{Request: "GET /one HTTP/1.1"})
	// Rotate as logrotate does, by renaming the files.
	for _, name := range []string{cfg.File, cfg.Access.File} {
		if err := os.Rename(name, name+".1"); err != nil {
			t.Fatal(err)
		}
	}
	l.Infof("two")
	if got := read(t, cfg.File+".1"); !strings.Contains(got, "two") {
		t.Fatalf("before reload, writes follow the renamed file: %q", got)
	}
	if err := l.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	l.Infof("three")
	l.Access(AccessRecord{Request: "GET /three HTTP/1.1"})
	if got := read(t, cfg.File); strings.Contains(got, "two") || !strings.Contains(got, "three") {
		t.Errorf("new main log = %q", got)
	}
	if got := read(t, cfg.Access.File); strings.Contains(got, "/one") || !strings.Contains(got, "/three") {
		t.Errorf("new access log = %q", got)
	}
	if got := read(t, cfg.File+".1"); strings.Contains(got, "three") {
		t.Errorf("old main log still written: %q", got)
	}
}

func TestCloseDiscardsLaterMessages(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{Level: slog.LevelInfo, File: filepath.Join(dir, "main.log")}
	l, stderr := open(t, cfg)
	l.Infof("open")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l.Infof("closed")
	if err := l.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	l.Infof("closed again")
	if got := read(t, cfg.File); strings.Contains(got, "closed") || stderr.String() != "" {
		t.Errorf("file %q stderr %q", got, stderr.String())
	}
}

func TestAccessLineFormat(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo, Access: AccessConfig{Enabled: true}})
	l.Access(AccessRecord{
		Client: "127.0.0.1:53422", User: "alice", Request: "CONNECT example.com:443 HTTP/1.1", Status: 200,
		Sent: 5123, Received: 812, Duration: 1234 * time.Millisecond, Route: "office",
	})
	l.Access(AccessRecord{
		Client: "127.0.0.1:53430", User: "alice", Request: "GET http://x.test/ HTTP/1.1", Status: 502,
		Sent: 24, Duration: 30*time.Second + time.Millisecond, Route: "(direct)", Err: errors.New("dial tcp 10.0.0.5:80: i/o timeout"),
	})
	l.Access(AccessRecord{Request: `GET http://x.test/"quoted"` + "\n", Duration: 400 * time.Microsecond})
	l.Access(AccessRecord{
		Client: "127.0.0.1:53431", User: "alice", Request: "GET http://x.test/ HTTP/1.1", Status: 200,
		Route: "direct",
	})
	l.Access(AccessRecord{
		Client: "127.0.0.1:53432", User: "alice", Request: "GET http://x.test/ HTTP/1.1", Status: 200,
		Route: "-",
	})
	l.Access(AccessRecord{
		Client: "127.0.0.1:53433", Duration: 10 * time.Second, Err: errors.New("closed: no accepted request within 10s"),
	})
	lines := strings.Split(strings.TrimSuffix(stderr.String(), "\n"), "\n")
	want := []string{
		`^` + timestamp + ` 127\.0\.0\.1:53422 alice "CONNECT example\.com:443 HTTP/1\.1" 200 sent=5123 received=812 duration=1\.234s route=office$`,
		`^` + timestamp + ` 127\.0\.0\.1:53430 alice "GET http://x\.test/ HTTP/1\.1" 502 sent=24 received=0 duration=30\.001s route=\(direct\) error="dial tcp 10\.0\.0\.5:80: i/o timeout"$`,
		`^` + timestamp + ` - - "GET http://x\.test/\\"quoted\\"\\n" - sent=0 received=0 duration=0s route=\(undef\)$`,
		`^` + timestamp + ` 127\.0\.0\.1:53431 alice "GET http://x\.test/ HTTP/1\.1" 200 sent=0 received=0 duration=0s route=direct$`,
		`^` + timestamp + ` 127\.0\.0\.1:53432 alice "GET http://x\.test/ HTTP/1\.1" 200 sent=0 received=0 duration=0s route=-$`,
		`^` + timestamp + ` 127\.0\.0\.1:53433 - - - sent=0 received=0 duration=10s route=\(undef\) error="closed: no accepted request within 10s"$`,
	}
	if len(lines) != len(want) {
		t.Fatalf("lines = %q", lines)
	}
	for i, pattern := range want {
		if !regexp.MustCompile(pattern).MatchString(lines[i]) {
			t.Errorf("line %d = %q, want match for %s", i, lines[i], pattern)
		}
	}
}

func TestAccessDisabledWritesNothing(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo})
	l.Access(AccessRecord{Request: "GET / HTTP/1.1", Status: 200})
	if stderr.String() != "" {
		t.Errorf("wrote %q", stderr.String())
	}
}

func TestConfigLogWarnings(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
		want string
	}{
		{
			name: "access disabled",
			cfg:  Config{Level: slog.LevelInfo},
			want: "[warn] log.access.enabled is false, so access logs (including request and authentication failures) are not written\n",
		},
		{
			name: "access enabled without file",
			cfg:  Config{Level: slog.LevelInfo, Access: AccessConfig{Enabled: true}},
			want: "[warn] log.access.file is not set, so access logs are written to stderr\n",
		},
		{
			name: "access enabled with file",
			cfg:  Config{Level: slog.LevelInfo, Access: AccessConfig{Enabled: true, File: filepath.Join(t.TempDir(), "access.log")}},
			want: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, stderr := open(t, tc.cfg)
			tc.cfg.LogWarnings(l)
			got := stderr.String()
			if tc.want == "" {
				if got != "" {
					t.Fatalf("wrote %q, want nothing", got)
				}
				return
			}
			if !strings.HasSuffix(got, tc.want) {
				t.Fatalf("wrote %q, want suffix %q", got, tc.want)
			}
		})
	}
}

func TestHandlerAttributes(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo})
	h := l.slog.Handler().WithAttrs([]slog.Attr{slog.String("peer", "a b")}).WithGroup("g")
	slog.New(h).Info("hello", "n", 1, slog.Group("x", "k", ""))
	want := `[info] hello peer="a b" g.n=1 g.x.k=""` + "\n"
	if got := stderr.String(); !strings.HasSuffix(got, want) {
		t.Errorf("wrote %q, want suffix %q", got, want)
	}
}

func TestDocumentedExample(t *testing.T) {
	// The documented example must be accepted.
	var raw struct {
		Log *Settings `json:"log"`
	}
	body := `{"log": {"level": "info", "file": "/var/log/http-proxy/error.log", "access": {"enabled": true, "file": "/var/log/http-proxy/access.log"}}}`
	if err := json.Unmarshal([]byte(body), &raw); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(raw.Log, "/etc/http-proxy.json"); err != nil {
		t.Fatal(err)
	}
}

func TestAccessOpenLine(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo, Access: AccessConfig{Enabled: true}})
	record := AccessRecord{
		Client: "127.0.0.1:53422", User: "alice", Request: "CONNECT example.com:443 HTTP/1.1", Status: 200, Route: "office",
		// None of these are known while the request runs.
		Sent: 5, Received: 6, Duration: time.Second, Err: errors.New("ignored"),
	}
	if !l.AccessOpen(record) {
		t.Fatal("AccessOpen = false with the access log enabled")
	}
	want := regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}(Z|[+-]\d{2}:\d{2}) 127\.0\.0\.1:53422 alice "CONNECT example\.com:443 HTTP/1\.1" 200 open route=office\n$`)
	if !want.MatchString(stderr.String()) {
		t.Errorf("open line = %q", stderr)
	}
	l.AccessOpen(AccessRecord{Request: "GET / HTTP/1.1"})
	if lines := strings.Split(strings.TrimSpace(stderr.String()), "\n"); !strings.HasSuffix(lines[1], ` - - "GET / HTTP/1.1" - open route=(undef)`) {
		t.Errorf("open line without details = %q", lines[1])
	}
}

func TestAccessAfterOpenWritesWhenTheAccessLogWasDisabled(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo, Access: AccessConfig{Enabled: true}})
	if err := l.Reload(Config{Level: slog.LevelInfo}); err != nil {
		t.Fatal(err)
	}
	if l.AccessOpen(AccessRecord{Request: "GET /open HTTP/1.1"}) {
		t.Error("AccessOpen wrote with the access log disabled")
	}
	l.Access(AccessRecord{Request: "GET /plain HTTP/1.1"})
	if stderr.String() != "" {
		t.Fatalf("a disabled access log wrote %q", stderr)
	}
	l.AccessAfterOpen(AccessRecord{Request: "GET /closing HTTP/1.1", Status: 200, Sent: 3})
	if got := stderr.String(); !strings.Contains(got, `"GET /closing HTTP/1.1" 200 sent=3 received=0`) {
		t.Errorf("closing line = %q", got)
	}
}

// target returns a function that builds a request that has the target as it
// was sent, which Go may not have parsed.
func target(method, requestURI string) func() *http.Request {
	return func() *http.Request {
		return &http.Request{Method: method, RequestURI: requestURI, Proto: "HTTP/1.1"}
	}
}

func TestRequestLineNeverHasAPassword(t *testing.T) {
	for _, tc := range []struct {
		name  string
		build func() *http.Request
		want  string
	}{
		{"absolute URL", func() *http.Request {
			return httptest.NewRequest("GET", "http://alice:s3cret@example.com/a?b=1", nil)
		}, `GET http://alice:xxxxx@example.com/a?b=1 HTTP/1.1`},
		{"no password", func() *http.Request {
			return httptest.NewRequest("GET", "http://alice@example.com/a", nil)
		}, `GET http://alice@example.com/a HTTP/1.1`},
		{"path", func() *http.Request { return httptest.NewRequest("GET", "/a?b=1", nil) }, `GET /a?b=1 HTTP/1.1`},
		{"CONNECT authority", func() *http.Request {
			return httptest.NewRequest("CONNECT", "alice:s3cret@example.com:443", nil)
		}, `CONNECT alice:xxxxx@example.com:443 HTTP/1.1`},
		{"CONNECT without password", func() *http.Request {
			return httptest.NewRequest("CONNECT", "alice@example.com:443", nil)
		}, `CONNECT alice@example.com:443 HTTP/1.1`},
		{"CONNECT host and port", func() *http.Request {
			return httptest.NewRequest("CONNECT", "example.com:443", nil)
		}, `CONNECT example.com:443 HTTP/1.1`},
		{"CONNECT with an at sign in the password", func() *http.Request {
			r := httptest.NewRequest("CONNECT", "example.com:443", nil)
			r.RequestURI = "alice:s3@cret@example.com:443/x"
			return r
		}, `CONNECT alice:xxxxx@example.com:443/x HTTP/1.1`},
		// Targets that Go does not parse as a URL with user information, and
		// that are forwarded as a path or rejected, are logged as they were
		// sent, with the password replaced.
		{"network path", target("GET", "//alice:s3cret@example.com/"), `GET //alice:xxxxx@example.com/ HTTP/1.1`},
		{"network path with a query", target("GET", "//alice:s3cret@example.com?x=a:b@c"), `GET //alice:xxxxx@example.com?x=a:b@c HTTP/1.1`},
		{"authority form for a method that is not CONNECT", target("GET", "alice:s3cret@example.com:80"), `GET alice:xxxxx@example.com:80 HTTP/1.1`},
		{"scheme without slashes", target("GET", "http:alice:s3cret@example.com/"), `GET http:xxxxx@example.com/ HTTP/1.1`},
		{"scheme without slashes, no path", target("GET", "http:alice:s3cret@example.com"), `GET http:xxxxx@example.com HTTP/1.1`},
		// Where the password starts is not certain, so more is replaced.
		{"colon in the password", target("GET", "alice:s3cret:part2@example.com:80"), `GET alice:xxxxx@example.com:80 HTTP/1.1`},
		{"colon in the password, second part", target("GET", "alice:p:s3cret@h"), `GET alice:xxxxx@h HTTP/1.1`},
		{"port-like password", target("GET", "alice:s3cret:80@host"), `GET alice:xxxxx@host HTTP/1.1`},
		{"at sign and colon in the password", target("GET", "alice:p@ss:s3cret@h/"), `GET alice:xxxxx@h/ HTTP/1.1`},
		{"scheme and colon in the password", target("GET", "http:alice:pa:s3cret@h/"), `GET http:xxxxx@h/ HTTP/1.1`},
		{"absolute URL with a colon in the password", target("GET", "http://alice:p:s3cret@h/x"), `GET http://alice:xxxxx@h/x HTTP/1.1`},
		{"CONNECT with a colon in the password", target("CONNECT", "alice:p:s3cret@host:443"), `CONNECT alice:xxxxx@host:443 HTTP/1.1`},
		{"CONNECT with a path that has an at sign", target("CONNECT", "/?u=a:b@c"), `CONNECT /?u=a:b@c HTTP/1.1`},
		{"CONNECT with an absolute URL and an at sign in the query", target("CONNECT", "http://example.com/p?u=a:b@h"), `CONNECT http://example.com/p?u=a:b@h HTTP/1.1`},
		{"text of the client is kept", target("GET", "http://@@"), `GET http://@@ HTTP/1.1`},
		{"scheme in capitals is kept", target("GET", "HTTP://alice@h/.."), `GET HTTP://alice@h/.. HTTP/1.1`},
		{"network path without a password", target("GET", "//alice@example.com/"), `GET //alice@example.com/ HTTP/1.1`},
		// A target that does not have the shape of an authority is not changed.
		{"path with an at sign", target("GET", "/users/a@b"), `GET /users/a@b HTTP/1.1`},
		{"path with a colon and an at sign", target("GET", "/users/a:b@c"), `GET /users/a:b@c HTTP/1.1`},
		{"query with a colon and an at sign", target("GET", "/x?user=a:b@c"), `GET /x?user=a:b@c HTTP/1.1`},
		{"query without a path", target("GET", "?user=a:b@c"), `GET ?user=a:b@c HTTP/1.1`},
		{"asterisk", target("OPTIONS", "*"), `OPTIONS * HTTP/1.1`},
		{"host and port", target("GET", "example.com:80"), `GET example.com:80 HTTP/1.1`},
		{"empty", target("GET", ""), `GET  HTTP/1.1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := RequestLine(tc.build())
			if got != tc.want || strings.Contains(got, "s3cret") {
				t.Errorf("RequestLine = %q, want %q", got, tc.want)
			}
		})
	}
}

// Whatever the form of the target, and whatever the password has in it, the
// password is not in the line. The passwords have ":" and "@" in them, which
// make it uncertain where they start and end.
func TestRequestLineNeverHasAPasswordWhateverItHas(t *testing.T) {
	parts := []string{"S3CRET", ":", "@", "S3CRET:", ":S3CRET", "p@S3CRET", "80", "a:b"}
	var passwords []string
	for _, a := range parts {
		passwords = append(passwords, "S3CRET"+a, a+"S3CRET", a+"S3CRET"+a)
		for _, b := range parts {
			passwords = append(passwords, a+"S3CRET"+b)
		}
	}
	targets := []string{"%s@h", "%s@h:80", "%s@h/", "%s@h/x?y=1", "%s@h?y=1", "//%s@h/", "//%s@h", "http://%s@h/x", "https://%s@h:8443", "http:%s@h/", "%s@[::1]:443"}
	n := 0
	for _, method := range []string{"GET", "CONNECT", "POST"} {
		for _, form := range targets {
			for _, password := range passwords {
				userinfo := "alice:" + password
				got := RequestLine(target(method, strings.Replace(form, "%s", userinfo, 1))())
				if strings.Contains(got, "S3CRET") {
					t.Fatalf("%s %s: the line has the password: %q", method, strings.Replace(form, "%s", userinfo, 1), got)
				}
				n++
			}
		}
	}
	if n < 1000 {
		t.Fatalf("only %d targets", n)
	}
}
