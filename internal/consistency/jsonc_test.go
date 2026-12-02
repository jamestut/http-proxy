package consistency

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestJSONCStartupErrors checks that every program accepts comments before it
// reports a problem, and that syntax errors name the position in the file as
// written, in the same words.
func TestJSONCStartupErrors(t *testing.T) {
	trackSources(t)
	binaries := build(t)
	dir := t.TempDir()
	for _, tc := range []struct{ name, config, want string }{
		{"syntax error after comments", "// settings\n/* one\ntwo */\n{\n  \"log\" {}\n}\n", "invalid JSON at line 5, column 9: invalid character '{' after object name"},
		{"missing comma", "{\n  \"log\": {} // none\n  \"proxy\": {}\n}\n", "invalid JSON at line 3, column 3: invalid character '\"' after object value (expecting ',' or '}')"},
		{"unclosed block comment", "{\"log\": {}}\n/* never closed\n", "invalid JSON at line 2, column 1: comment is not closed"},
		{"truncated", "{\"log\": {} // cut off\n", "invalid JSON: unexpected end of file"},
		{"bare word", "{\"log\": {\"level\": info}}\n", "invalid JSON at line 1, column 19: invalid literal: info"},
		{"only comments", "// nothing here\n/* or here */\n", "must contain a JSON object"},
		{"unknown key after comments", "{ // c\n\"bogus\": true, /* c */ }", `unknown field "bogus"`},
		{"invalid UTF-8 in a comment", "{} // \xff\n", "contains invalid UTF-8"},
		{"surrogate in a string", `{"log": {"file": "\ud800"}} // fine`, "contains an unpaired Unicode surrogate escape"},
	} {
		path := filepath.Join(dir, "config.jsonc")
		if err := os.WriteFile(path, []byte(tc.config), 0o600); err != nil {
			t.Fatal(err)
		}
		for i, p := range programs {
			got := run(t, binaries[i], []string{"run", "-c", path})
			want := fmt.Sprintf("<program>: run: config %s: %s\n", path, tc.want)
			stderr := normalize(p.name, got.stderr)
			if got.code != 1 || stderr != want {
				t.Errorf("%s, %s: exit %d, stderr %q, want exit 1 and %q", tc.name, p.name, got.code, stderr, want)
			}
			if strings.Contains(got.stderr, "hujson") {
				t.Errorf("%s, %s: stderr names the library: %q", tc.name, p.name, got.stderr)
			}
		}
	}
}

// TestJSONCConfigAndReload runs every program with a configuration that has
// comments and trailing commas, in files with different extensions, and
// reloads it: to another commented configuration, which applies, and to one
// with a syntax error, which is rejected and leaves the running configuration
// in place.
func TestJSONCConfigAndReload(t *testing.T) {
	trackSources(t)
	binaries := build(t)
	runtimeDir, err := os.MkdirTemp("/tmp", "consistency-jsonc-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(runtimeDir) })
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	cert, key := writeCertificate(t, runtimeDir)

	// What each program needs. The addresses are chosen once per program,
	// except where a test deliberately lists another one. The configuration
	// has comments in every place that a comment can be: before, inside, and
	// after the object, and commas after the last member.
	type addresses struct{ listen, agent, moved string }
	configs := map[string]func(a addresses, level string) string{
		"http-proxy": func(a addresses, level string) string {
			return fmt.Sprintf(`// http-proxy
{
  "listen": [{"host": %s, "port": %s},], // where clients connect
  /* the log
     file */
  "log": {"level": %q, "file": "main.log",},
  "proxy": {
    // "tls": {"cert": "server.crt", "key": "server.key"},
    "ip": {"10.0.0.0/8": null,},
  },
}
// the end`, host(a.listen), port(a.listen), level)
		},
		"reverse-proxy": func(a addresses, level string) string {
			return fmt.Sprintf(`// reverse-proxy
{
  "listen": [{"host": %s, "port": %s},], // where clients connect
  "agent_listener": {
    "listen": [{"host": %s, "port": %s}, /* agents */],
    "tls": {"cert": %q, "key": %q,}, // both, or neither
  },
  "log": {"level": %q, "file": "main.log",},
  "proxy": {"ip": {"10.0.0.0/8": null,},},
}
// the end`, host(a.listen), port(a.listen), host(a.agent), port(a.agent), cert, key, level)
		},
		"agent": func(a addresses, level string) string {
			return fmt.Sprintf(`// agent
{
  "agent": {
    "address": "https://%s", // the reverse proxy
    "auth": {"type": "basic", "username": "agent1", "password": "secret",},
  },
  "log": {"level": %q, "file": "main.log",},
  "proxy": {}, /* nothing special */
}
// the end`, a.agent, level)
		},
	}
	extensions := []string{"config.json", "config.jsonc", "config"}
	timestamp := `\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}(Z|[+-]\d{2}:\d{2})`
	first := regexp.MustCompile(`^` + timestamp + ` \[info\] (listening|connecting) `)

	for i, p := range programs {
		dir := filepath.Join(runtimeDir, p.name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, extensions[i])
		mainLog := filepath.Join(dir, "main.log")
		addr := addresses{listen: freeAddress(t), agent: freeAddress(t), moved: freeAddress(t)}
		write := func(text string) {
			t.Helper()
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write(configs[p.name](addr, "info"))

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
		reload := func() result {
			t.Helper()
			return run(t, binaries[i], []string{"reload", "-c", path})
		}

		// A reload to another commented configuration applies.
		write(configs[p.name](addr, "debug"))
		if got := reload(); got.code != 0 || got.stdout != "configuration reloaded\n" {
			t.Errorf("%s: reload: exit %d, stdout %q, stderr %q", p.name, got.code, got.stdout, got.stderr)
		}
		waitFor("[info] configuration reloaded (reload command)\n")

		// A syntax error is rejected, in words that do not name the library,
		// and the program keeps running with what it has.
		bad := configs[p.name](addresses{listen: addr.moved, agent: addr.moved, moved: addr.moved}, "error")
		bad = strings.Replace(bad, `"file": "main.log",`, `"file": "main.log" "after": 1,`, 1) // no comma between members
		write(bad)
		got := reload()
		syntax := regexp.MustCompile(`^<program>: reload: config ` + regexp.QuoteMeta(path) + `: invalid JSON at line \d+, column \d+: .+\n$`)
		if stderr := normalize(p.name, got.stderr); got.code != 1 || !syntax.MatchString(stderr) {
			t.Errorf("%s: reload with a syntax error: exit %d, stderr %q", p.name, got.code, stderr)
		}
		if strings.Contains(got.stderr, "hujson") {
			t.Errorf("%s: stderr names the library: %q", p.name, got.stderr)
		}
		waitFor("[error] configuration reload failed (reload command): config " + path + ": invalid JSON at line ")
		if strings.Contains(readLog(), "hujson") {
			t.Errorf("%s: log names the library:\n%s", p.name, readLog())
		}
		if p.name != "agent" {
			conn, err := net.DialTimeout("tcp", addr.listen, 2*time.Second)
			if err != nil {
				t.Errorf("%s: the listener closed after a rejected reload: %v", p.name, err)
			} else {
				conn.Close()
			}
			if conn, err := net.DialTimeout("tcp", addr.moved, 200*time.Millisecond); err == nil {
				conn.Close()
				t.Errorf("%s: the rejected reload opened %s", p.name, addr.moved)
			}
		}
		select {
		case err := <-exited:
			t.Fatalf("%s exited after a rejected reload: %v", p.name, err)
		default:
		}

		// The next valid configuration still applies.
		write(configs[p.name](addr, "info"))
		if got := reload(); got.code != 0 || got.stdout != "configuration reloaded\n" {
			t.Errorf("%s: reload after the error: exit %d, stdout %q, stderr %q", p.name, got.code, got.stdout, got.stderr)
		}
		if stderr.String() != "" {
			t.Errorf("%s: wrote to stderr although logging to a file: %q", p.name, stderr.String())
		}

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
	}
}

// host and port split a "host:port" address into JSON values.
func host(address string) string {
	h, _, _ := net.SplitHostPort(address)
	return fmt.Sprintf("%q", h)
}

func port(address string) string {
	_, p, _ := net.SplitHostPort(address)
	return p
}
