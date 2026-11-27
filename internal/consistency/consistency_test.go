// Package consistency checks that the programs behave alike on the command line.
package consistency

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const moduleRoot = "../.."

var programs = []struct{ name, source string }{
	{"http-proxy", "./src"},
	{"reverse-proxy", "./cmd/reverse-proxy"},
	{"agent", "./cmd/agent"},
}

type result struct {
	code           int
	stdout, stderr string
}

func TestCommandLine(t *testing.T) {
	trackSources(t)
	binaries := build(t)

	// Keep Unix socket paths short on systems with a small sockaddr_un limit.
	runtimeDir, err := os.MkdirTemp("/tmp", "consistency-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(runtimeDir) })
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)

	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.json")
	unknownKey := filepath.Join(dir, "unknown-key.json")
	if err := os.WriteFile(unknownKey, []byte(`{"bogus": true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		args []string
		code int
	}{
		{"no arguments", nil, 2},
		{"help", []string{"help"}, 0},
		{"-h", []string{"-h"}, 0},
		{"--help", []string{"--help"}, 0},
		{"run help", []string{"run", "-h"}, 0},
		{"reload help", []string{"reload", "--help"}, 0},
		{"version", []string{"version"}, 0},
		{"version with argument", []string{"version", "extra"}, 2},
		{"help with argument", []string{"help", "extra"}, 2},
		{"unknown command", []string{"bogus"}, 2},
		{"run without config", []string{"run"}, 2},
		{"reload without config", []string{"reload"}, 2},
		{"unexpected argument", []string{"run", "-c", missing, "extra"}, 2},
		{"unknown flag", []string{"run", "--bogus"}, 2},
		{"flag without value", []string{"run", "-c"}, 2},
		{"reload without instance", []string{"reload", "-c", missing}, 1},
		{"missing config file", []string{"run", "-c", missing}, 1},
		{"unknown config key", []string{"run", "-c", unknownKey}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want result
			for i, p := range programs {
				got := run(t, binaries[i], tc.args)
				got.stdout = normalize(p.name, got.stdout)
				got.stderr = normalize(p.name, got.stderr)
				if got.code != tc.code {
					t.Errorf("%s %q: exit %d, want %d; stderr %q", p.name, tc.args, got.code, tc.code, got.stderr)
				}
				if i == 0 {
					want = got
					continue
				}
				if got.stdout != want.stdout {
					t.Errorf("%s %q: stdout differs from %s:\n%q\n%q", p.name, tc.args, programs[0].name, got.stdout, want.stdout)
				}
				if got.stderr != want.stderr {
					t.Errorf("%s %q: stderr differs from %s:\n%q\n%q", p.name, tc.args, programs[0].name, got.stderr, want.stderr)
				}
			}
		})
	}
}

// trackSources opens every source file so that go test does not reuse a cached
// result after a program changes. The test only reads them through go build,
// which the test cache cannot see.
func trackSources(t *testing.T) {
	t.Helper()
	err := filepath.WalkDir(moduleRoot, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path != moduleRoot && (strings.HasPrefix(entry.Name(), ".") || entry.Name() == "dist") {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" && entry.Name() != "go.mod" && entry.Name() != "go.sum" {
			return nil
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		return file.Close()
	})
	if err != nil {
		t.Fatal(err)
	}
}

// build compiles every program and returns the binary paths in the same order.
func build(t *testing.T) []string {
	t.Helper()
	dir := t.TempDir()
	var binaries []string
	for _, p := range programs {
		binary := filepath.Join(dir, p.name)
		cmd := exec.Command("go", "build", "-o", binary, p.source)
		cmd.Dir = moduleRoot
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", p.name, err, output)
		}
		binaries = append(binaries, binary)
	}
	return binaries
}

func run(t *testing.T, binary string, args []string) result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var stdout, stderr strings.Builder
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if ctx.Err() != nil || err != nil && !errors.As(err, &exit) {
		t.Fatalf("%s %q: %v", binary, args, errors.Join(err, ctx.Err()))
	}
	return result{cmd.ProcessState.ExitCode(), stdout.String(), stderr.String()}
}

var (
	// The help starts with the program's description, followed by the usage.
	description = regexp.MustCompile(`\A.*\n\nUsage:\n`)
	runSummary  = regexp.MustCompile(`(?m)^(  <program> run -c <path> +).*$`)
)

// normalize replaces the parts of the output that are expected to differ: the
// program name where it identifies the program, its description, and the
// summary of its run command.
func normalize(name, output string) string {
	quoted := regexp.QuoteMeta(name)
	output = regexp.MustCompile(`(?m)^`+quoted+`: `).ReplaceAllString(output, "<program>: ")
	output = regexp.MustCompile(`(?m)^  `+quoted+` `).ReplaceAllString(output, "  <program> ")
	output = strings.ReplaceAll(output, "'"+name+" help'", "'<program> help'")
	output = description.ReplaceAllString(output, "<description>\n\nUsage:\n")
	return runSummary.ReplaceAllString(output, "${1}<summary>")
}
