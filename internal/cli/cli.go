// Package cli implements the command line, signal handling, and version
// output shared by all programs.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"

	"http-proxy/internal/control"
	"http-proxy/internal/logging"
)

// Set by build.sh with -ldflags "-X".
var (
	version   = "dev"
	buildDate = "unknown"
)

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

// Service is a started program instance.
type Service interface {
	// Serve runs until ctx is cancelled, returning nil, or until the service
	// stops by itself.
	Serve(ctx context.Context) error
	// Reload replaces the configuration from the same file. A failed reload
	// leaves the active configuration unchanged.
	Reload() error
	// Logger returns the log that the service opened from its configuration.
	// Running the service closes it when the program stops.
	Logger() *logging.Logger
}

// Program describes one of the executables.
type Program struct {
	// Name is the executable name, such as "http-proxy".
	Name string
	// Description is shown at the top of the help.
	Description string
	// RunSummary describes the run command, such as "Start the proxy".
	RunSummary string
	// Start loads the configuration file at the absolute configPath and
	// opens the service's listeners.
	Start func(configPath string) (Service, error)
}

// Main runs the program with the process arguments and exits.
func (p Program) Main() {
	os.Exit(p.Exec(os.Args[1:], os.Stdout, os.Stderr))
}

// Exec runs the program with args and returns its exit code.
func (p Program) Exec(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, p.usage())
		return exitUsage
	}
	command, rest := args[0], args[1:]
	switch command {
	case "help", "-h", "--help":
		if len(rest) != 0 {
			return p.usageError(stderr, fmt.Errorf("%s does not accept arguments", command))
		}
		fmt.Fprint(stdout, p.usage())
		return exitOK
	case "version":
		if len(rest) != 0 {
			return p.usageError(stderr, errors.New("version does not accept arguments"))
		}
		fmt.Fprintf(stdout, "version: %s\nbuild date: %s\ngolang: %s\n", version, buildDate, runtime.Version())
		return exitOK
	case "run", "reload":
		path, help, err := parseConfigFlag(command, rest)
		if help {
			fmt.Fprint(stdout, p.usage())
			return exitOK
		}
		if err != nil {
			return p.usageError(stderr, fmt.Errorf("%s: %w", command, err))
		}
		if command == "run" {
			err = p.run(path)
		} else if err = control.SendReload(p.Name, path); err == nil {
			fmt.Fprintln(stdout, "configuration reloaded")
		}
		if err != nil {
			fmt.Fprintf(stderr, "%s: %s: %v\n", p.Name, command, err)
			return exitError
		}
		return exitOK
	default:
		return p.usageError(stderr, fmt.Errorf("unknown command %q", command))
	}
}

func (p Program) usageError(stderr io.Writer, err error) int {
	fmt.Fprintf(stderr, "%s: %v\nRun '%s help' for usage.\n", p.Name, err, p.Name)
	return exitUsage
}

func (p Program) usage() string {
	return fmt.Sprintf(`%[2]s

Usage:
  %[1]s run -c <path>     %[3]s
  %[1]s reload -c <path>  Reload the configuration of the instance started with <path>
  %[1]s version           Show the version, build date, and Go version
  %[1]s help              Show this help

Options:
  -c, --config <path>  JSON configuration file (comments allowed)

Signals:
  SIGHUP               Reload the configuration
  SIGINT, SIGTERM      Stop
`, p.Name, p.Description, p.RunSummary)
}

func parseConfigFlag(command string, args []string) (path string, help bool, err error) {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.Usage = func() {}
	flags.StringVar(&path, "config", "", "")
	flags.StringVar(&path, "c", "", "")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return "", true, nil
		}
		return "", false, err
	}
	if flags.NArg() != 0 {
		return "", false, fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if path == "" {
		return "", false, errors.New("--config is required")
	}
	path, err = filepath.Abs(path)
	return path, false, err
}

func (p Program) run(path string) error {
	instance, err := control.Acquire(p.Name, path)
	if err != nil {
		return err
	}
	defer instance.Close()
	service, err := p.Start(path)
	if err != nil {
		return err
	}
	logger := service.Logger()
	defer logger.Close()
	defer logger.RedirectStdlib()()
	var reloadMu sync.Mutex
	reload := func(source string) error {
		reloadMu.Lock()
		defer reloadMu.Unlock()
		if err := service.Reload(); err != nil {
			logger.Errorf("configuration reload failed (%s): %v", source, err)
			return err
		}
		logger.Infof("configuration reloaded (%s)", source)
		return nil
	}
	go instance.Serve(func() error { return reload("reload command") })

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- service.Serve(ctx) }()
	var serveErr error
loop:
	for {
		select {
		case serveErr = <-done:
			break loop
		case sig := <-signals:
			if sig == syscall.SIGHUP {
				go reload("SIGHUP")
				continue
			}
			logger.Infof("received %s; shutting down", signalName(sig))
			cancel()
			serveErr = <-done
			break loop
		}
	}
	if serveErr != nil && logger.MainIsFile() {
		// Exec prints the error on stderr, which nobody may be reading.
		logger.Errorf("stopped: %v", serveErr)
	}
	return serveErr
}

func signalName(sig os.Signal) string {
	switch sig {
	case syscall.SIGINT:
		return "SIGINT"
	case syscall.SIGTERM:
		return "SIGTERM"
	case syscall.SIGHUP:
		return "SIGHUP"
	default:
		return sig.String()
	}
}
