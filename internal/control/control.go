// Package control implements the per-user instance lock and the reload
// control socket shared by all programs. An instance is identified by its
// program name and the absolute path of its configuration file.
package control

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	dialTimeout = 5 * time.Second
	// requestTimeout limits one control exchange, including the reload.
	requestTimeout = 10 * time.Second
)

type request struct {
	Action string `json:"action"`
}

type response struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// Dir returns the private per-user directory holding instance locks and
// control sockets.
func Dir() string {
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		return filepath.Join(dir, "http-proxy")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("http-proxy-%d", os.Getuid()))
}

// Paths returns the control socket and lock paths of an instance.
func Paths(program, configPath string) (socket, lock string) {
	sum := sha256.Sum256([]byte(program + ":" + configPath))
	name := hex.EncodeToString(sum[:8])
	dir := Dir()
	return filepath.Join(dir, name+".sock"), filepath.Join(dir, name+".lock")
}

func prepareDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create runtime directory: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("check runtime directory: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !ok || stat.Uid != uint32(os.Getuid()) {
		return fmt.Errorf("runtime directory %s is not a directory owned by the current user", dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("secure runtime directory: %w", err)
	}
	return nil
}

// Instance holds the lock and control socket of a running program.
type Instance struct {
	lock     *os.File
	listener net.Listener
	socket   string
}

// Acquire takes the instance lock for configPath, which must be absolute,
// and listens on the instance's control socket.
func Acquire(program, configPath string) (_ *Instance, err error) {
	socket, lockPath := Paths(program, configPath)
	if err := prepareDir(filepath.Dir(socket)); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open instance lock: %w", err)
	}
	lock := os.NewFile(uintptr(fd), lockPath)
	defer func() {
		if err != nil {
			lock.Close()
		}
	}()
	if err = lock.Chmod(0o600); err != nil {
		return nil, fmt.Errorf("secure instance lock: %w", err)
	}
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("another instance is already running with config %s", configPath)
		}
		return nil, fmt.Errorf("lock instance: %w", err)
	}
	// The instance lock guarantees that no live instance owns this socket.
	if err = os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("remove stale control socket: %w", err)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return nil, fmt.Errorf("listen on control socket: %w", err)
	}
	defer func() {
		if err != nil {
			listener.Close()
		}
	}()
	if err = os.Chmod(socket, 0o600); err != nil {
		return nil, fmt.Errorf("secure control socket: %w", err)
	}
	return &Instance{lock: lock, listener: listener, socket: socket}, nil
}

// Socket returns the path of the control socket.
func (i *Instance) Socket() string { return i.socket }

// Serve answers control requests with reload until the instance is closed.
func (i *Instance) Serve(reload func() error) {
	for {
		conn, err := i.listener.Accept()
		if err != nil {
			return
		}
		go handle(conn, reload)
	}
}

func handle(conn net.Conn, reload func() error) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(requestTimeout))
	var req request
	result := response{OK: true}
	if err := json.NewDecoder(conn).Decode(&req); err != nil {
		result = response{Error: "invalid control request"}
	} else if req.Action != "reload" {
		result = response{Error: fmt.Sprintf("unknown control action %q", req.Action)}
	} else if err := reload(); err != nil {
		result = response{Error: err.Error()}
	}
	_ = json.NewEncoder(conn).Encode(result)
}

// Close removes the control socket and releases the instance lock.
func (i *Instance) Close() error {
	i.listener.Close()
	_ = os.Remove(i.socket)
	return i.lock.Close()
}

// SendReload asks the instance of program started with configPath, which must
// be absolute, to reload its configuration.
func SendReload(program, configPath string) error {
	socket, _ := Paths(program, configPath)
	conn, err := net.DialTimeout("unix", socket, dialTimeout)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
			return fmt.Errorf("no running instance uses config %s", configPath)
		}
		return fmt.Errorf("connect to control socket: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(requestTimeout))
	if err := json.NewEncoder(conn).Encode(request{Action: "reload"}); err != nil {
		return fmt.Errorf("send reload request: %w", err)
	}
	var result response
	if err := json.NewDecoder(conn).Decode(&result); err != nil {
		return fmt.Errorf("read reload result: %w", err)
	}
	if !result.OK {
		return errors.New(result.Error)
	}
	return nil
}
