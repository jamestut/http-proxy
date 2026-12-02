package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A tunnel that is open at shutdown is closed, and its access log line is
// written before Serve returns.
func TestShutdownWritesTheLineOfAnOpenTunnel(t *testing.T) {
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	accessLog := filepath.Join(dir, "access.log")
	addr := runtimeTestAddress(t)
	runtimeWrite(t, path, logConfig(addr, fmt.Sprintf(`{"access":{"enabled":true,"file":%q}}`, accessLog)))
	s, err := newService(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.log.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()

	target := testEchoServer(t)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(conn)
	if resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"}); err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT response: %v %v", resp, err)
	}
	waitLog(t, accessLog, ` 200 open route=(direct)`)

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return")
	}
	// No waiting: the line is there when Serve returns.
	if got := readLog(t, accessLog); !strings.Contains(got, ` 200 sent=0 received=0 duration=`) {
		t.Errorf("no close line when Serve returned:\n%s", got)
	}
	// The client sees the tunnel end.
	if _, err := br.ReadByte(); err == nil {
		t.Error("the tunnel is still open")
	}
}
