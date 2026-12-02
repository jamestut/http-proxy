package main

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A tunnel that is open on the client listener at shutdown is closed, and its
// access log line is written before Serve returns.
func TestShutdownWritesTheLineOfAnOpenClientTunnel(t *testing.T) {
	e := newLogTestEnv(t)
	accessLog := filepath.Join(e.dir, "access.log")
	e.write(nil, map[string]any{"file": e.mainLog, "access": map[string]any{"enabled": true, "file": accessLog}})
	s, err := newService(e.path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.log.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()

	target := testEchoServer(t)
	conn := dialClient(t, e.clients)
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(conn)
	if resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"}); err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT response: %v %v", resp, err)
	}
	read := func() string {
		data, _ := os.ReadFile(accessLog)
		return string(data)
	}
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(read(), " 200 open route=(direct)"); {
		if time.Now().After(deadline) {
			t.Fatalf("no open line:\n%s", read())
		}
		time.Sleep(10 * time.Millisecond)
	}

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
	if got := read(); !strings.Contains(got, ` 200 sent=0 received=0 duration=`) {
		t.Errorf("no close line when Serve returned:\n%s", got)
	}
}
