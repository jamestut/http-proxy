package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func TestOnlyTheAgentListenerLimitsPendingReads(t *testing.T) {
	e := newLogTestEnv(t)
	e.cert, e.key = "", ""
	e.write(nil, e.logWithAccess())
	s := e.start()
	e.serve(s)

	// Frames of an unknown type, which an HTTP/2 server ignores, make no
	// request.
	flood := func(address string) (open bool) {
		t.Helper()
		conn := dialClient(t, address)
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
			t.Fatal(err)
		}
		framer := http2.NewFramer(conn, conn)
		if err := framer.WriteSettings(); err != nil {
			t.Fatal(err)
		}
		for range 64 {
			if err := framer.WriteRawFrame(0xff, 0, 0, make([]byte, 16<<10)); err != nil {
				return false
			}
		}
		return connAlive(conn)
	}
	if !flood(e.clients) {
		t.Error("the client listener closed the connection")
	}
	if flood(e.agents) {
		t.Error("the agent listener kept the connection open")
	}
	const want = `route=(agent) error="closed: sent more than 128 KiB without an accepted request"`
	var logged string
	for range 300 {
		data, _ := os.ReadFile(filepath.Join(e.dir, "access.log"))
		if logged = string(data); strings.Contains(logged, want) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("access log = %q, want %q", logged, want)
}
