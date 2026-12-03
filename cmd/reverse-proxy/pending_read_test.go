package main

import (
	"errors"
	"io"
	"net"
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
	// The client listener stops reading such a connection, so that writing to
	// it may time out, but it keeps it open.
	flood := func(address string) (open bool) {
		t.Helper()
		conn := dialClient(t, address)
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
			t.Fatal(err)
		}
		framer := http2.NewFramer(conn, conn)
		if err := framer.WriteSettings(); err != nil {
			t.Fatal(err)
		}
		for range 64 {
			if err := framer.WriteRawFrame(0xff, 0, 0, make([]byte, 16<<10)); err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break
				}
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
			if n := strings.Count(logged, "without an accepted request"); n != 1 {
				t.Errorf("%d connections closed over a read limit, want the one of the agent listener:\n%s", n, logged)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("access log = %q, want %q", logged, want)
}
