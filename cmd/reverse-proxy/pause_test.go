package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// pauseStart serves a reverse proxy that asks its clients for credentials, with
// plain listeners and the given pending_buffer.
func pauseStart(t *testing.T, pending int) *logTestEnv {
	t.Helper()
	e := newLogTestEnv(t)
	e.cert, e.key = "", ""
	e.proxy = map[string]any{"auth": map[string]any{"type": "basic", "credentials": []any{map[string]any{"username": "client", "password": "secret"}}}}
	e.advanced = map[string]any{"listeners": map[string]any{"pending_buffer": pending, "stream_buffer": 64, "connection_buffer": 64}}
	e.write(nil, e.logWithAccess())
	e.serve(e.start())
	return e
}

// The client listener of the reverse proxy takes an upload that follows the
// credentials at once, and answers one without them.
func TestPauseClientListenerUploads(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		n, err := io.Copy(h, r.Body)
		fmt.Fprintf(w, "%d %x %v", n, h.Sum(nil), err)
	}))
	defer origin.Close()
	e := pauseStart(t, 96)
	body := make([]byte, 4<<20)
	_, _ = rand.NewChaCha8([32]byte{3}).Read(body)
	credential := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("client:secret")) + "\r\n"

	for _, accepted := range []bool{true, false} {
		conn := dialClient(t, e.clients)
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		var request bytes.Buffer
		fmt.Fprintf(&request, "POST %s/ HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n", origin.URL)
		if accepted {
			request.WriteString(credential)
		}
		fmt.Fprintf(&request, "\r\n%x\r\n", len(body))
		request.Write(body)
		request.WriteString("\r\n0\r\n\r\n")
		sent := make(chan error, 1)
		go func() {
			_, err := conn.Write(request.Bytes())
			sent <- err
		}()
		if !accepted {
			// The client reads only once it has sent everything.
			if err := <-sent; err != nil {
				t.Errorf("sending the rejected upload: %v", err)
			}
		}
		r := bufio.NewReader(conn)
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Fatalf("accepted %v: %v", accepted, err)
		}
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("accepted %v: %v", accepted, err)
		}
		if accepted {
			want := fmt.Sprintf("%d %x <nil>", len(body), sha256.Sum256(body))
			if resp.StatusCode != http.StatusOK || string(data) != want {
				t.Errorf("status %d, answer %q, want %q", resp.StatusCode, data, want)
			}
			if err := <-sent; err != nil {
				t.Errorf("sending the upload: %v", err)
			}
		} else {
			if resp.StatusCode != http.StatusProxyAuthRequired {
				t.Errorf("status %d", resp.StatusCode)
			}
			if _, err := r.ReadByte(); err != io.EOF {
				t.Errorf("after the reply: %v, want a clean close", err)
			}
		}
		conn.Close()
	}
}

// pending_buffer does not change when the agent listener closes a connection
// that makes no accepted request, which is after 128 KiB.
func TestPauseDoesNotChangeTheAgentListener(t *testing.T) {
	for _, pending := range []int{96, 2097151} {
		t.Run(fmt.Sprintf("pending_buffer=%d", pending), func(t *testing.T) {
			e := pauseStart(t, pending)
			// send sends about size bytes of frames that make no request, and
			// reports whether the connection stays open.
			send := func(size int) bool {
				t.Helper()
				conn := dialClient(t, e.agents)
				_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
					t.Fatal(err)
				}
				framer := http2.NewFramer(conn, conn)
				if err := framer.WriteSettings(); err != nil {
					t.Fatal(err)
				}
				for range size / (8 << 10) {
					if err := framer.WriteRawFrame(0xff, 0, 0, make([]byte, 8<<10)); err != nil {
						var ne net.Error
						if errors.As(err, &ne) && ne.Timeout() {
							t.Fatal("the agent listener stopped reading")
						}
						return false
					}
				}
				return connAlive(conn)
			}
			// More than the smallest pending_buffer, under the limit.
			if !send(112 << 10) {
				t.Error("the agent listener closed a connection under its limit")
			}
			if send(256 << 10) {
				t.Error("the agent listener kept a connection over its limit open")
			}
			const want = "closed: sent more than 128 KiB without an accepted request"
			var logged string
			for range 300 {
				data, _ := os.ReadFile(filepath.Join(e.dir, "access.log"))
				if logged = string(data); strings.Contains(logged, want) {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Errorf("access log = %q, want %q", logged, want)
		})
	}
}
