package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"http-proxy/internal/listen/listentest"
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

// Both listeners stop reading at pending_buffer, and keep the connection open
// for as long as auth_timeout allows.
func TestPauseAppliesToBothListeners(t *testing.T) {
	e := pauseStart(t, 96)
	for name, address := range map[string]string{"client": e.clients, "agent": e.agents} {
		c := listentest.DialHTTP2(t, address, false)
		if got, want := c.PingsAnswered(t, 10000), listentest.PingsWithin(96<<10); got != want {
			t.Errorf("%s listener: %d PINGs answered, want %d", name, got, want)
		}
	}
}
