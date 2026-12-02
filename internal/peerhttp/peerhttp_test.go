package peerhttp

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestStatus(t *testing.T) {
	for code, want := range map[int]string{200: "200 OK", 401: "401 Unauthorized", 407: "407 Proxy Authentication Required", 299: "299", 999: "999"} {
		if got := Status(code); got != want {
			t.Errorf("Status(%d) = %q, want %q", code, got, want)
		}
	}
}

func TestReadConnectResponseKeepsTheTunnelData(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	tunnel := bytes.Repeat([]byte("tunnel data "), 20000)
	go func() {
		defer server.Close()
		io.WriteString(server, "HTTP/1.1 200 Connection Established\r\nX-A: b\r\n\r\n")
		server.Write(tunnel)
	}()
	req := &http.Request{Method: http.MethodConnect}
	resp, reader, err := ReadConnectResponse(client, req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("response %v, error %v", resp, err)
	}
	got, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(got, tunnel) {
		t.Errorf("read %d of %d bytes of tunnel data: %v", len(got), len(tunnel), err)
	}
}

func TestReadConnectResponseRefusesLargeHeaders(t *testing.T) {
	for name, reply := range map[string]string{
		"header":      "HTTP/1.1 200 OK\r\nX: " + strings.Repeat("a", MaxHeaderBytes) + "\r\n\r\n",
		"status line": "HTTP/1.1 200 " + strings.Repeat("a", MaxHeaderBytes),
	} {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			io.WriteString(server, reply)
		}()
		if _, _, err := ReadConnectResponse(client, &http.Request{Method: http.MethodConnect}); !errors.Is(err, ErrHeadersTooLarge) {
			t.Errorf("%s: error = %v", name, err)
		}
		client.Close()
	}
}

func TestReadConnectResponseHeaderLimitIsExact(t *testing.T) {
	// A reply whose status line and headers are exactly the limit, or one
	// byte more, followed at once by tunnel data in the same write.
	pad := func(total int) string {
		const head = "HTTP/1.1 200 OK\r\nX: "
		const tail = "\r\n\r\n"
		return head + strings.Repeat("a", total-len(head)-len(tail)) + tail
	}
	for _, tc := range []struct {
		size int
		fits bool
	}{{MaxHeaderBytes - 1, true}, {MaxHeaderBytes, true}, {MaxHeaderBytes + 1, false}} {
		client, server := net.Pipe()
		headers := pad(tc.size)
		go func() {
			defer server.Close()
			io.WriteString(server, headers+"tunnel bytes right behind")
		}()
		resp, reader, err := ReadConnectResponse(client, &http.Request{Method: http.MethodConnect})
		switch {
		case tc.fits && err != nil:
			t.Errorf("%d bytes of headers: %v", tc.size, err)
		case tc.fits:
			if rest, _ := io.ReadAll(reader); string(rest) != "tunnel bytes right behind" {
				t.Errorf("%d bytes of headers: tunnel data = %q", tc.size, rest)
			}
			_ = resp
		case !errors.Is(err, ErrHeadersTooLarge):
			t.Errorf("%d bytes of headers: error = %v", tc.size, err)
		}
		client.Close()
	}
}

func TestReadConnectResponseHidesWhatThePeerSent(t *testing.T) {
	for name, reply := range map[string]string{
		"not http":      "SSH-2.0-OpenSSH_9.6 " + strings.Repeat("x", 500) + "\r\n",
		"status code":   "HTTP/1.1 4x1 " + strings.Repeat("y", 500) + "\r\n\r\n",
		"version":       "HTTP/x.y 200 OK\r\n\r\n",
		"mime header":   "HTTP/1.1 200 OK\r\nbad header " + strings.Repeat("z", 500) + "\r\n\r\n",
		"empty status":  "HTTP/1.1\r\n\r\n",
		"bare newlines": "\n\n\n\n",
	} {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			io.WriteString(server, reply)
		}()
		_, _, err := ReadConnectResponse(client, &http.Request{Method: http.MethodConnect})
		if err != ErrMalformedResponse || err.Error() != "malformed HTTP response" {
			t.Errorf("%s: error = %v", name, err)
		}
		client.Close()
	}
	// Failures of the connection keep their own errors.
	client, server := net.Pipe()
	server.Close()
	if _, _, err := ReadConnectResponse(client, &http.Request{Method: http.MethodConnect}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("closed connection: error = %v", err)
	}
	client, server = net.Pipe()
	go func() { io.WriteString(server, "HTTP/1.1 200 OK\r\nX: "); server.Close() }()
	if _, _, err := ReadConnectResponse(client, &http.Request{Method: http.MethodConnect}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("cut reply: error = %v", err)
	}
	client, server = net.Pipe()
	defer client.Close()
	defer server.Close()
	client.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, _, err := ReadConnectResponse(client, &http.Request{Method: http.MethodConnect}); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("timeout: error = %v", err)
	}
}
