package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// Tests of what a client sees of a listener that stops reading a connection at
// advanced.listeners.pending_buffer until a request on it is accepted.

const (
	pauseSmallestBuffers = `{"pending_buffer":96,"stream_buffer":64,"connection_buffer":64,"limit_auth_failures":false}`
	pauseDefaultBuffers  = `{"limit_auth_failures":false}`
)

var pauseCredential = "Basic " + base64.StdEncoding.EncodeToString([]byte("client:secret"))

var pauseProtocolNames = []string{"http1", "http1-tls", "h2c", "h2-tls"}

// pauseProxy starts a proxy that asks for credentials, with the given
// "advanced.listeners" object, and returns its address.
func pauseProxy(t *testing.T, useTLS bool, listeners string) string {
	t.Helper()
	dir := runtimeTestDir(t)
	path := filepath.Join(dir, "config.json")
	address := runtimeTestAddress(t)
	certificate := ""
	if useTLS {
		cert, key := runtimeCert(t, dir, "pause.test")
		certificate = fmt.Sprintf(`"tls":[{"cert":%q,"key":%q}],`, cert, key)
	}
	runtimeWrite(t, path, fmt.Sprintf(`{"listen":%s,"log":{"file":%q},"proxy":{%s"auth":{"type":"basic","credentials":[{"username":"client","password":"secret"}]}},"advanced":{"listeners":%s}}`,
		runtimeListen(address), filepath.Join(dir, "main.log"), certificate, listeners))
	runtimeStart(t, path)
	return address
}

// pauseOrigin answers with the length and hash of the body of a request, and
// the length of its X-Padding header.
func pauseOrigin(t *testing.T) *httptest.Server {
	t.Helper()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		n, err := io.Copy(h, r.Body)
		fmt.Fprintf(w, "%d %x %v %d", n, h.Sum(nil), err, len(r.Header.Get("X-Padding")))
	}))
	t.Cleanup(origin.Close)
	return origin
}

func pauseWant(body []byte, padding int) string {
	return fmt.Sprintf("%d %x <nil> %d", len(body), sha256.Sum256(body), padding)
}

func pauseBody(size int) []byte {
	body := make([]byte, size)
	_, _ = rand.NewChaCha8([32]byte{2}).Read(body)
	return body
}

func pauseDial(t *testing.T, address string, useTLS bool, protocol string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if useTLS {
		conn = tls.Client(conn, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{protocol}}) // Test certificate.
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	return conn
}

// pauseSend sends a request through the proxy to origin. On HTTP/1.1 the
// header and the whole body are one write.
func pauseSend(t *testing.T, protocol, address, origin, credential string, padding int, body []byte) (status int, answer string) {
	t.Helper()
	useTLS := strings.HasSuffix(protocol, "-tls")
	header := http.Header{}
	if credential != "" {
		header.Set("Proxy-Authorization", credential)
	}
	if padding > 0 {
		// Compression would make "~" longer, so it is sent as it is.
		header.Set("X-Padding", strings.Repeat("~", padding))
	}
	if strings.HasPrefix(protocol, "http1") {
		conn := pauseDial(t, address, useTLS, "http/1.1")
		defer conn.Close()
		var request bytes.Buffer
		fmt.Fprintf(&request, "POST %s/ HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n", origin, strings.TrimPrefix(origin, "http://"), len(body))
		// The padding comes first, so that all of it has to arrive before the
		// credentials do.
		for _, name := range []string{"X-Padding", "Proxy-Authorization"} {
			if value := header.Get(name); value != "" {
				fmt.Fprintf(&request, "%s: %s\r\n", name, value)
			}
		}
		request.WriteString("\r\n")
		request.Write(body)
		sent := make(chan error, 1)
		go func() {
			_, err := conn.Write(request.Bytes())
			sent <- err
		}()
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("%s: %v", protocol, err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("%s: %v", protocol, err)
		}
		if err := <-sent; err != nil {
			t.Errorf("%s: sending the request: %v", protocol, err)
		}
		return resp.StatusCode, string(data)
	}
	transport := &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
		return pauseDial(t, address, useTLS, "h2"), nil
	}}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequest(http.MethodPost, origin+"/", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header = header
	resp, err := (&http.Client{Transport: transport, Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("%s: %v", protocol, err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("%s: protocol %s", protocol, resp.Proto)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s: %v", protocol, err)
	}
	return resp.StatusCode, string(data)
}

func TestPauseUploadBehindTheCredentialsArrivesIntact(t *testing.T) {
	for _, protocol := range pauseProtocolNames {
		for name, listeners := range map[string]string{"smallest": pauseSmallestBuffers, "default": pauseDefaultBuffers} {
			t.Run(protocol+"/"+name, func(t *testing.T) {
				origin := pauseOrigin(t)
				address := pauseProxy(t, strings.HasSuffix(protocol, "-tls"), listeners)
				for _, size := range []int{1 << 20, 8 << 20} {
					body := pauseBody(size)
					status, answer := pauseSend(t, protocol, address, origin.URL, pauseCredential, 0, body)
					if status != http.StatusOK || answer != pauseWant(body, 0) {
						t.Errorf("%d bytes: status %d, answer %q", size, status, answer)
					}
				}
			})
		}
	}
}

// The largest headers that the proxy takes still log in with the smallest
// buffers.
func TestPauseLargestHeadersLogIn(t *testing.T) {
	for _, protocol := range pauseProtocolNames {
		t.Run(protocol, func(t *testing.T) {
			origin := pauseOrigin(t)
			address := pauseProxy(t, strings.HasSuffix(protocol, "-tls"), pauseSmallestBuffers)
			// 64 KiB, and on HTTP/1.1 the 4 KiB that net/http adds, less the
			// other fields.
			padding := 68<<10 - 512
			if strings.HasPrefix(protocol, "h2") {
				padding = 64<<10 - 512
			}
			body := pauseBody(1 << 20)
			status, answer := pauseSend(t, protocol, address, origin.URL, pauseCredential, padding, body)
			if status != http.StatusOK || answer != pauseWant(body, padding) {
				t.Errorf("status %d, answer %.200q", status, answer)
			}
		})
	}
}

func TestPauseConnectWithDataBehindTheHeaders(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		t.Run("tls="+strconv.FormatBool(useTLS), func(t *testing.T) {
			echo := testEchoServer(t)
			address := pauseProxy(t, useTLS, pauseSmallestBuffers)
			conn := pauseDial(t, address, useTLS, "http/1.1")
			data := pauseBody(1 << 20)
			sent := make(chan error, 1)
			go func() {
				request := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", echo, echo, pauseCredential)
				_, err := conn.Write(append([]byte(request), data...))
				sent <- err
			}()
			r := bufio.NewReader(conn)
			resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT: %v, %v", resp, err)
			}
			got := make([]byte, len(data))
			if _, err := io.ReadFull(r, got); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("the echo differs: %v", err)
			}
			if err := <-sent; err != nil {
				t.Error(err)
			}
		})
	}
}

func TestPauseRejectedUploadGetsTheLoginReply(t *testing.T) {
	wrong := "Basic " + base64.StdEncoding.EncodeToString([]byte("client:wrong"))
	for _, protocol := range pauseProtocolNames {
		t.Run(protocol, func(t *testing.T) {
			origin := pauseOrigin(t)
			useTLS := strings.HasSuffix(protocol, "-tls")
			address := pauseProxy(t, useTLS, pauseSmallestBuffers)
			for _, credential := range []string{"", wrong} {
				if strings.HasPrefix(protocol, "h2") {
					status, answer := pauseSend(t, protocol, address, origin.URL, credential, 0, pauseBody(8<<20))
					if status != http.StatusProxyAuthRequired {
						t.Errorf("status %d, answer %q", status, answer)
					}
					continue
				}
				// A client that sends all of a chunked upload before it reads.
				conn := pauseDial(t, address, useTLS, "http/1.1")
				var request bytes.Buffer
				fmt.Fprintf(&request, "POST %s/ HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n", origin.URL)
				if credential != "" {
					fmt.Fprintf(&request, "Proxy-Authorization: %s\r\n", credential)
				}
				request.WriteString("\r\n")
				for range 512 {
					request.WriteString("4000\r\n")
					request.Write(make([]byte, 0x4000))
					request.WriteString("\r\n")
				}
				request.WriteString("0\r\n\r\n")
				if _, err := conn.Write(request.Bytes()); err != nil {
					t.Errorf("sending the upload: %v", err)
				}
				r := bufio.NewReader(conn)
				resp, err := http.ReadResponse(r, nil)
				if err != nil {
					t.Fatalf("reading the reply: %v", err)
				}
				if _, err := io.Copy(io.Discard, resp.Body); err != nil || resp.StatusCode != http.StatusProxyAuthRequired {
					t.Errorf("status %d, %v", resp.StatusCode, err)
				}
				if _, err := r.ReadByte(); err != io.EOF {
					t.Errorf("after the reply: %v, want a clean close", err)
				}
				conn.Close()
			}
		})
	}
}
