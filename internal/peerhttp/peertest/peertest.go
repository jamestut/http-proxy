// Package peertest has HTTP/2 peers that misbehave, for tests of the code that
// connects to one: what such a peer puts in its errors must not reach a log.
package peertest

import (
	"bytes"
	"io"
	"net"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Secret is what the peers put in the places where an HTTP/2 error would quote
// them. A test checks that it is in no log. It has a space, so that it is also
// a name that is not valid for a header.
const Secret = "secret bytes"

// Mode is how a peer misbehaves when it gets a request.
type Mode int

const (
	// GoAway answers with a GOAWAY frame that has Secret as its debug data, for
	// the request that it got, and closes the connection.
	GoAway Mode = iota
	// BadHeaderName answers with a header whose name is Secret.
	BadHeaderName
	// BadHeaderValue answers with a header whose value is not valid, for the
	// name Secret with the space left out.
	BadHeaderValue
)

// Modes lists every Mode.
var Modes = []Mode{GoAway, BadHeaderName, BadHeaderValue}

func (m Mode) String() string {
	return [...]string{"goaway", "bad header name", "bad header value"}[m]
}

// Serve is an HTTP/2 server on rw, which answers the first request as mode says
// and then returns. rw is the connection, or the two ends of a stream that
// carries one.
func Serve(rw io.ReadWriter, mode Mode) error {
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(rw, preface); err != nil {
		return err
	}
	fr := http2.NewFramer(rw, rw)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if err := fr.WriteSettings(); err != nil {
		return err
	}
	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				if err := fr.WriteSettingsAck(); err != nil {
					return err
				}
			}
		case *http2.MetaHeadersFrame:
			return answer(fr, f.StreamID, mode)
		}
	}
}

func answer(fr *http2.Framer, stream uint32, mode Mode) error {
	if mode == GoAway {
		return fr.WriteGoAway(stream, http2.ErrCodeEnhanceYourCalm, []byte(Secret))
	}
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	fields := []hpack.HeaderField{{Name: ":status", Value: "200"}}
	switch mode {
	case BadHeaderName:
		fields = append(fields, hpack.HeaderField{Name: Secret, Value: "x"})
	case BadHeaderValue:
		fields = append(fields, hpack.HeaderField{Name: "x-secret", Value: "bad\x00value"})
	}
	for _, field := range fields {
		if err := enc.WriteField(field); err != nil {
			return err
		}
	}
	return fr.WriteHeaders(http2.HeadersFrameParam{StreamID: stream, BlockFragment: block.Bytes(), EndHeaders: true})
}

// Listen starts a server for HTTP/2 without TLS, which treats every connection
// with Serve, and returns its address. It stops when the test ends.
func Listen(t testing.TB, mode Mode) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = Serve(c, mode)
				if mode == GoAway {
					return
				}
				// Keep the connection until the client is done with it, so that
				// what it got is not lost to a reset.
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().String()
}
