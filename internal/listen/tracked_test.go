package listen

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
)

func TestTrackedConnKeepsFastPathsAndCloseWrite(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl := newTrackedListener(ln)
	defer tl.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := tl.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		accepted <- conn
	}()
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-accepted
	defer server.Close()

	if _, ok := server.(io.ReaderFrom); !ok {
		t.Error("accepted connection hides ReadFrom")
	}
	if _, ok := server.(io.WriterTo); !ok {
		t.Error("accepted connection hides WriteTo")
	}
	cw, ok := server.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("accepted connection hides CloseWrite")
	}

	// io.Copy into and out of the connection goes through ReadFrom and WriteTo.
	// The source hides strings.Reader's WriteTo, which io.Copy would otherwise
	// prefer over the connection's ReadFrom.
	payload := strings.Repeat("tunnel data ", 1000)
	if n, err := io.Copy(server, struct{ io.Reader }{strings.NewReader(payload)}); err != nil || n != int64(len(payload)) {
		t.Fatalf("copy into the connection: %d, %v", n, err)
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if _, err := io.Copy(&got, client); err != nil || got.String() != payload {
		t.Fatalf("client received %d bytes, %v", got.Len(), err)
	}
	if _, err := io.WriteString(client, payload); err != nil {
		t.Fatal(err)
	}
	client.(*net.TCPConn).CloseWrite()
	got.Reset()
	if n, err := io.Copy(&got, server); err != nil || n != int64(len(payload)) || got.String() != payload {
		t.Fatalf("copy out of the connection: %d, %v", n, err)
	}
}
