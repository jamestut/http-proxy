// Package listentest helps tests pick ports for listeners opened by package
// listen.
package listentest

import (
	"net"
	"strconv"
	"testing"
)

// HasIPv6 reports whether this machine can listen on the IPv6 loopback
// address.
func HasIPv6() bool {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

// FreePort returns a port that is free on the IPv4 loopback address and, when
// the machine has IPv6, on the IPv6 loopback address too, so that it works
// for any hosts.
func FreePort(t testing.TB) int {
	t.Helper()
	ipv6 := HasIPv6()
	for range 20 {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		if !ipv6 {
			return port
		}
		if ln6, err := net.Listen("tcp6", "[::1]:"+strconv.Itoa(port)); err == nil {
			ln6.Close()
			return port
		}
	}
	t.Fatal("no port is free on both IPv4 and IPv6")
	return 0
}

// FreeAddress returns "127.0.0.1:port" for a port from FreePort.
func FreeAddress(t testing.TB) string {
	t.Helper()
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(FreePort(t)))
}

// FreePorts returns n different ports, each as free as FreePort promises.
func FreePorts(t testing.TB, n int) []int {
	t.Helper()
	var ports []int
	var holders []net.Listener
	defer func() {
		for _, ln := range holders {
			ln.Close()
		}
	}()
	for len(ports) < n {
		port := FreePort(t)
		ln, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			continue
		}
		holders = append(holders, ln)
		ports = append(ports, port)
	}
	return ports
}
