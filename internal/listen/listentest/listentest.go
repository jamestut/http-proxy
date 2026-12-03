// Package listentest helps tests pick ports for listeners opened by package
// listen.
package listentest

import (
	"math/rand/v2"
	"net"
	"slices"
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

// The range that FreePort picks from. It is below the ports that the system
// gives to outgoing connections, which are in use at any time and conflict with
// a listener on every address, such as 0.0.0.0, even when the port was free on
// the loopback address a moment before. Linux starts them at 32768, and macOS
// and Windows at 49152.
const (
	firstPort = 12000
	lastPort  = 29999
)

// FreePort returns a port that is free on the loopback addresses and, when the
// machine has IPv6, on the IPv6 loopback address too, and that a listener on
// every address, such as "0.0.0.0" or "[::]", can use. It works for any hosts.
func FreePort(t testing.TB) int {
	t.Helper()
	ipv6 := HasIPv6()
	hosts := []struct{ network, host string }{{"tcp4", "127.0.0.1"}, {"tcp4", "0.0.0.0"}}
	if ipv6 {
		hosts = append(hosts, struct{ network, host string }{"tcp6", "::1"}, struct{ network, host string }{"tcp6", "::"})
	}
	for range 200 {
		port := firstPort + rand.IntN(lastPort-firstPort+1)
		if free(hosts, port) {
			return port
		}
	}
	t.Fatal("no port is free on every address")
	return 0
}

// free reports whether a listener can bind port on every host.
func free(hosts []struct{ network, host string }, port int) bool {
	for _, h := range hosts {
		ln, err := net.Listen(h.network, net.JoinHostPort(h.host, strconv.Itoa(port)))
		if err != nil {
			return false
		}
		ln.Close()
	}
	return true
}

// FreeAddress returns "127.0.0.1:port" for a port from FreePort.
func FreeAddress(t testing.TB) string {
	t.Helper()
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(FreePort(t)))
}

// FreePorts returns n different ports in ascending order, each as free as
// FreePort promises. Tests compare them with the addresses of a group, which
// are sorted.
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
	slices.Sort(ports)
	return ports
}
