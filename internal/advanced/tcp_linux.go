package advanced

import (
	"syscall"
	"time"
)

const osRetransmitSupported = true

// tcpUserTimeout is the TCP_USER_TIMEOUT socket option, in milliseconds.
const tcpUserTimeout = 18

func setRetransmit(fd uintptr, d time.Duration) error {
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeout, int(d.Milliseconds()))
}
