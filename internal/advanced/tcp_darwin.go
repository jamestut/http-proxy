package advanced

import (
	"syscall"
	"time"
)

const osRetransmitSupported = true

// tcpRxtConnDropTime is the TCP_RXT_CONNDROPTIME socket option, in seconds.
const tcpRxtConnDropTime = 0x80

func setRetransmit(fd uintptr, d time.Duration) error {
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpRxtConnDropTime, int(d/time.Second))
}
