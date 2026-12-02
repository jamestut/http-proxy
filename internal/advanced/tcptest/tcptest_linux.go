package tcptest

import (
	"syscall"
	"time"
)

func read(fd int) (Options, error) {
	var o Options
	var err error
	var v int
	if v, err = getInt(fd, syscall.SOL_SOCKET, syscall.SO_KEEPALIVE); err != nil {
		return o, err
	}
	o.KeepAlive = v != 0
	if v, err = getInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE); err != nil {
		return o, err
	}
	o.KeepAliveIdle = time.Duration(v) * time.Second
	if v, err = getInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL); err != nil {
		return o, err
	}
	o.KeepAliveInterval = time.Duration(v) * time.Second
	if o.KeepAliveCount, err = getInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT); err != nil {
		return o, err
	}
	// TCP_USER_TIMEOUT, in milliseconds.
	if v, err = getInt(fd, syscall.IPPROTO_TCP, 18); err != nil {
		return o, err
	}
	o.Retransmit = time.Duration(v) * time.Millisecond
	return o, nil
}
