//go:build linux || darwin

package tcptest

import "syscall"

func getInt(fd, level, opt int) (int, error) {
	return syscall.GetsockoptInt(fd, level, opt)
}
