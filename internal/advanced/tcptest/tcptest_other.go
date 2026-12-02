//go:build !linux && !darwin

package tcptest

func read(int) (Options, error) { return Options{}, ErrUnsupported }
