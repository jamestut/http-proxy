//go:build !linux && !darwin

package advanced

import (
	"errors"
	"time"
)

const osRetransmitSupported = false

func setRetransmit(uintptr, time.Duration) error {
	return errors.New("retransmit_timeout is not supported on this OS")
}
