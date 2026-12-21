//go:build !linux

package guest

import "errors"

// Prepare needs Linux.
func Prepare() error { return errors.New("guest preparation needs Linux") }
