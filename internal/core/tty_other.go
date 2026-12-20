//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package core

import "os"

// IsTerminalFile reports whether f is connected to an interactive terminal (TTY).
func IsTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
