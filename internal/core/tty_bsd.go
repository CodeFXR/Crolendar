//go:build darwin || freebsd || openbsd || netbsd || dragonfly

package core

import (
	"os"

	"golang.org/x/sys/unix"
)

// IsTerminalFile reports whether f is connected to an interactive terminal (TTY).
func IsTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TIOCGETA)
	return err == nil
}
