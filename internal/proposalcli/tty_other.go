//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package proposalcli

import "os"

func isTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
