//go:build unix

package core

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// NotifyShutdownContext returns a context cancelled on SIGINT or SIGTERM so
// supervisors and MCP hosts trigger clean child-process cancellation.
func NotifyShutdownContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
}
