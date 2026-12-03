//go:build !unix

package core

import (
	"context"
	"os"
	"os/signal"
)

// NotifyShutdownContext returns a context cancelled on OS interrupt signals.
func NotifyShutdownContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	return signal.NotifyContext(parent, os.Interrupt)
}
