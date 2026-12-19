package tui

import (
	"strings"
	"testing"
	"time"
)

func TestAuditW1_WrapAlertTextLinearPerformance(t *testing.T) {
	huge := strings.Repeat("x", 100*1024)
	start := time.Now()
	lines := wrapAlertText(huge, 40)
	elapsed := time.Since(start)
	if len(lines) < 2500 {
		t.Fatalf("expected >=2500 wrapped lines, got %d", len(lines))
	}
	if elapsed > 2*time.Second {
		t.Fatalf("W1 wrapAlertText appears super-linear: took %v for 100 KiB token", elapsed)
	}
}
