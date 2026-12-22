package proposalcli

import (
	"testing"

	"github.com/CodeFXR/Crolendar/internal/testenv"
)

func TestMain(m *testing.M) {
	testenv.RunIsolatedXDG(m, "proposalcli")
}
