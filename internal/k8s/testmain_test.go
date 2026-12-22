package k8s

import (
	"testing"

	"github.com/CodeFXR/Crolendar/internal/testenv"
)

func TestMain(m *testing.M) {
	testenv.RunIsolatedXDG(m, "k8s")
}
