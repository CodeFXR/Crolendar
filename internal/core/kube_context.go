package core

import (
	"errors"
	"fmt"
)

const (
	// K8sSourcePrefix identifies Kubernetes cluster sources ("k8s:<context>").
	K8sSourcePrefix  = "k8s:"
	k8sSourcePrefix  = K8sSourcePrefix
	maxK8sContextLen = 200 // leaves "k8s:" prefix well inside MaxJobKeyBytes (256)
)

// KubeProviderFactory constructs an optional read-only Kubernetes JobProvider
// for workstation binaries (full `crolendar` and `crolendar mcp`). Keeping this
// behind a factory lets `internal/core` and `cmd/crolendar-core` remain strictly
// host-local with zero Kubernetes/client-go dependencies.
type KubeProviderFactory func(kubeconfigPath, requestedContext string) (JobProvider, error)

// ValidateKubeContext validates a kubeconfig context name for safe storage,
// JobKey namespacing (k8s:<context>), and display. Context names are never
// passed to a shell; printable non-whitespace ASCII (including ARN slashes/colons)
// up to 200 bytes is accepted.
func ValidateKubeContext(name string) error {
	if name == "" {
		return errors.New("kube context must not be empty")
	}
	if len(name) > maxK8sContextLen {
		return fmt.Errorf("kube context exceeds %d-byte limit", maxK8sContextLen)
	}
	if name == "." || name == ".." {
		return fmt.Errorf("invalid kube context %q", SanitizeText(name))
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 0x21 || c > 0x7E {
			return fmt.Errorf("invalid character in kube context %q", SanitizeText(name))
		}
	}
	return nil
}
