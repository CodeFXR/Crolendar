//go:build !unix

package core

// acquireProposalsFileLock is a no-op on non-Unix platforms (in-process mutex
// still serializes ProposalStore transitions).
func acquireProposalsFileLock(proposalsPath string) (func(), error) {
	return func() {}, nil
}
