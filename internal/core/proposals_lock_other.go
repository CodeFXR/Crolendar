//go:build !unix

package core

import "context"

// acquireProposalsFileLock is a no-op on non-Unix platforms (in-process mutex
// still serializes ProposalStore transitions).
func acquireProposalsFileLock(proposalsPath string) (func(), error) {
	return acquireProposalsFileLockContext(context.Background(), proposalsPath)
}

func acquireProposalsFileLockContext(ctx context.Context, proposalsPath string) (func(), error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	return func() {}, nil
}
