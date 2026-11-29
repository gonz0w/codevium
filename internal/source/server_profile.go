// SPDX-License-Identifier: BSD-3-Clause
package source

// ServerSourceProfile is the admitted storage/validation profile. It grants no
// execution capability and does not change the local M2 materializer/verifier.
const ServerSourceProfile = "codevium.server-source/v1"

const (
	ServerMaxEntries   = 4096
	ServerMaxFiles     = 1024
	ServerMaxFileBytes = 1 << 20
)

// ValidateServer verifies complete content under the production source bounds.
// Callers must bound manifest and total content allocations before loading blobs.
// Identity, path, mode, symlink and canonical-manifest rules match Validate.
func (t Tree) ValidateServer(blobs map[string][]byte) error {
	return ServerBounds(false).Validate(t, blobs)
}

// Bounds keeps the local development distribution distinct from the server
// qualification profile. Both use the same canonical tree and blob identities.
type Bounds struct {
	Entries, Files, FileBytes, SourceBytes int
}

func ServerBounds(local bool) Bounds {
	if local {
		return Bounds{ServerMaxEntries, 2048, 8 << 20, 64 << 20}
	}
	return Bounds{ServerMaxEntries, ServerMaxFiles, ServerMaxFileBytes, MaxSourceBytes}
}

func (b Bounds) Validate(t Tree, blobs map[string][]byte) error {
	return t.validate(blobs, b.Entries, b.Files, b.FileBytes, b.SourceBytes)
}
