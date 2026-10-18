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
	return t.validate(blobs, ServerMaxEntries, ServerMaxFiles, ServerMaxFileBytes)
}
