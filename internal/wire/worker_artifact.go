// SPDX-License-Identifier: BSD-3-Clause
package wire

import "github.com/gonz0w/codevium/internal/source"

// WorkerArtifactRecord is custody metadata in the original durable response.
// It confers no execution, acceptance, issuer or current-incarnation authority.
type WorkerArtifactRecord struct {
	ArtifactBlob   string `json:"artifact_blob"`
	ArtifactSHA256 string `json:"artifact_sha256"`
	ByteLength     int64  `json:"byte_length"`
	JobDigest      string `json:"job_digest"`
	ProfileID      string `json:"profile_id"`
}

func (a WorkerArtifactRecord) Valid() bool {
	return a.ByteLength > 0 && a.ByteLength <= 16<<20 && source.ValidID(a.ArtifactBlob, 64) && source.ValidID(a.ArtifactSHA256, 64) && source.ValidID(a.JobDigest, 64) && source.ValidID(a.ProfileID, 64)
}
