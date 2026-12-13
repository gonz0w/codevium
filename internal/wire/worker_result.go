// SPDX-License-Identifier: BSD-3-Clause
package wire

import (
	"errors"
	"github.com/gonz0w/codevium/internal/source"
)

const WorkerResultSchema = "codevium.worker-result/v1"
const WorkerOracleIDText = "codevium.go-service-http-oracle/v1\nGET /healthz => 200 healthy\\n; transport readiness <=10 attempts, 100ms spacing, original test deadline\nGET /missing => 404\nPOST /healthz => 405; no retry\n"

type WorkerResult struct {
	ArtifactBlob    string `json:"artifact_blob"`
	ArtifactReceipt string `json:"artifact_receipt"`
	ArtifactSHA256  string `json:"artifact_sha256"`
	BuildRetirement string `json:"build_retirement"`
	JobDigest       string `json:"job_digest"`
	JobID           string `json:"job_id"`
	OracleID        string `json:"oracle_id"`
	Outcome         string `json:"outcome"`
	ProfileID       string `json:"profile_id"`
	Schema          string `json:"schema"`
	TestRetirement  string `json:"test_retirement"`
}

// ResultRecord is the original read receipt, including the persisted artifact
// request key needed to recover its independently verified custody/bytes.
type WorkerResultRecord struct {
	ArtifactRequestID string       `json:"artifact_request_id"`
	Result            WorkerResult `json:"result"`
}

// CheckFinal validates an unsigned completed observation, never governing
// acceptance. Partial/unknown state remains private retained allocation debt.
func (r WorkerResult) CheckFinal() error {
	if r.Schema != WorkerResultSchema || !source.ValidID(r.JobID, 32) || (r.Outcome != "passed" && r.Outcome != "failed") || r.OracleID != source.ID("oracle", []byte(WorkerOracleIDText)) {
		return errors.New("incomplete worker observation")
	}
	for _, id := range []string{r.JobDigest, r.ProfileID, r.ArtifactBlob, r.ArtifactSHA256, r.ArtifactReceipt, r.BuildRetirement, r.TestRetirement} {
		if !source.ValidID(id, 64) {
			return errors.New("invalid worker observation identity")
		}
	}
	return nil
}
