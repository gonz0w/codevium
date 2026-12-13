// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"io"

	"github.com/gonz0w/codevium/internal/serverclient"
)

type workerReader interface {
	WorkerResult(context.Context, string, string, string, string) (serverclient.WorkerResult, error)
	WorkerArtifact(context.Context, string, string, string, string) (serverclient.WorkerArtifact, error)
}

// The SDK validates each read; this joins their original identities before
// exposing bytes. Neither an observation nor a download accepts or runs code.
func retrieveWorkerArtifact(ctx context.Context, client workerReader, project, job, digest, profile string, out io.Writer) error {
	result, err := client.WorkerResult(ctx, project, job, digest, profile)
	if err != nil {
		return err
	}
	artifact, err := client.WorkerArtifact(ctx, project, result.ArtifactRequestID, digest, profile)
	if err != nil {
		return err
	}
	r := result.Observation
	if artifact.ReceiptID != r.ArtifactReceipt || artifact.Record.ArtifactBlob != r.ArtifactBlob || artifact.Record.ArtifactSHA256 != r.ArtifactSHA256 || artifact.Record.JobDigest != r.JobDigest || artifact.Record.ProfileID != r.ProfileID || artifact.CurrentIncarnation != result.CurrentIncarnation {
		return errors.New("artifact differs from original worker result")
	}
	n, err := out.Write(artifact.Bytes)
	if err == nil && n != len(artifact.Bytes) {
		err = io.ErrShortWrite
	}
	return err
}
