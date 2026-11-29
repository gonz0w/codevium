// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"encoding/json"
	"io"

	"github.com/gonz0w/codevium/internal/serverclient"
)

type revisionReader interface {
	FetchRevision(context.Context, string, []byte, string) (serverclient.RevisionFetchResult, error)
}

func retrieveRevision(ctx context.Context, client revisionReader, project string, body []byte, directory string, out io.Writer) error {
	result, err := client.FetchRevision(ctx, project, body, directory)
	if err != nil {
		return err
	}
	// An acknowledgment write failure never removes source or repeats retrieval.
	return json.NewEncoder(out).Encode(result)
}
