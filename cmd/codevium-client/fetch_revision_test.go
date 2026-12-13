// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/serverclient"
)

type revisionReadStub struct {
	t           *testing.T
	project     string
	body        []byte
	output      string
	calls       int
	err         error
	materialize bool
}

func (s *revisionReadStub) FetchRevision(_ context.Context, project string, body []byte, output string) (serverclient.RevisionFetchResult, error) {
	s.t.Helper()
	s.calls++
	if s.calls != 1 || project != s.project || !bytes.Equal(body, s.body) || output != s.output {
		s.t.Fatal("CLI changed original saved selection or retried")
	}
	if s.err != nil {
		return serverclient.RevisionFetchResult{}, s.err
	}
	if s.materialize {
		if err := os.Mkdir(output, 0700); err != nil {
			s.t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(output, "saved.txt"), []byte("verified inert source"), 0644); err != nil {
			s.t.Fatal(err)
		}
	}
	return serverclient.RevisionFetchResult{OutputDirectory: output, RevisionID: strings.Repeat("a", 64), TreeID: strings.Repeat("b", 64), CurrentIncarnation: strings.Repeat("9", 64)}, nil
}
func TestClientCLIFetchRevisionUsesOriginalSavedInputsOnce(t *testing.T) {
	out := filepath.Join(t.TempDir(), "retrieved")
	s := &revisionReadStub{t: t, project: "original-project", body: []byte("saved canonical inspection"), output: out, materialize: true}
	var ack bytes.Buffer
	if err := retrieveRevision(context.Background(), s, s.project, s.body, out, &ack); err != nil || s.calls != 1 || !strings.Contains(ack.String(), `"output_directory":`) {
		t.Fatal("missing retrieval acknowledgment", s.calls, ack.String(), err)
	}
	if body, err := os.ReadFile(filepath.Join(out, "saved.txt")); err != nil || string(body) != "verified inert source" {
		t.Fatal("SDK materialization unavailable", err)
	}
}
func TestClientCLIFetchRevisionUncertaintyAndAckFailureNeverRetry(t *testing.T) {
	for _, kind := range []string{"read-error", "ack-error"} {
		t.Run(kind, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "retrieved")
			s := &revisionReadStub{t: t, project: "original-project", body: []byte("saved canonical inspection"), output: out, materialize: true}
			var writer io.Writer = io.Discard
			if kind == "read-error" {
				s.err = errors.New("unresolved read")
			} else {
				writer = workflowFailingWriter{}
			}
			if err := retrieveRevision(context.Background(), s, s.project, s.body, out, writer); err == nil || s.calls != 1 {
				t.Fatal("retried retrieval or hid error", s.calls, err)
			}
			if kind == "read-error" {
				if _, err := os.Lstat(out); !os.IsNotExist(err) {
					t.Fatal("failed SDK read exposed output", err)
				}
			} else {
				if body, err := os.ReadFile(filepath.Join(out, "saved.txt")); err != nil || string(body) != "verified inert source" {
					t.Fatal("ack failure deleted output", err)
				}
			}
		})
	}
}
func TestClientCLIFetchRevisionRequiresExplicitParserAndPrivateInput(t *testing.T) {
	for _, args := range [][]string{
		{"fetch-revision"},
		{"fetch-revision", "--config", "/missing", "--project", strings.Repeat("a", 32), "--out", "/missing/new"},
		{"fetch-revision", "--config", "/missing", "--command-file", "/missing", "--out", "/missing/new"},
		{"fetch-revision", "--config", "/missing", "--unknown", "value"},
		{"fetch-revision", "--config", "/missing", "--out", "/missing/new", "extra"},
	} {
		var out, diagnostic bytes.Buffer
		if err := run(context.Background(), args, &out, &diagnostic); err == nil || out.Len() != 0 {
			t.Fatal("invalid retrieval invocation accepted", args, err)
		}
	}
	var out, diagnostic bytes.Buffer
	if err := run(context.Background(), []string{"fetch-revision", "--help"}, &out, &diagnostic); err == nil || !strings.Contains(diagnostic.String(), "-command-file ") || !strings.Contains(diagnostic.String(), "-out ") || !strings.Contains(diagnostic.String(), "-project ") {
		t.Fatal("retrieval parser omitted explicit selection", diagnostic.String(), err)
	}
}
