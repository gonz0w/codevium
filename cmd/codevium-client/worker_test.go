// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/wire"
)

type workerReadStub struct {
	t                      *testing.T
	result                 serverclient.WorkerResult
	artifact               serverclient.WorkerArtifact
	resultErr, artifactErr error
	calls                  []string
}

func (s *workerReadStub) WorkerResult(_ context.Context, project, job, digest, profile string) (serverclient.WorkerResult, error) {
	s.t.Helper()
	if project != "project" || job != "job" || digest != "digest" || profile != "profile" || len(s.calls) != 0 {
		s.t.Fatal("result did not use original inputs exactly once")
	}
	s.calls = append(s.calls, "result")
	return s.result, s.resultErr
}

func (s *workerReadStub) WorkerArtifact(_ context.Context, project, request, digest, profile string) (serverclient.WorkerArtifact, error) {
	s.t.Helper()
	if project != "project" || request != "original-artifact-request" || digest != "digest" || profile != "profile" || len(s.calls) != 1 {
		s.t.Fatal("artifact did not use original result request exactly once")
	}
	s.calls = append(s.calls, "artifact")
	return s.artifact, s.artifactErr
}

func originalWorkerReads(t *testing.T) *workerReadStub {
	// SDK cryptographic/record validation has separate transport regressions.
	// These literal observations exercise the CLI's cross-read composition only.
	return &workerReadStub{
		t: t,
		result: serverclient.WorkerResult{
			Observation:       wire.WorkerResult{ArtifactReceipt: "receipt", ArtifactBlob: "blob", ArtifactSHA256: "hash", JobDigest: "digest", ProfileID: "profile", Outcome: "failed"},
			ArtifactRequestID: "original-artifact-request", CurrentIncarnation: "current", HistoricalIncarnation: "result-historical",
		},
		artifact: serverclient.WorkerArtifact{
			Record: wire.WorkerArtifactRecord{ArtifactBlob: "blob", ArtifactSHA256: "hash", JobDigest: "digest", ProfileID: "profile"},
			Bytes:  []byte{0, 255, 42}, ReceiptID: "receipt", CurrentIncarnation: "current", HistoricalIncarnation: "custody-historical",
		},
	}
}

func TestClientCLIWorkerArtifactUsesOriginalResultAndCustody(t *testing.T) {
	s := originalWorkerReads(t)
	var out bytes.Buffer
	if err := retrieveWorkerArtifact(context.Background(), s, "project", "job", "digest", "profile", &out); err != nil || !bytes.Equal(out.Bytes(), s.artifact.Bytes) || len(s.calls) != 2 {
		t.Fatal("original failed observation artifact was not retrieved", err, out.Bytes(), s.calls)
	}
}

func TestClientCLIWorkerArtifactUnresolvedDoesNotRetryOrExposeBytes(t *testing.T) {
	for _, phase := range []string{"result", "artifact"} {
		t.Run(phase, func(t *testing.T) {
			s := originalWorkerReads(t)
			want := serverclient.ErrWorkerResultUnresolved
			calls := 1
			if phase == "result" {
				s.resultErr = want
			} else {
				want = serverclient.ErrArtifactUnresolved
				s.artifactErr = want
				calls = 2
			}
			var out bytes.Buffer
			if err := retrieveWorkerArtifact(context.Background(), s, "project", "job", "digest", "profile", &out); !errors.Is(err, want) || out.Len() != 0 || len(s.calls) != calls {
				t.Fatal("uncertainty exposed bytes or repeated a read", err, s.calls)
			}
		})
	}
}

func TestClientCLIWorkerArtifactRejectsCrossReadMismatchBeforeOutput(t *testing.T) {
	for _, field := range []string{"receipt", "blob", "hash", "job", "profile", "incarnation"} {
		t.Run(field, func(t *testing.T) {
			s := originalWorkerReads(t)
			switch field {
			case "receipt":
				s.artifact.ReceiptID = "other"
			case "blob":
				s.artifact.Record.ArtifactBlob = "other"
			case "hash":
				s.artifact.Record.ArtifactSHA256 = "other"
			case "job":
				s.artifact.Record.JobDigest = "other"
			case "profile":
				s.artifact.Record.ProfileID = "other"
			case "incarnation":
				s.artifact.CurrentIncarnation = "other"
			}
			var out bytes.Buffer
			if err := retrieveWorkerArtifact(context.Background(), s, "project", "job", "digest", "profile", &out); err == nil || out.Len() != 0 || len(s.calls) != 2 {
				t.Fatal("mismatched original result exposed artifact bytes", err, s.calls)
			}
		})
	}
}

type workerOutputStub struct {
	err error
}

func (w workerOutputStub) Write([]byte) (int, error) { return 0, w.err }

func TestClientCLIWorkerArtifactPropagatesOutputFailure(t *testing.T) {
	failed := errors.New("output failed")
	for _, want := range []error{io.ErrShortWrite, failed} {
		s := originalWorkerReads(t)
		writer := workerOutputStub{}
		if want == failed {
			writer.err = failed
		}
		if err := retrieveWorkerArtifact(context.Background(), s, "project", "job", "digest", "profile", writer); !errors.Is(err, want) || len(s.calls) != 2 {
			t.Fatal("output failure lost or caused additional reads", err, s.calls)
		}
	}
}

func TestClientCLIWorkerCommandsUseExplicitParser(t *testing.T) {
	for _, command := range []string{"worker-result", "worker-artifact"} {
		var out, diagnostic bytes.Buffer
		if err := run(context.Background(), []string{command, "--help"}, &out, &diagnostic); err == nil || out.Len() != 0 {
			t.Fatal("help must stop before client setup")
		}
		for _, flag := range []string{"-job ", "-job-digest ", "-profile ", "-project ", "-config "} {
			if !strings.Contains(diagnostic.String(), flag) {
				t.Fatal("missing saved-input option", command, flag)
			}
		}
	}
}
