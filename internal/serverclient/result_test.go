// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

func TestClientWorkerResultRecoversOriginalObservationWithoutMutation(t *testing.T) {
	for _, bad := range []string{"", "unknown", "job", "profile", "retirement", "outcome", "artifact-request"} {
		t.Run("case-"+bad, func(t *testing.T) {
			project, key, digest, profile := strings.Repeat("1", 32), strings.Repeat("2", 32), strings.Repeat("3", 64), strings.Repeat("4", 64)
			r := wire.WorkerResult{Schema: wire.WorkerResultSchema, JobID: key, JobDigest: digest, ProfileID: profile, OracleID: source.ID("oracle", []byte(wire.WorkerOracleIDText)), ArtifactBlob: strings.Repeat("5", 64), ArtifactSHA256: strings.Repeat("6", 64), ArtifactReceipt: strings.Repeat("7", 64), BuildRetirement: strings.Repeat("8", 64), TestRetirement: strings.Repeat("9", 64), Outcome: "passed"}
			record := wire.WorkerResultRecord{ArtifactRequestID: strings.Repeat("a", 32), Result: r}
			switch bad {
			case "job":
				record.Result.JobDigest = strings.Repeat("e", 64)
			case "profile":
				record.Result.ProfileID = strings.Repeat("e", 64)
			case "retirement":
				record.Result.TestRetirement = ""
			case "outcome":
				record.Result.Outcome = "unknown"
			case "artifact-request":
				record.ArtifactRequestID = ""
			}
			data, _ := source.Canonical(record)
			status := 200
			receipt := Receipt{Schema: "codevium.receipt-query/v1", RequestID: key, State: "committed", Status: &status, Response: &wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: key, Incarnation: strings.Repeat("b", 64), Versions: wire.Versions{Task: 3}, Data: data}}
			if bad == "unknown" {
				receipt.State = "unknown"
				receipt.Response = nil
				receipt.Status = nil
			}
			body, _ := source.Canonical(receipt)
			calls := 0
			c := &Client{endpoint: "https://owned.example", http: &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls != 1 || req.Method != "GET" || req.URL.Path != "/v1/projects/"+project+"/receipts/"+key {
					t.Fatal("result read retried or mutated", req)
				}
				h := http.Header{}
				h.Set("Codevium-Incarnation", strings.Repeat("c", 64))
				h.Set("Content-Type", "application/json")
				return &http.Response{StatusCode: 200, Header: h, ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body))}, nil
			})}}
			got, err := c.WorkerResult(context.Background(), project, key, digest, profile)
			if bad == "" {
				if err != nil || got.Observation != r || got.ArtifactRequestID != record.ArtifactRequestID || got.CurrentIncarnation == got.HistoricalIncarnation {
					t.Fatal(got, err)
				}
			} else if err == nil || got.Observation.JobID != "" {
				t.Fatal("unverified result exposed", got, err)
			}
			if bad == "unknown" && !errors.Is(err, ErrWorkerResultUnresolved) {
				t.Fatal("unknown result lost original identity", err)
			}
			if calls != 1 {
				t.Fatal("result read dispatched additional effects")
			}
		})
	}
}
