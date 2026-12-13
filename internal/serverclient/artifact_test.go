// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

func TestClientWorkerArtifactResolvesOriginalReceiptAndVerifiesBytes(t *testing.T) {
	for _, bad := range []string{"", "unknown", "job", "profile", "blob", "raw-hash", "length", "incarnation"} {
		t.Run(bad, func(t *testing.T) {
			project, key, job, profile := strings.Repeat("1", 32), strings.Repeat("2", 32), strings.Repeat("3", 64), strings.Repeat("4", 64)
			body := []byte("actual retained artifact bytes; never executable")
			digest := sha256.Sum256(body)
			record := wire.WorkerArtifactRecord{ArtifactBlob: source.ID("blob", body), ArtifactSHA256: hex.EncodeToString(digest[:]), ByteLength: int64(len(body)), JobDigest: job, ProfileID: profile}
			switch bad {
			case "job":
				record.JobDigest = strings.Repeat("5", 64)
			case "profile":
				record.ProfileID = strings.Repeat("5", 64)
			case "raw-hash":
				record.ArtifactSHA256 = strings.Repeat("5", 64)
			case "length":
				record.ByteLength--
			}
			data, _ := source.Canonical(record)
			original := &wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: key, Incarnation: strings.Repeat("8", 64), Data: data}
			status := 200
			receipt := Receipt{Schema: "codevium.receipt-query/v1", RequestID: key, State: "committed", Response: original, Status: &status}
			if bad == "unknown" {
				receipt.State = "unknown"
				receipt.Response = nil
				receipt.Status = nil
			}
			envelope, _ := source.Canonical(receipt)
			calls := 0
			c := &Client{endpoint: "https://owned.example", http: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != "GET" {
					t.Fatal("retrieval dispatched mutation", r.Method)
				}
				h := http.Header{}
				h.Set("Codevium-Incarnation", strings.Repeat("9", 64))
				payload := envelope
				if calls == 1 {
					if r.URL.Path != "/v1/projects/"+project+"/receipts/"+key {
						t.Fatal(r.URL)
					}
					h.Set("Content-Type", "application/json")
				} else {
					if calls != 2 || r.URL.Path != "/v1/projects/"+project+"/content/"+record.ArtifactBlob {
						t.Fatal("retrieval retried or changed scope", r.URL, calls)
					}
					payload = bytes.Clone(body)
					if bad == "blob" {
						payload[0] ^= 1
					}
					h.Set("Content-Type", "application/octet-stream")
					h.Set("ETag", `"`+record.ArtifactBlob+`"`)
					if bad == "incarnation" {
						h.Set("Codevium-Incarnation", strings.Repeat("7", 64))
					}
				}
				return &http.Response{StatusCode: 200, Header: h, ContentLength: int64(len(payload)), Body: io.NopCloser(bytes.NewReader(payload))}, nil
			})}}
			result, e := c.WorkerArtifact(context.Background(), project, key, job, profile)
			if bad == "" {
				raw, _ := source.Canonical(original)
				if e != nil || calls != 2 || !bytes.Equal(result.Bytes, body) || result.ReceiptID != source.ID("worker-artifact-receipt", raw) || result.HistoricalIncarnation != original.Incarnation || result.CurrentIncarnation == result.HistoricalIncarnation {
					t.Fatal(result, e, calls)
				}
			} else if e == nil || len(result.Bytes) != 0 {
				t.Fatal("unverified artifact exposed", result, e)
			}
			if bad == "unknown" && (!errors.Is(e, ErrArtifactUnresolved) || calls != 1) {
				t.Fatal("unknown receipt was resubmitted", e, calls)
			}
			if (bad == "job" || bad == "profile") && calls != 1 {
				t.Fatal("mismatched job fetched bytes", calls)
			}
		})
	}
}
