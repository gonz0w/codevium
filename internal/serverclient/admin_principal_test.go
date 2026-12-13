// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
)

type adminRoundTrip func(*http.Request) (*http.Response, error)

func (f adminRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// No TLS listener, connection, certificate or signer: intercept the exact HTTP
// request and preserve its bytes and original identity after a lost response.
func TestAdminPrincipalSubmitExactRouteAndUnresolved(t *testing.T) {
	raw := []byte(`{"certificate_pem":"public certificate","class":"agent","controller_charter":null,"evidence_public_key":null,"expected_credential_epoch":1,"expected_security_epoch":1,"expires_unix":1,"global_actions":[],"principal_id":"00000000000000000000000000000102","request_id":"11111111111111111111111111111111","revoked":true,"schema":"codevium.admin.principal/v1"}`)
	calls := 0
	c := &Client{actor: strings.Repeat("c", 32), endpoint: "https://admin.invalid", http: &http.Client{Transport: adminRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.URL.Path != "/v1/admin/principals" || string(body) != string(raw) || r.GetBody != nil || r.Header.Get("Content-Type") != "application/json" {
			t.Fatal("Admin dispatch changed original request")
		}
		return nil, context.DeadlineExceeded
	})}}
	_, err := c.SubmitPrincipalAdmin(context.Background(), raw)
	if err == nil || !strings.Contains(err.Error(), "unresolved") || calls != 1 {
		t.Fatal("ambiguous dispatch must preserve exact operation without automatic retry", err, calls)
	}
}

func TestAdminPrincipalPendingLargeSnapshotAndSmallComplete(t *testing.T) {
	raw := []byte(`{"certificate_pem":"public certificate","class":"agent","controller_charter":null,"evidence_public_key":null,"expected_credential_epoch":1,"expected_security_epoch":1,"expires_unix":1,"global_actions":[],"principal_id":"00000000000000000000000000000102","request_id":"11111111111111111111111111111111","revoked":true,"schema":"codevium.admin.principal/v1"}`)
	actor := strings.Repeat("c", 32)
	digestBody, _ := source.Canonical(struct {
		Body      []byte `json:"body"`
		Method    string `json:"method"`
		Principal string `json:"principal"`
		Route     string `json:"route"`
	}{raw, "POST", actor, "/v1/admin/principals"})
	digest := sha256.Sum256(digestBody)
	registry, _ := source.Canonical(map[string]string{"inert_public_padding": strings.Repeat("a", 1<<20)})
	snapshot, _ := source.Canonical(struct {
		BodyDigest   string          `json:"body_digest"`
		ControllerID string          `json:"controller_id"`
		Epoch        int64           `json:"epoch"`
		OperationID  string          `json:"operation_id"`
		Previous     string          `json:"previous"`
		Registry     json.RawMessage `json:"registry"`
	}{hex.EncodeToString(digest[:]), actor, 2, strings.Repeat("1", 32), strings.Repeat("b", 64), registry})
	h := sha256.Sum256(snapshot)
	base := PrincipalAdminResult{OperationID: strings.Repeat("1", 32), PlannedSnapshotDigest: hex.EncodeToString(h[:]), SecurityEpoch: 2, Snapshot: snapshot, State: "pending-signature"}
	for _, which := range []string{"pending", "complete", "wrong-op", "wrong-epoch", "wrong-digest", "wrong-controller", "redirect", "chunked", "unknown-length", "truncated", "encoded", "oversized"} {
		t.Run(which, func(t *testing.T) {
			value := base
			code := 202
			if which == "complete" {
				value.Snapshot = nil
				value.State = "complete"
				code = 200
			}
			if which == "wrong-op" {
				value.OperationID = strings.Repeat("2", 32)
			}
			if which == "wrong-epoch" {
				value.SecurityEpoch = 3
			}
			if which == "wrong-digest" {
				value.PlannedSnapshotDigest = strings.Repeat("f", 64)
			}
			if which == "wrong-controller" {
				value.Snapshot = bytes.Replace(snapshot, []byte(actor), []byte(strings.Repeat("d", 32)), 1)
				h := sha256.Sum256(value.Snapshot)
				value.PlannedSnapshotDigest = hex.EncodeToString(h[:])
			}
			body, _ := source.Canonical(value)
			response := &http.Response{StatusCode: code, ContentLength: int64(len(body)), Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(body))}
			switch which {
			case "redirect":
				response.StatusCode = 307
				response.Header.Set("Location", "https://other.invalid")
			case "chunked":
				response.TransferEncoding = []string{"chunked"}
			case "unknown-length":
				response.ContentLength = -1
			case "truncated":
				response.Body = io.NopCloser(bytes.NewReader(body[:len(body)-1]))
			case "encoded":
				response.Header.Set("Content-Encoding", "gzip")
			case "oversized":
				response.ContentLength = (24 << 20) + 1
			}
			calls := 0
			c := &Client{actor: actor, endpoint: "https://admin.invalid", http: &http.Client{Transport: adminRoundTrip(func(*http.Request) (*http.Response, error) { calls++; return response, nil })}}
			got, err := c.SubmitPrincipalAdmin(context.Background(), raw)
			if which == "pending" || which == "complete" {
				if err != nil || got.State != value.State {
					t.Fatal("valid result rejected", err)
				}
			} else if err == nil {
				t.Fatal("unverified result accepted", which)
			}
			if calls != 1 {
				t.Fatal("automatic retry", calls)
			}
		})
	}
}
