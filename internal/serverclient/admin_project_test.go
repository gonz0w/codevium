// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/gonz0w/codevium/internal/source"
	"io"
	"net/http"
	"strings"
	"testing"
)

func savedProjectAdmin(t *testing.T) (ProjectAdminRequest, []byte) {
	t.Helper()
	r := ProjectAdminRequest{Schema: "codevium.admin.project-create/v1", RequestID: strings.Repeat("a", 32), ProjectID: strings.Repeat("b", 32), Name: "new project", SourceProfile: source.ServerSourceProfile, ExpectedSecurityEpoch: 1, ExpiresUnix: 1, QuotaBytes: 1, Charter: ProjectAdminCharter{Actions: []string{"project:discover"}, Budget: 0, Deadline: 1, Paths: []string{}}, Memberships: []ProjectAdminMembership{{PrincipalID: strings.Repeat("c", 32), ExpectedCredentialEpoch: 1, Actions: []string{"project:discover"}}}}
	raw, err := source.Canonical(r)
	if err != nil {
		t.Fatal(err)
	}
	return r, raw
}
func TestProjectAdminSavedSchemaSelection(t *testing.T) {
	r, raw := savedProjectAdmin(t)
	if op, err := ValidateAdminRequest(raw); err != nil || op != r.RequestID {
		t.Fatal(op, err)
	}
	for _, which := range []string{"null-members", "null-paths", "null-actions", "unknown", "unsorted", "duplicate", "member-epoch", "profile", "name", "missing-field", "null-budget", "trailing", "unknown-schema"} {
		t.Run(which, func(t *testing.T) {
			q := r
			q.Memberships = append([]ProjectAdminMembership(nil), r.Memberships...)
			switch which {
			case "null-members":
				q.Memberships = nil
			case "null-paths":
				q.Charter.Paths = nil
			case "null-actions":
				q.Charter.Actions = nil
			case "unknown":
				q.Charter.Actions = []string{"unknown"}
			case "unsorted":
				q.Charter.Actions = []string{"project:discover", "content:read"}
			case "duplicate":
				q.Memberships = append(q.Memberships, q.Memberships[0])
			case "member-epoch":
				q.Memberships[0].ExpectedCredentialEpoch = 0
			case "profile":
				q.SourceProfile = "unknown"
			case "name":
				q.Name = strings.Repeat("a", 129)
			case "unknown-schema":
				q.Schema = "codevium.admin.root/v1"
			}
			b, _ := source.Canonical(q)
			switch which {
			case "missing-field":
				b = bytes.Replace(b, []byte(`"budget":0,`), nil, 1)
			case "null-budget":
				b = bytes.Replace(b, []byte(`"budget":0`), []byte(`"budget":null`), 1)
			case "trailing":
				b = append(b, '\n')
			}
			if _, err := ValidateAdminRequest(b); err == nil {
				t.Fatal("invalid saved project accepted", which)
			}
		})
	}
	// Existing principal schema still selects the existing route/validator.
	principal := []byte(`{"certificate_pem":"public","class":"agent","controller_charter":null,"evidence_public_key":null,"expected_credential_epoch":0,"expected_security_epoch":1,"expires_unix":1,"global_actions":[],"principal_id":"cccccccccccccccccccccccccccccccc","request_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revoked":false,"schema":"codevium.admin.principal/v1"}`)
	if _, err := ValidateAdminRequest(principal); err != nil {
		t.Fatal("principal selection changed", err)
	}
}
func TestProjectAdminDispatchPendingReceiptAndUncertainty(t *testing.T) {
	r, raw := savedProjectAdmin(t)
	actor := strings.Repeat("d", 32)
	binding, _ := source.Canonical(struct {
		Body      []byte `json:"body"`
		Method    string `json:"method"`
		Principal string `json:"principal"`
		Route     string `json:"route"`
	}{raw, "POST", actor, "/v1/admin/projects"})
	digest := sha256.Sum256(binding)
	snapshot, _ := source.Canonical(struct {
		BodyDigest   string          `json:"body_digest"`
		ControllerID string          `json:"controller_id"`
		Epoch        int64           `json:"epoch"`
		OperationID  string          `json:"operation_id"`
		Previous     string          `json:"previous"`
		Registry     json.RawMessage `json:"registry"`
	}{hex.EncodeToString(digest[:]), actor, 2, r.RequestID, strings.Repeat("e", 64), json.RawMessage(`{}`)})
	h := sha256.Sum256(snapshot)
	base := ProjectAdminResult{OperationID: r.RequestID, PlannedSnapshotDigest: hex.EncodeToString(h[:]), SecurityEpoch: 2, Snapshot: snapshot, State: "pending-signature"}
	for _, which := range []string{"pending", "publication", "complete", "lost-response", "redirect", "wrong-op", "wrong-epoch", "wrong-route-binding", "wrong-digest", "truncated", "unknown-length", "chunked", "encoded"} {
		t.Run(which, func(t *testing.T) {
			result := base
			code := 202
			switch which {
			case "publication":
				result.State = "pending-publication"
			case "complete":
				result.Snapshot = nil
				result.State = "complete"
				code = 200
			case "wrong-op":
				result.OperationID = strings.Repeat("f", 32)
			case "wrong-epoch":
				result.SecurityEpoch = 3
			case "wrong-digest":
				result.PlannedSnapshotDigest = strings.Repeat("f", 64)
			case "wrong-route-binding":
				result.Snapshot = bytes.Replace(snapshot, []byte(hex.EncodeToString(digest[:])), []byte(strings.Repeat("f", 64)), 1)
				h := sha256.Sum256(result.Snapshot)
				result.PlannedSnapshotDigest = hex.EncodeToString(h[:])
			}
			body, _ := source.Canonical(result)
			response := &http.Response{StatusCode: code, ContentLength: int64(len(body)), Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(body))}
			switch which {
			case "redirect":
				response.StatusCode = 307
				response.Header.Set("Location", "https://other.invalid")
			case "truncated":
				response.Body = io.NopCloser(bytes.NewReader(body[:len(body)-1]))
			case "unknown-length":
				response.ContentLength = -1
			case "chunked":
				response.TransferEncoding = []string{"chunked"}
			case "encoded":
				response.Header.Set("Content-Encoding", "gzip")
			}
			calls := 0
			c := &Client{actor: actor, endpoint: "https://admin.invalid", http: &http.Client{Transport: adminRoundTrip(func(req *http.Request) (*http.Response, error) {
				calls++
				sent, _ := io.ReadAll(req.Body)
				if req.URL.Path != "/v1/admin/projects" || req.Method != "POST" || req.GetBody != nil || !bytes.Equal(sent, raw) {
					t.Fatal("project dispatch changed exact request")
				}
				if which == "lost-response" {
					return nil, context.DeadlineExceeded
				}
				return response, nil
			})}}
			got, err := c.SubmitAdmin(context.Background(), raw)
			if which == "pending" || which == "publication" || which == "complete" {
				if err != nil || got.OperationID != r.RequestID || got.State != result.State {
					t.Fatal(got, err)
				}
			} else {
				if err == nil || !strings.Contains(err.Error(), r.RequestID) {
					t.Fatal("uncertain request lost original identity", err)
				}
			}
			if calls != 1 {
				t.Fatal("automatic retry", calls)
			}
		})
	}
}

func TestProjectAdminPrincipalTransportCompatibility(t *testing.T) {
	raw := []byte(`{"certificate_pem":"public","class":"agent","controller_charter":null,"evidence_public_key":null,"expected_credential_epoch":0,"expected_security_epoch":1,"expires_unix":1,"global_actions":[],"principal_id":"cccccccccccccccccccccccccccccccc","request_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revoked":false,"schema":"codevium.admin.principal/v1"}`)
	receipt, _ := source.Canonical(PrincipalAdminResult{OperationID: strings.Repeat("a", 32), PlannedSnapshotDigest: strings.Repeat("e", 64), SecurityEpoch: 2, State: "complete"})
	calls := 0
	c := &Client{actor: strings.Repeat("d", 32), endpoint: "https://admin.invalid", http: &http.Client{Transport: adminRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/v1/admin/principals" || !bytes.Equal(body, raw) {
			t.Fatal("principal route/body changed")
		}
		return &http.Response{StatusCode: 200, ContentLength: int64(len(receipt)), Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(receipt))}, nil
	})}}
	got, err := c.SubmitAdmin(context.Background(), raw)
	if err != nil || got.State != "complete" || calls != 1 {
		t.Fatal("principal receipt compatibility failed", got, err, calls)
	}
}
