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

func savedAuthorityRequest(t *testing.T) (ProjectAuthorityRequest, []byte, string) {
	t.Helper()
	quota := int64(1024)
	r := ProjectAuthorityRequest{Schema: "codevium.admin.project-authority/v1", RequestID: strings.Repeat("a", 32), ExpectedProjectVersion: 1, ExpectedSecurityEpoch: 1, ExpiresUnix: 1, QuotaBytes: &quota, Memberships: []ProjectAuthorityMembership{{PrincipalID: strings.Repeat("b", 32), ExpectedCredentialEpoch: 1, ExpectedMembershipEpoch: 1, Revoked: true, Actions: []string{}}}}
	raw, err := source.Canonical(r)
	if err != nil {
		t.Fatal(err)
	}
	return r, raw, strings.Repeat("c", 32)
}
func TestProjectAuthoritySavedTargetAndExactShape(t *testing.T) {
	r, raw, target := savedAuthorityRequest(t)
	if op, err := ValidateAdminTargetRequest(target, raw); err != nil || op != r.RequestID {
		t.Fatal(op, err)
	}
	for _, badTarget := range []string{"", "../projects", strings.ToUpper(target), target + "/authority"} {
		if _, err := ValidateProjectAuthorityRequest(badTarget, raw); err == nil {
			t.Fatal("invalid target accepted", badTarget)
		}
	}
	for _, which := range []string{"null-memberships", "null-actions", "duplicate", "negative-epoch", "null-quota", "missing-charter", "body-project", "unknown-action", "trailing", "bad-schema"} {
		t.Run(which, func(t *testing.T) {
			q := r
			q.Memberships = append([]ProjectAuthorityMembership(nil), r.Memberships...)
			switch which {
			case "null-memberships":
				q.Memberships = nil
			case "null-actions":
				q.Memberships[0].Actions = nil
			case "duplicate":
				q.Memberships = append(q.Memberships, q.Memberships[0])
			case "negative-epoch":
				q.Memberships[0].ExpectedMembershipEpoch = -1
			case "unknown-action":
				q.Memberships[0].Actions = []string{"unknown"}
			case "bad-schema":
				q.Schema = "codevium.admin.root/v1"
			}
			b, _ := source.Canonical(q)
			switch which {
			case "null-quota":
				b = bytes.Replace(b, []byte(`"quota_bytes":1024,`), nil, 1)
			case "missing-charter":
				b = bytes.Replace(b, []byte(`"charter":null,`), nil, 1)
			case "body-project":
				b = bytes.Replace(b, []byte(`"schema":`), []byte(`"project_id":"`+target+`","schema":`), 1)
			case "trailing":
				b = append(b, '\n')
			}
			if _, err := ValidateProjectAuthorityRequest(target, b); err == nil {
				t.Fatal("noncanonical authority accepted", which)
			}
		})
	}
	_, create := savedProjectAdmin(t)
	if _, err := ValidateAdminTargetRequest(target, create); err == nil {
		t.Fatal("explicit project accepted for create")
	}
	if _, err := ValidateAdminTargetRequest("", raw); err == nil {
		t.Fatal("authority accepted without explicit target")
	}
}
func TestProjectAuthorityTransportIdentityAndUnknown(t *testing.T) {
	r, raw, target := savedAuthorityRequest(t)
	actor := strings.Repeat("d", 32)
	route := "/v1/admin/projects/" + target + "/authority"
	binding, _ := source.Canonical(struct {
		Body      []byte `json:"body"`
		Method    string `json:"method"`
		Principal string `json:"principal"`
		Route     string `json:"route"`
	}{raw, "POST", actor, route})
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
	base := PrincipalAdminResult{OperationID: r.RequestID, PlannedSnapshotDigest: hex.EncodeToString(h[:]), SecurityEpoch: 2, Snapshot: snapshot, State: "pending-signature"}
	for _, which := range []string{"pending", "publication", "complete", "lost-response", "wrong-target-binding", "wrong-operation", "wrong-epoch", "redirect", "chunked"} {
		t.Run(which, func(t *testing.T) {
			value := base
			code := 202
			switch which {
			case "publication":
				value.State = "pending-publication"
			case "complete":
				value.State = "complete"
				value.Snapshot = nil
				code = 200
			case "wrong-target-binding":
				value.Snapshot = bytes.Replace(snapshot, []byte(hex.EncodeToString(digest[:])), []byte(strings.Repeat("f", 64)), 1)
				h := sha256.Sum256(value.Snapshot)
				value.PlannedSnapshotDigest = hex.EncodeToString(h[:])
			case "wrong-operation":
				value.OperationID = strings.Repeat("f", 32)
			case "wrong-epoch":
				value.SecurityEpoch = 3
			case "redirect":
				code = 307
			}
			body, _ := source.Canonical(value)
			response := &http.Response{StatusCode: code, ContentLength: int64(len(body)), Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(body))}
			if which == "chunked" {
				response.TransferEncoding = []string{"chunked"}
			}
			if which == "redirect" {
				response.Header.Set("Location", "https://other.invalid")
			}
			calls := 0
			c := &Client{actor: actor, endpoint: "https://admin.invalid", http: &http.Client{Transport: adminRoundTrip(func(req *http.Request) (*http.Response, error) {
				calls++
				sent, _ := io.ReadAll(req.Body)
				if req.URL.Path != route || req.Method != "POST" || !bytes.Equal(sent, raw) || req.GetBody != nil {
					t.Fatal("authority transport changed identity")
				}
				if which == "lost-response" {
					return nil, context.DeadlineExceeded
				}
				return response, nil
			})}}
			got, err := c.SubmitAdminTarget(context.Background(), target, raw)
			if which == "pending" || which == "publication" || which == "complete" {
				if err != nil || got.OperationID != r.RequestID || got.State != value.State {
					t.Fatal(got, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), r.RequestID) {
				t.Fatal("uncertain result lost original ID", err)
			}
			if calls != 1 {
				t.Fatal("automatic retry", calls)
			}
		})
	}
}
