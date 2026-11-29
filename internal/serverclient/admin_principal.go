// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/gonz0w/codevium/internal/source"
)

// PrincipalAdminResult is either a durable pending operation with the complete
// unsigned snapshot, or a small durable activation receipt. Snapshot is public
// authority data, but callers retain it privately instead of dumping it to logs.
type PrincipalAdminResult struct {
	OperationID           string `json:"operation_id"`
	PlannedSnapshotDigest string `json:"planned_snapshot_digest"`
	SecurityEpoch         int64  `json:"security_epoch"`
	Snapshot              []byte `json:"snapshot"`
	State                 string `json:"state"`
}

type principalAdminSelection struct {
	CertificatePEM          string           `json:"certificate_pem"`
	Class                   string           `json:"class"`
	ControllerCharter       *json.RawMessage `json:"controller_charter"`
	EvidencePublicKey       []byte           `json:"evidence_public_key"`
	ExpectedCredentialEpoch int64            `json:"expected_credential_epoch"`
	ExpectedSecurityEpoch   int64            `json:"expected_security_epoch"`
	ExpiresUnix             int64            `json:"expires_unix"`
	GlobalActions           []string         `json:"global_actions"`
	PrincipalID             string           `json:"principal_id"`
	RequestID               string           `json:"request_id"`
	Revoked                 bool             `json:"revoked"`
	Schema                  string           `json:"schema"`
}

// ValidatePrincipalAdminRequest validates saved identity/shape before dispatch.
// Expiry is checked by the server for fresh operations; exact recovery/replay
// intentionally preserves the original body after that deadline has elapsed.
func ValidatePrincipalAdminRequest(raw []byte) (string, error) {
	var r principalAdminSelection
	if len(raw) > 65536 || source.DecodeCanonical(raw, &r) != nil || r.Schema != "codevium.admin.principal/v1" || !source.ValidID(r.RequestID, 32) || !source.ValidID(r.PrincipalID, 32) || r.ExpectedCredentialEpoch < 0 || r.ExpectedCredentialEpoch == math.MaxInt64 || r.ExpectedSecurityEpoch < 1 || r.ExpectedSecurityEpoch == math.MaxInt64 || r.ExpiresUnix <= 0 || r.ControllerCharter != nil || r.GlobalActions == nil || len(r.GlobalActions) != 0 || (r.Class != "agent" && r.Class != "runner" && r.Class != "verifier") {
		return "", errors.New("invalid saved principal Admin request")
	}
	return r.RequestID, nil
}

type PrincipalAdminUnresolved struct{ OperationID string }

func (e *PrincipalAdminUnresolved) Error() string {
	return "Admin outcome unresolved; retain and replay only original operation " + e.OperationID
}

// SubmitPrincipalAdmin sends the exact retained body once. It creates no key,
// ID, deadline, witness or automatic retry, and never follows a redirect.
func (c *Client) SubmitPrincipalAdmin(ctx context.Context, raw []byte) (PrincipalAdminResult, error) {
	op, err := ValidatePrincipalAdminRequest(raw)
	if err != nil {
		return PrincipalAdminResult{}, err
	}
	var selection principalAdminSelection
	_ = source.DecodeCanonical(raw, &selection)
	return c.submitAdmin(ctx, raw, op, selection.ExpectedSecurityEpoch, "/v1/admin/principals")
}

func (c *Client) submitAdmin(ctx context.Context, raw []byte, op string, expectedEpoch int64, route string) (PrincipalAdminResult, error) {
	var result PrincipalAdminResult
	if !source.ValidID(c.actor, 32) {
		return result, errors.New("canonical Admin client identity unavailable")
	}
	r, err := http.NewRequestWithContext(ctx, "POST", c.endpoint+route, bytes.NewReader(raw))
	if err != nil {
		return result, err
	}
	r.GetBody = nil
	r.Header.Set("Content-Type", "application/json")
	client := *c.http
	client.Timeout = 35 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if c.transport != nil {
		transport := c.transport.Clone()
		transport.ResponseHeaderTimeout = 30 * time.Second
		defer transport.CloseIdleConnections()
		client.Transport = transport
	}
	response, err := client.Do(r)
	if err != nil {
		return result, &PrincipalAdminUnresolved{op}
	}
	defer response.Body.Close()
	const maximum = 24 << 20
	if (response.StatusCode != 200 && response.StatusCode != 202) || response.ContentLength < 0 || response.ContentLength > maximum || len(response.TransferEncoding) != 0 || len(response.Header.Values("Content-Type")) != 1 || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Content-Encoding") != "" {
		return result, &PrincipalAdminUnresolved{op}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maximum+1))
	if err != nil || int64(len(body)) != response.ContentLength || len(body) > maximum || !utf8.Valid(body) {
		return result, &PrincipalAdminUnresolved{op}
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(&result) != nil {
		return result, &PrincipalAdminUnresolved{op}
	}
	canonical, err := source.Canonical(result)
	if err != nil || !bytes.Equal(canonical, body) || result.OperationID != op || result.SecurityEpoch != expectedEpoch+1 || !source.ValidID(result.PlannedSnapshotDigest, 64) {
		return PrincipalAdminResult{}, &PrincipalAdminUnresolved{op}
	}
	if response.StatusCode == 200 {
		if result.State != "complete" || result.Snapshot != nil {
			return PrincipalAdminResult{}, &PrincipalAdminUnresolved{op}
		}
		return result, nil
	}
	if result.State != "pending-signature" && result.State != "pending-publication" || len(result.Snapshot) == 0 || len(result.Snapshot) > 16<<20 {
		return PrincipalAdminResult{}, &PrincipalAdminUnresolved{op}
	}
	h := sha256.Sum256(result.Snapshot)
	if hex.EncodeToString(h[:]) != result.PlannedSnapshotDigest {
		return PrincipalAdminResult{}, &PrincipalAdminUnresolved{op}
	}
	var snapshot struct {
		BodyDigest   string          `json:"body_digest"`
		ControllerID string          `json:"controller_id"`
		Epoch        int64           `json:"epoch"`
		OperationID  string          `json:"operation_id"`
		Previous     string          `json:"previous"`
		Registry     json.RawMessage `json:"registry"`
	}
	d = json.NewDecoder(bytes.NewReader(result.Snapshot))
	d.DisallowUnknownFields()
	if d.Decode(&snapshot) != nil || snapshot.Epoch != result.SecurityEpoch || snapshot.OperationID != op || !source.ValidID(snapshot.ControllerID, 32) || !source.ValidID(snapshot.BodyDigest, 64) || !source.ValidID(snapshot.Previous, 64) || len(snapshot.Registry) == 0 || bytes.Equal(snapshot.Registry, []byte("null")) {
		return PrincipalAdminResult{}, &PrincipalAdminUnresolved{op}
	}
	digestBody, _ := source.Canonical(struct {
		Body      []byte `json:"body"`
		Method    string `json:"method"`
		Principal string `json:"principal"`
		Route     string `json:"route"`
	}{raw, "POST", c.actor, route})
	digest := sha256.Sum256(digestBody)
	if snapshot.ControllerID != c.actor || snapshot.BodyDigest != hex.EncodeToString(digest[:]) {
		return PrincipalAdminResult{}, &PrincipalAdminUnresolved{op}
	}
	canonical, err = source.Canonical(snapshot)
	if err != nil || !bytes.Equal(canonical, result.Snapshot) {
		return PrincipalAdminResult{}, &PrincipalAdminUnresolved{op}
	}
	return result, nil
}
