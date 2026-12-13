// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"context"
	"errors"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"math"
	"slices"
	"strings"
	"unicode/utf8"
)

// ProjectAdminRequest is a saved project creation body. All fields are required;
// it carries no signer, generated identity, listener, or arbitrary registry.
type ProjectAdminCharter struct {
	Actions  []string `json:"actions"`
	Budget   int64    `json:"budget"`
	Deadline int64    `json:"deadline"`
	Paths    []string `json:"paths"`
}
type ProjectAdminMembership struct {
	Actions                 []string `json:"actions"`
	ExpectedCredentialEpoch int64    `json:"expected_credential_epoch"`
	PrincipalID             string   `json:"principal_id"`
}
type ProjectAdminRequest struct {
	Charter               ProjectAdminCharter      `json:"charter"`
	ExpectedSecurityEpoch int64                    `json:"expected_security_epoch"`
	ExpiresUnix           int64                    `json:"expires_unix"`
	Memberships           []ProjectAdminMembership `json:"memberships"`
	Name                  string                   `json:"name"`
	ProjectID             string                   `json:"project_id"`
	QuotaBytes            int64                    `json:"quota_bytes"`
	RequestID             string                   `json:"request_id"`
	Schema                string                   `json:"schema"`
	SourceProfile         string                   `json:"source_profile"`
}
type ProjectAdminResult = PrincipalAdminResult
type ProjectAdminUnresolved = PrincipalAdminUnresolved

func projectAdminActions(actions []string) bool {
	if actions == nil || len(actions) > 32 || !slices.IsSorted(actions) || len(slices.Compact(slices.Clone(actions))) != len(actions) {
		return false
	}
	for _, a := range actions {
		if !slices.Contains(wire.Actions, a) && !slices.Contains([]string{"content:read", "content:write", "heartbeat", "project:authority", "project:discover", "worker:execute", "worker:artifact", "worker:enqueue"}, a) {
			return false
		}
	}
	return true
}
func ValidateProjectAdminRequest(raw []byte) (string, error) {
	var r ProjectAdminRequest
	deny := errors.New("invalid saved project Admin request")
	if len(raw) > 65536 || source.DecodeCanonical(raw, &r) != nil || r.Schema != "codevium.admin.project-create/v1" || !source.ValidID(r.RequestID, 32) || !source.ValidID(r.ProjectID, 32) || r.ExpectedSecurityEpoch < 1 || r.ExpectedSecurityEpoch == math.MaxInt64 || r.ExpiresUnix <= 0 || !utf8.ValidString(r.Name) || len(r.Name) < 1 || len(r.Name) > 128 || strings.ContainsRune(r.Name, 0) || r.SourceProfile != source.ServerSourceProfile || r.QuotaBytes <= 0 || !projectAdminActions(r.Charter.Actions) || r.Charter.Budget < 0 || r.Charter.Deadline < 1 || r.Charter.Paths == nil || !slices.IsSorted(r.Charter.Paths) || len(slices.Compact(slices.Clone(r.Charter.Paths))) != len(r.Charter.Paths) || len(r.Memberships) < 1 || len(r.Memberships) > 32 {
		return "", deny
	}
	for _, p := range r.Charter.Paths {
		if p != "." && !source.ValidPath(p) {
			return "", deny
		}
	}
	seen := map[string]bool{}
	for _, m := range r.Memberships {
		if !source.ValidID(m.PrincipalID, 32) || seen[m.PrincipalID] || m.ExpectedCredentialEpoch < 1 || len(m.Actions) == 0 || !projectAdminActions(m.Actions) {
			return "", deny
		}
		for _, a := range m.Actions {
			if !slices.Contains(r.Charter.Actions, a) {
				return "", deny
			}
		}
		seen[m.PrincipalID] = true
	}
	return r.RequestID, nil
}
func (c *Client) SubmitProjectAdmin(ctx context.Context, raw []byte) (ProjectAdminResult, error) {
	op, err := ValidateProjectAdminRequest(raw)
	if err != nil {
		return ProjectAdminResult{}, err
	}
	var r ProjectAdminRequest
	_ = source.DecodeCanonical(raw, &r)
	return c.submitAdmin(ctx, raw, op, r.ExpectedSecurityEpoch, "/v1/admin/projects")
}

// ValidateAdminRequest selects only the two supported typed schemas and fully
// validates the selected saved envelope before client credentials are opened.
func ValidateAdminRequest(raw []byte) (string, error) {
	if op, err := ValidatePrincipalAdminRequest(raw); err == nil {
		return op, nil
	}
	return ValidateProjectAdminRequest(raw)
}
func (c *Client) SubmitAdmin(ctx context.Context, raw []byte) (PrincipalAdminResult, error) {
	if _, err := ValidatePrincipalAdminRequest(raw); err == nil {
		return c.SubmitPrincipalAdmin(ctx, raw)
	}
	return c.SubmitProjectAdmin(ctx, raw)
}
