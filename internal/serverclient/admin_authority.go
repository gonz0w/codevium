// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"context"
	"errors"
	"github.com/gonz0w/codevium/internal/source"
	"math"
	"slices"
)

// ProjectAuthorityRequest has no project ID: its explicit target is route-bound.
type ProjectAuthorityMembership struct {
	Actions                 []string `json:"actions"`
	ExpectedCredentialEpoch int64    `json:"expected_credential_epoch"`
	ExpectedMembershipEpoch int64    `json:"expected_membership_epoch"`
	PrincipalID             string   `json:"principal_id"`
	Revoked                 bool     `json:"revoked"`
}
type ProjectAuthorityRequest struct {
	Charter                *ProjectAdminCharter         `json:"charter"`
	ExpectedProjectVersion int64                        `json:"expected_project_version"`
	ExpectedSecurityEpoch  int64                        `json:"expected_security_epoch"`
	ExpiresUnix            int64                        `json:"expires_unix"`
	Memberships            []ProjectAuthorityMembership `json:"memberships"`
	QuotaBytes             *int64                       `json:"quota_bytes"`
	RequestID              string                       `json:"request_id"`
	Schema                 string                       `json:"schema"`
}

func ValidateProjectAuthorityRequest(target string, raw []byte) (string, error) {
	var r ProjectAuthorityRequest
	deny := errors.New("invalid saved project authority request or explicit target")
	if !source.ValidID(target, 32) || len(raw) > 65536 || source.DecodeCanonical(raw, &r) != nil || r.Schema != "codevium.admin.project-authority/v1" || !source.ValidID(r.RequestID, 32) || r.ExpectedSecurityEpoch < 1 || r.ExpectedSecurityEpoch == math.MaxInt64 || r.ExpectedProjectVersion < 1 || r.ExpiresUnix <= 0 || r.Memberships == nil || len(r.Memberships) > 32 || r.QuotaBytes != nil && *r.QuotaBytes <= 0 {
		return "", deny
	}
	if r.Charter != nil {
		g := r.Charter
		if !projectAdminActions(g.Actions) || g.Budget < 0 || g.Deadline < 1 || g.Paths == nil || !slices.IsSorted(g.Paths) || len(slices.Compact(slices.Clone(g.Paths))) != len(g.Paths) {
			return "", deny
		}
		for _, p := range g.Paths {
			if p != "." && !source.ValidPath(p) {
				return "", deny
			}
		}
	}
	seen := map[string]bool{}
	for _, m := range r.Memberships {
		if !source.ValidID(m.PrincipalID, 32) || seen[m.PrincipalID] || m.ExpectedCredentialEpoch < 1 || m.ExpectedMembershipEpoch < 0 || !projectAdminActions(m.Actions) {
			return "", deny
		}
		seen[m.PrincipalID] = true
	}
	return r.RequestID, nil
}
func (c *Client) SubmitProjectAuthority(ctx context.Context, target string, raw []byte) (PrincipalAdminResult, error) {
	op, err := ValidateProjectAuthorityRequest(target, raw)
	if err != nil {
		return PrincipalAdminResult{}, err
	}
	var r ProjectAuthorityRequest
	_ = source.DecodeCanonical(raw, &r)
	return c.submitAdmin(ctx, raw, op, r.ExpectedSecurityEpoch, "/v1/admin/projects/"+target+"/authority")
}

// A nonempty explicit target selects only the authority schema. Existing
// principal/create callers retain their original target-free API and routes.
func ValidateAdminTargetRequest(target string, raw []byte) (string, error) {
	if target != "" {
		return ValidateProjectAuthorityRequest(target, raw)
	}
	return ValidateAdminRequest(raw)
}
func (c *Client) SubmitAdminTarget(ctx context.Context, target string, raw []byte) (PrincipalAdminResult, error) {
	if target != "" {
		return c.SubmitProjectAuthority(ctx, target, raw)
	}
	return c.SubmitAdmin(ctx, raw)
}
