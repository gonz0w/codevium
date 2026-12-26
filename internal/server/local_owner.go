// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

// ProjectRequest derives one bounded change from a locally pinned signed epoch.
// The initial local controller is the only owner in this profile.
func ProjectRequest(previous, issuer []byte, action, target, name, role string, now time.Time) ([]byte, error) {
	e, err := verifySecurityEnvelope(previous, issuer, 1)
	if err != nil {
		return nil, err
	}
	s := e.Snapshot
	id, err := source.NewID()
	if err != nil {
		return nil, err
	}
	deny := errors.New("invalid project owner selection")
	var raw []byte
	switch action {
	case "create":
		if name == "" || target != "" || role != "" {
			return nil, deny
		}
		var project string
		project, err = source.NewID()
		if err != nil {
			return nil, err
		}
		var controller registryPrincipal
		for _, p := range s.Registry.Principals {
			if p.PrincipalID == s.ControllerID {
				controller = p
			}
		}
		c := controller.ControllerCharter
		if c == nil {
			return nil, deny
		}
		r := adminProjectRequest{Schema: "codevium.admin.project-create/v1",
			Name: name, ProjectID: project, RequestID: id,
			ExpectedSecurityEpoch: s.Epoch, ExpiresUnix: now.Unix() + 55,
			QuotaBytes: c.MaxProjectQuotaBytes, SourceProfile: source.ServerSourceProfile,
			Charter:     charter{Actions: c.ProjectActions, Paths: []string{"."}, Budget: 1024, Deadline: c.Deadline},
			Memberships: []adminProjectMembership{{Actions: c.ProjectActions, PrincipalID: s.ControllerID, ExpectedCredentialEpoch: controller.CredentialEpoch}}}
		raw, err = source.Canonical(r)
	case "grant", "revoke":
		project, ok := findAdminProject(e, target)
		if !ok || name != "" || (role != "agent-a" && role != "agent-b" && role != "verifier") {
			return nil, deny
		}
		var member registryPrincipal
		for _, p := range s.Registry.Principals {
			cert, err := publicCertificate(p.CertificatePEM)
			if err != nil {
				return nil, err
			}
			if cert.Subject.CommonName == "Codevium local "+role {
				if member.PrincipalID != "" {
					return nil, deny
				}
				member = p
			}
		}
		actions := localAgentActions()
		if role == "verifier" {
			actions = localVerifierActions()
			if member.Class != "verifier" {
				return nil, deny
			}
		} else if member.Class != "agent" {
			return nil, deny
		}
		patch := adminAuthorityMembership{PrincipalID: member.PrincipalID, ExpectedCredentialEpoch: member.CredentialEpoch, Revoked: action == "revoke", Actions: actions}
		for _, m := range s.Registry.Memberships {
			if m.ProjectID == target && m.PrincipalID == member.PrincipalID {
				patch.ExpectedMembershipEpoch = m.Epoch
				if patch.Revoked {
					patch.Actions = m.Actions
				}
			}
		}
		if patch.Revoked && patch.ExpectedMembershipEpoch == 0 {
			return nil, deny
		}
		raw, err = source.Canonical(adminAuthorityRequest{ExpectedProjectVersion: project.AuthorityVersion,
			ExpectedSecurityEpoch: s.Epoch, ExpiresUnix: now.Unix() + 55,
			Memberships: []adminAuthorityMembership{patch},
			RequestID:   id, Schema: "codevium.admin.project-authority/v1"})
	default:
		return nil, deny
	}
	if err != nil {
		return nil, err
	}
	_, err = projectPlan(e, target, raw, now, false)
	return raw, err
}

func projectPlan(e securityEnvelope, target string, raw []byte, now time.Time, recovery bool) ([]byte, error) {
	route := projectAdminRoute
	if target != "" {
		route = adminAuthorityRoute(target)
	}
	op, err := decodeAdminMutation(route, raw)
	if err != nil {
		return nil, err
	}
	snapshot, err := op.plan(e, e.Snapshot.ControllerID, raw, now, recovery)
	if err != nil {
		return nil, err
	}
	return source.Canonical(snapshot)
}

// SignProjectPlan is for the offline owner only. Recompute the complete plan
// from the owner's retained request, including the original route after expiry.
func SignProjectPlan(previous, seed []byte, target string, request, pending []byte, now time.Time) ([]byte, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("issuer seed required")
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	issuer := key.Public().(ed25519.PublicKey)
	e, err := verifySecurityEnvelope(previous, issuer, 1)
	if err != nil {
		return nil, err
	}
	plan, err := projectPlan(e, target, request, now, true)
	if err != nil {
		return nil, err
	}
	var result adminResult
	var snapshot securitySnapshot
	if decodeSecurityObject(pending, &result) != nil || (result.State != "pending-signature" && result.State != "pending-publication") ||
		!bytes.Equal(result.Snapshot, plan) || result.PlannedSnapshotDigest != sha256Hex(plan) ||
		decodeSecurityObject(plan, &snapshot) != nil || result.OperationID != snapshot.OperationID || result.SecurityEpoch != snapshot.Epoch {
		return nil, errors.New("pending operation differs from owner intent")
	}
	witness, err := source.Canonical(securityEnvelope{"codevium.security-witness/v1", ed25519.Sign(key, plan), snapshot})
	if err != nil {
		return nil, err
	}
	return source.Canonical(map[string]any{"schema": "codevium.admin-publication/v1", "issuer_public_key": issuer, "minimum_epoch": e.Snapshot.Epoch,
		"previous": previous, "witness": witness, "witness_directory": "/var/db/codevium/state/witness"})
}
