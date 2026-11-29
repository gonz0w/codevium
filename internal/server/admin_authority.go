// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"errors"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
	"math"
	"slices"
	"strings"
	"time"
)

type adminAuthorityMembership struct {
	Actions                 []string `json:"actions"`
	ExpectedCredentialEpoch int64    `json:"expected_credential_epoch"`
	ExpectedMembershipEpoch int64    `json:"expected_membership_epoch"`
	PrincipalID             string   `json:"principal_id"`
	Revoked                 bool     `json:"revoked"`
}
type adminAuthorityRequest struct {
	Charter                *charter                   `json:"charter"`
	ExpectedProjectVersion int64                      `json:"expected_project_version"`
	ExpectedSecurityEpoch  int64                      `json:"expected_security_epoch"`
	ExpiresUnix            int64                      `json:"expires_unix"`
	Memberships            []adminAuthorityMembership `json:"memberships"`
	QuotaBytes             *int64                     `json:"quota_bytes"`
	RequestID              string                     `json:"request_id"`
	Schema                 string                     `json:"schema"`
}

func adminAuthorityRoute(project string) string {
	return projectAdminRoute + "/" + project + "/authority"
}
func authorityProject(route string) (string, bool) {
	if !strings.HasPrefix(route, projectAdminRoute+"/") || !strings.HasSuffix(route, "/authority") {
		return "", false
	}
	project := strings.TrimSuffix(strings.TrimPrefix(route, projectAdminRoute+"/"), "/authority")
	return project, source.ValidID(project, 32)
}
func validAdminAuthorityShape(r adminAuthorityRequest) bool {
	if r.Schema != "codevium.admin.project-authority/v1" || !source.ValidID(r.RequestID, 32) || r.ExpectedProjectVersion < 1 || r.ExpectedSecurityEpoch < 1 || r.ExpectedSecurityEpoch == math.MaxInt64 || r.ExpiresUnix <= 0 || r.Memberships == nil || len(r.Memberships) > 32 || r.QuotaBytes != nil && *r.QuotaBytes <= 0 || r.Charter != nil && (!validRevisionGrant(*r.Charter) || !knownActions(r.Charter.Actions, false) || !installCharterBound(*r.Charter)) {
		return false
	}
	seen := map[string]bool{}
	for _, m := range r.Memberships {
		if !source.ValidID(m.PrincipalID, 32) || seen[m.PrincipalID] || m.ExpectedCredentialEpoch < 1 || m.ExpectedMembershipEpoch < 0 || !knownActions(m.Actions, false) {
			return false
		}
		seen[m.PrincipalID] = true
	}
	return true
}
func decodeAdminAuthority(raw []byte) (adminAuthorityRequest, error) {
	var r adminAuthorityRequest
	if len(raw) > 65536 || decodeSecurityObject(raw, &r) != nil || !validAdminAuthorityShape(r) {
		return r, errors.New("invalid project authority request")
	}
	return r, nil
}

// Scoped authority is obtained from the current signed target membership AND
// charter, not a global action, requested grant, or another project's authority.
func scopedAdminAuthority(registry securityRegistry, actor, target string, now time.Time) bool {
	for _, p := range registry.Projects {
		if target != "" && p.ID != target {
			continue
		}
		if !validRevisionGrant(p.Charter) || !knownActions(p.Charter.Actions, false) || p.Charter.Deadline <= now.Unix() || !slices.Contains(p.Charter.Actions, "project:authority") {
			continue
		}
		for _, m := range registry.Memberships {
			if m.ProjectID == p.ID && m.PrincipalID == actor && !m.Revoked && slices.Contains(m.Actions, "project:authority") {
				return true
			}
		}
	}
	return false
}
func planAdminAuthority(current securityEnvelope, r adminAuthorityRequest, target, actor string, raw []byte, now time.Time) (securitySnapshot, error) {
	s := current.Snapshot
	deny := errors.New("project authority rejected")
	if !source.ValidID(target, 32) || !validAdminAuthorityShape(r) || r.ExpiresUnix <= now.Unix() || r.ExpectedSecurityEpoch != s.Epoch || s.Epoch == math.MaxInt64 {
		return s, deny
	}
	roots, err := adminRoots(s.Registry, now)
	if err != nil {
		return s, deny
	}
	principals := map[string]registryPrincipal{}
	for _, p := range s.Registry.Principals {
		principals[p.PrincipalID] = p
	}
	controller := principals[actor]
	if controller.Class != "controller" || controller.Revoked || validateAdminPrincipal(controller, roots, now) != nil || !slices.Contains(controller.GlobalActions, "server:recover") || !scopedAdminAuthority(s.Registry, actor, target, now) {
		return s, deny
	}
	index := slices.IndexFunc(s.Registry.Projects, func(p registryProject) bool { return p.ID == target })
	if index < 0 {
		return s, deny
	}
	old := s.Registry.Projects[index]
	next := old
	standing := controller.ControllerCharter
	if old.AuthorityVersion != r.ExpectedProjectVersion || old.AuthorityVersion == math.MaxInt64 {
		return s, deny
	}
	policyChanged := false
	if r.Charter != nil {
		a, _ := source.Canonical(old.Charter)
		b, _ := source.Canonical(*r.Charter)
		if !bytes.Equal(a, b) {
			if r.Charter.Deadline <= now.Unix() || r.Charter.Deadline > standing.Deadline || !subsetActions(r.Charter.Actions, standing.ProjectActions) {
				return s, deny
			}
			next.Charter = *r.Charter
			policyChanged = true
		}
	}
	if r.QuotaBytes != nil && *r.QuotaBytes != old.QuotaBytes {
		if *r.QuotaBytes > standing.MaxProjectQuotaBytes {
			return s, deny
		}
		next.QuotaBytes = *r.QuotaBytes
		policyChanged = true
	}
	if policyChanged {
		if old.PolicyEpoch == math.MaxInt64 {
			return s, deny
		}
		next.PolicyEpoch++
	}
	members := slices.Clone(s.Registry.Memberships)
	changed := policyChanged
	for _, patch := range r.Memberships {
		p, ok := principals[patch.PrincipalID]
		if !ok || p.CredentialEpoch != patch.ExpectedCredentialEpoch {
			return s, deny
		}
		// Removal may retain a revoked/expired public identity. A nonrevoked grant
		// always requires its current trusted certificate and standing delegation.
		if patch.Revoked {
			if _, err := publicCertificate(p.CertificatePEM); err != nil {
				return s, deny
			}
		} else if p.Revoked || validateAdminPrincipal(p, roots, now) != nil || !subsetActions(patch.Actions, next.Charter.Actions) || !subsetActions(patch.Actions, standing.ProjectActions) {
			return s, deny
		}
		i := slices.IndexFunc(members, func(m registryMembership) bool { return m.ProjectID == target && m.PrincipalID == patch.PrincipalID })
		if i < 0 {
			if patch.ExpectedMembershipEpoch != 0 {
				return s, deny
			}
			members = append(members, registryMembership{ProjectID: target, PrincipalID: patch.PrincipalID, Epoch: 1, Revoked: patch.Revoked, Actions: patch.Actions})
			changed = true
			continue
		}
		m := members[i]
		if patch.ExpectedMembershipEpoch == 0 || patch.ExpectedMembershipEpoch != m.Epoch {
			return s, deny
		}
		if m.Revoked != patch.Revoked || !slices.Equal(m.Actions, patch.Actions) {
			if m.Epoch == math.MaxInt64 {
				return s, deny
			}
			m.Epoch++
			m.Revoked = patch.Revoked
			m.Actions = patch.Actions
			members[i] = m
			changed = true
		}
	}
	if !changed {
		return s, deny
	}
	for _, m := range members {
		if m.ProjectID == target && !m.Revoked && !subsetActions(m.Actions, next.Charter.Actions) {
			return s, deny
		}
	}
	next.AuthorityVersion++
	s.Registry.Projects = slices.Clone(s.Registry.Projects)
	s.Registry.Projects[index] = next
	s.Registry.Memberships = members
	slices.SortFunc(s.Registry.Memberships, func(a, b registryMembership) int {
		if a.ProjectID != b.ProjectID {
			return strings.Compare(a.ProjectID, b.ProjectID)
		}
		return strings.Compare(a.PrincipalID, b.PrincipalID)
	})
	parent, _ := source.Canonical(current)
	s.Previous = sha256Hex(parent)
	s.Epoch++
	s.OperationID = r.RequestID
	s.ControllerID = actor
	s.BodyDigest = adminDigest(actor, adminAuthorityRoute(target), raw)
	encoded, err := source.Canonical(securityEnvelope{Schema: "codevium.security-witness/v1", Signature: make([]byte, 64), Snapshot: s})
	if err != nil || len(encoded) > 16<<20 {
		return s, deny
	}
	return s, nil
}
func (op adminMutation) checkUsage(ctx context.Context, tx pgx.Tx, current securityEnvelope) error {
	if op.authority == nil {
		return nil
	}
	var old registryProject
	found := false
	for _, p := range current.Snapshot.Registry.Projects {
		if p.ID == op.target {
			old = p
			found = true
		}
	}
	if !found {
		return fault(409, "authority-rejected")
	}
	var limit, used, reserved int64
	if err := tx.QueryRow(ctx, `SELECT limit_bytes,used_bytes,reserved_bytes FROM codevium.project_usage WHERE project_id=$1 FOR UPDATE`, op.target).Scan(&limit, &used, &reserved); err != nil || limit != old.QuotaBytes || used < 0 || reserved < 0 || used > math.MaxInt64-reserved {
		return fault(503, "recovering")
	}
	requested := old.QuotaBytes
	if op.authority.QuotaBytes != nil {
		requested = *op.authority.QuotaBytes
	}
	if requested <= 0 || used+reserved > requested {
		return fault(409, "authority-rejected")
	}
	return nil
}
func findAdminProject(e securityEnvelope, target string) (registryProject, bool) {
	for _, p := range e.Snapshot.Registry.Projects {
		if p.ID == target {
			return p, true
		}
	}
	return registryProject{}, false
}
func applyAdminAuthority(ctx context.Context, tx pgx.Tx, r adminAuthorityRequest, target string, previous, next securityEnvelope) error {
	old, ok := findAdminProject(previous, target)
	updated, exists := findAdminProject(next, target)
	if !ok || !exists {
		return fault(503, "recovering")
	}
	exec := func(sql string, args ...any) error {
		tag, err := tx.Exec(ctx, sql, args...)
		if err != nil || tag.RowsAffected() != 1 {
			return fault(503, "recovering")
		}
		return nil
	}
	oldBody, _ := source.Canonical(old.Charter)
	body, _ := source.Canonical(updated.Charter)
	policy := source.ID("policy", body)
	if !bytes.Equal(oldBody, body) {
		tag, err := tx.Exec(ctx, `INSERT INTO codevium.policies(project_id,id,body) VALUES($1,$2,$3) ON CONFLICT(project_id,id) DO NOTHING`, target, policy, body)
		if err != nil || tag.RowsAffected() > 1 {
			return fault(503, "recovering")
		}
		if tag.RowsAffected() == 0 {
			var retained []byte
			if err := tx.QueryRow(ctx, `SELECT body FROM codevium.policies WHERE project_id=$1 AND id=$2`, target, policy).Scan(&retained); err != nil || !bytes.Equal(retained, body) {
				return fault(503, "recovering")
			}
		}
	}
	if err := exec(`UPDATE codevium.project_usage SET limit_bytes=$1 WHERE project_id=$2 AND limit_bytes=$3 AND used_bytes>=0 AND reserved_bytes>=0 AND used_bytes<=$1 AND reserved_bytes<=$1-used_bytes`, updated.QuotaBytes, target, old.QuotaBytes); err != nil {
		return err
	}
	if err := exec(`UPDATE codevium.project_authority SET version=$1,policy_epoch=$2,charter_id=$3 WHERE project_id=$4 AND version=$5 AND policy_epoch=$6 AND charter_id=$7`, updated.AuthorityVersion, updated.PolicyEpoch, policy, target, r.ExpectedProjectVersion, old.PolicyEpoch, source.ID("policy", oldBody)); err != nil {
		return err
	}
	principals := map[string]registryPrincipal{}
	for _, p := range next.Snapshot.Registry.Principals {
		principals[p.PrincipalID] = p
	}
	for _, patch := range r.Memberships {
		var m registryMembership
		for _, candidate := range next.Snapshot.Registry.Memberships {
			if candidate.ProjectID == target && candidate.PrincipalID == patch.PrincipalID {
				m = candidate
			}
		}
		if m.Epoch == patch.ExpectedMembershipEpoch {
			continue
		}
		p := principals[patch.PrincipalID]
		cert, err := publicCertificate(p.CertificatePEM)
		if err != nil {
			return fault(503, "recovering")
		}
		if patch.ExpectedMembershipEpoch == 0 {
			err = exec(`INSERT INTO codevium.memberships(project_id,principal_id,epoch,revoked,actions) SELECT $1,id,1,$2,$3 FROM codevium.principals WHERE id=$4 AND credential_epoch=$5`, target, m.Revoked, m.Actions, m.PrincipalID, patch.ExpectedCredentialEpoch)
		} else {
			err = exec(`UPDATE codevium.memberships m SET epoch=$1,revoked=$2,actions=$3 FROM codevium.principals p WHERE m.project_id=$4 AND m.principal_id=$5 AND m.epoch=$6 AND p.id=m.principal_id AND p.credential_epoch=$7`, m.Epoch, m.Revoked, m.Actions, target, m.PrincipalID, patch.ExpectedMembershipEpoch, patch.ExpectedCredentialEpoch)
		}
		if err != nil {
			return err
		}
		revoked := m.Revoked || p.Revoked
		if patch.ExpectedMembershipEpoch == 0 {
			err = exec(`INSERT INTO codevium.project_keys(project_id,principal_id,credential_epoch,revoked,certificate,evidence_key) SELECT $1,id,credential_epoch,$2,certificate,evidence_key FROM codevium.principals WHERE id=$3 AND credential_epoch=$4 AND certificate=$5 AND evidence_key IS NOT DISTINCT FROM $6`, target, revoked, m.PrincipalID, p.CredentialEpoch, cert.Raw, p.EvidencePublicKey)
		} else {
			err = exec(`UPDATE codevium.project_keys k SET credential_epoch=p.credential_epoch,revoked=$1,certificate=p.certificate,evidence_key=p.evidence_key FROM codevium.principals p WHERE k.project_id=$2 AND k.principal_id=$3 AND k.credential_epoch=$4 AND p.id=k.principal_id AND p.credential_epoch=$4 AND p.certificate=$5 AND p.evidence_key IS NOT DISTINCT FROM $6`, revoked, target, m.PrincipalID, p.CredentialEpoch, cert.Raw, p.EvidencePublicKey)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func supportedAdminRoute(route string) bool {
	if route == principalAdminRoute || route == projectAdminRoute {
		return true
	}
	_, ok := authorityProject(route)
	return ok
}
func adminStateActionAllowed(st *adminState, actions []string) bool {
	if st.action == "project:authority" {
		return source.ValidID(st.target, 32) && scopedAdminAuthority(st.current.Snapshot.Registry, st.actor, st.target, st.now)
	}
	if adminActionAllowed(st.action, actions) {
		return true
	}
	return st.action == "server:recover" && scopedAdminAuthority(st.current.Snapshot.Registry, st.actor, "", st.now)
}
