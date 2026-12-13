// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
)

const projectAdminRoute = "/v1/admin/projects"

type adminProjectMembership struct {
	Actions                 []string `json:"actions"`
	ExpectedCredentialEpoch int64    `json:"expected_credential_epoch"`
	PrincipalID             string   `json:"principal_id"`
}
type adminProjectRequest struct {
	Charter               charter                  `json:"charter"`
	ExpectedSecurityEpoch int64                    `json:"expected_security_epoch"`
	ExpiresUnix           int64                    `json:"expires_unix"`
	Memberships           []adminProjectMembership `json:"memberships"`
	Name                  string                   `json:"name"`
	ProjectID             string                   `json:"project_id"`
	QuotaBytes            int64                    `json:"quota_bytes"`
	RequestID             string                   `json:"request_id"`
	Schema                string                   `json:"schema"`
	SourceProfile         string                   `json:"source_profile"`
}

func validAdminProjectShape(r adminProjectRequest) bool {
	if r.Schema != "codevium.admin.project-create/v1" || !source.ValidID(r.RequestID, 32) || !source.ValidID(r.ProjectID, 32) || r.ExpectedSecurityEpoch < 1 || r.ExpectedSecurityEpoch == math.MaxInt64 || r.ExpiresUnix <= 0 || !utf8.ValidString(r.Name) || len(r.Name) < 1 || len(r.Name) > 128 || strings.ContainsRune(r.Name, 0) || r.SourceProfile != source.ServerSourceProfile || r.QuotaBytes <= 0 || !validRevisionGrant(r.Charter) || !knownActions(r.Charter.Actions, false) || !installCharterBound(r.Charter) || len(r.Memberships) < 1 || len(r.Memberships) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, m := range r.Memberships {
		if !source.ValidID(m.PrincipalID, 32) || seen[m.PrincipalID] || m.ExpectedCredentialEpoch < 1 || len(m.Actions) < 1 || !knownActions(m.Actions, false) || !subsetActions(m.Actions, r.Charter.Actions) {
			return false
		}
		seen[m.PrincipalID] = true
	}
	return true
}
func decodeAdminProject(raw []byte) (adminProjectRequest, error) {
	var r adminProjectRequest
	if len(raw) > 65536 || decodeSecurityObject(raw, &r) != nil || !validAdminProjectShape(r) {
		return r, errors.New("invalid project creation")
	}
	return r, nil
}
func adminDigest(actor, route string, raw []byte) string {
	b, _ := source.Canonical(struct {
		Body      []byte `json:"body"`
		Method    string `json:"method"`
		Principal string `json:"principal"`
		Route     string `json:"route"`
	}{raw, "POST", actor, route})
	return sha256Hex(b)
}

func planAdminProject(current securityEnvelope, r adminProjectRequest, actor string, raw []byte, now time.Time) (securitySnapshot, error) {
	s := current.Snapshot
	deny := errors.New("project authority rejected")
	if !validAdminProjectShape(r) || r.ExpiresUnix <= now.Unix() || r.ExpectedSecurityEpoch != s.Epoch || s.Epoch == math.MaxInt64 {
		return s, deny
	}
	roots, err := adminRoots(s.Registry, now)
	if err != nil {
		return s, deny
	}
	var controller registryPrincipal
	principals := map[string]registryPrincipal{}
	for _, p := range s.Registry.Principals {
		principals[p.PrincipalID] = p
		if p.PrincipalID == actor {
			controller = p
		}
	}
	if controller.Class != "controller" || controller.Revoked || validateAdminPrincipal(controller, roots, now) != nil || !slices.Contains(controller.GlobalActions, "server:projects:create") || !slices.Contains(controller.GlobalActions, "server:recover") {
		return s, deny
	}
	standing := controller.ControllerCharter
	if int64(len(s.Registry.Projects)) >= standing.MaxTotalProjects || r.QuotaBytes > standing.MaxProjectQuotaBytes || r.Charter.Deadline <= now.Unix() || r.Charter.Deadline > standing.Deadline || !subsetActions(r.Charter.Actions, standing.ProjectActions) {
		return s, deny
	}
	for _, p := range s.Registry.Projects {
		if p.ID == r.ProjectID {
			return s, deny
		}
	}
	for _, m := range r.Memberships {
		p, ok := principals[m.PrincipalID]
		if !ok || p.Revoked || p.CredentialEpoch != m.ExpectedCredentialEpoch || validateAdminPrincipal(p, roots, now) != nil {
			return s, deny
		}
	}
	s.Registry.Projects = slices.Clone(s.Registry.Projects)
	s.Registry.Memberships = slices.Clone(s.Registry.Memberships)
	s.Registry.Projects = append(s.Registry.Projects, registryProject{AuthorityVersion: 1, PolicyEpoch: 1, Charter: r.Charter, ID: r.ProjectID, Name: r.Name, QuotaBytes: r.QuotaBytes, SourceProfile: r.SourceProfile})
	slices.SortFunc(s.Registry.Projects, func(a, b registryProject) int { return strings.Compare(a.ID, b.ID) })
	for _, m := range r.Memberships {
		s.Registry.Memberships = append(s.Registry.Memberships, registryMembership{Actions: m.Actions, Epoch: 1, PrincipalID: m.PrincipalID, ProjectID: r.ProjectID})
	}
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
	s.BodyDigest = adminDigest(actor, projectAdminRoute, raw)
	encoded, err := source.Canonical(securityEnvelope{Schema: "codevium.security-witness/v1", Signature: make([]byte, 64), Snapshot: s})
	if err != nil || len(encoded) > 16<<20 {
		return s, deny
	}
	return s, nil
}

// The common lifecycle accepts only one of the supported typed source operations.
// Callers cannot supply a registry, plan, route, SQL callback, or signer.
type adminMutation struct {
	principal adminPrincipalRequest
	project   *adminProjectRequest
	authority *adminAuthorityRequest
	target    string
}

func decodeAdminMutation(route string, raw []byte) (adminMutation, error) {
	if target, ok := authorityProject(route); ok {
		r, err := decodeAdminAuthority(raw)
		return adminMutation{authority: &r, target: target}, err
	}
	if route == projectAdminRoute {
		r, err := decodeAdminProject(raw)
		return adminMutation{project: &r}, err
	}
	if route != principalAdminRoute {
		return adminMutation{}, errors.New("unsupported Admin route")
	}
	r, err := decodeAdminPrincipal(raw)
	return adminMutation{principal: r}, err
}
func (op adminMutation) identity() adminPrincipalRequest {
	if op.authority != nil {
		r := op.authority
		return adminPrincipalRequest{RequestID: r.RequestID, ExpectedSecurityEpoch: r.ExpectedSecurityEpoch, ExpiresUnix: r.ExpiresUnix}
	}
	if op.project == nil {
		return op.principal
	}
	r := op.project
	return adminPrincipalRequest{RequestID: r.RequestID, ExpectedSecurityEpoch: r.ExpectedSecurityEpoch, ExpiresUnix: r.ExpiresUnix}
}
func (op adminMutation) route() string {
	if op.authority != nil {
		return adminAuthorityRoute(op.target)
	}
	if op.project != nil {
		return projectAdminRoute
	}
	return principalAdminRoute
}
func (op adminMutation) action() string {
	if op.authority != nil {
		return "project:authority"
	}
	if op.project != nil {
		return "server:projects:create"
	}
	return "server:principals:manage"
}
func adminActionAllowed(action string, actions []string) bool {
	// server:recover is the TLS connection-purpose state, before a route is
	// known. Recovery itself is additionally required by authorize in all cases.
	if action == "server:recover" {
		return slices.Contains(actions, "server:principals:manage") || slices.Contains(actions, "server:projects:create")
	}
	if action == "" {
		action = "server:principals:manage"
	}
	return slices.Contains(actions, action)
}
func (op adminMutation) plan(current securityEnvelope, actor string, raw []byte, now time.Time, recovery bool) (securitySnapshot, error) {
	if op.authority != nil {
		r := *op.authority
		if recovery {
			r.ExpiresUnix = now.Add(time.Second).Unix()
		}
		return planAdminAuthority(current, r, op.target, actor, raw, now)
	}
	if op.project != nil {
		r := *op.project
		if recovery {
			r.ExpiresUnix = now.Add(time.Second).Unix()
		}
		return planAdminProject(current, r, actor, raw, now)
	}
	r := op.principal
	if recovery {
		r.ExpiresUnix = now.Add(time.Second).Unix()
	}
	return planAdminPrincipal(current, r, actor, raw, now)
}
func (op adminMutation) apply(ctx context.Context, tx pgx.Tx, e securityEnvelope, previous ...securityEnvelope) error {
	if op.authority != nil {
		if len(previous) != 1 {
			return fault(503, "recovering")
		}
		return applyAdminAuthority(ctx, tx, *op.authority, op.target, previous[0], e)
	}
	if op.project == nil {
		return applyAdminPrincipal(ctx, tx, op.principal, e)
	}
	return applyAdminProject(ctx, tx, *op.project, e)
}

func applyAdminProject(ctx context.Context, tx pgx.Tx, r adminProjectRequest, e securityEnvelope) error {
	// The signed plan was freshly re-derived before entry. Projection checks after
	// these inserts bind every public authority row to that exact signed successor.
	body, _ := source.Canonical(r.Charter)
	policy := source.ID("policy", body)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO codevium.projects(id,name,source_profile) VALUES($1,$2,$3)`, []any{r.ProjectID, r.Name, r.SourceProfile}},
		{`INSERT INTO codevium.policies(project_id,id,body) VALUES($1,$2,$3)`, []any{r.ProjectID, policy, body}},
		{`INSERT INTO codevium.project_authority(project_id,version,policy_epoch,charter_id) VALUES($1,1,1,$2)`, []any{r.ProjectID, policy}},
		{`INSERT INTO codevium.project_usage(project_id,limit_bytes) VALUES($1,$2)`, []any{r.ProjectID, r.QuotaBytes}},
		{`INSERT INTO codevium.project_queue(project_id,active_limit) VALUES($1,1)`, []any{r.ProjectID}},
	} {
		tag, err := tx.Exec(ctx, q.sql, q.args...)
		if err != nil || tag.RowsAffected() != 1 {
			return fault(503, "recovering")
		}
	}
	principals := map[string]registryPrincipal{}
	for _, p := range e.Snapshot.Registry.Principals {
		principals[p.PrincipalID] = p
	}
	for _, m := range r.Memberships {
		p := principals[m.PrincipalID]
		cert, err := publicCertificate(p.CertificatePEM)
		if err != nil {
			return fault(503, "recovering")
		}
		tag, err := tx.Exec(ctx, `INSERT INTO codevium.memberships(project_id,principal_id,epoch,revoked,actions) SELECT $1,id,1,false,$2 FROM codevium.principals WHERE id=$3 AND credential_epoch=$4 AND NOT revoked`, r.ProjectID, m.Actions, m.PrincipalID, m.ExpectedCredentialEpoch)
		if err != nil || tag.RowsAffected() != 1 {
			return fault(503, "recovering")
		}
		tag, err = tx.Exec(ctx, `INSERT INTO codevium.project_keys(project_id,principal_id,credential_epoch,revoked,certificate,evidence_key) SELECT $1,id,credential_epoch,false,certificate,evidence_key FROM codevium.principals WHERE id=$2 AND credential_epoch=$3 AND NOT revoked AND certificate=$4 AND evidence_key IS NOT DISTINCT FROM $5`, r.ProjectID, m.PrincipalID, m.ExpectedCredentialEpoch, cert.Raw, p.EvidencePublicKey)
		if err != nil || tag.RowsAffected() != 1 {
			return fault(503, "recovering")
		}
	}
	return nil
}

// Filesystem IO may outlive authority. Before acknowledging a project pending
// phase, re-read DB time and re-derive the immutable plan under current grants.
func (a *Admin) revalidateProjectPending(ctx context.Context, tx pgx.Tx, st *adminState, certs []*x509.Certificate, op adminMutation, raw, plan []byte) error {
	if op.project == nil && op.authority == nil {
		return nil
	}
	if err := a.authorize(ctx, tx, st, certs); err != nil {
		return err
	}
	if err := op.checkUsage(ctx, tx, st.current); err != nil {
		return err
	}
	fresh, err := op.plan(st.current, st.actor, raw, st.now, true)
	if err != nil {
		return fault(409, "authority-rejected")
	}
	encoded, _ := source.Canonical(fresh)
	if !bytes.Equal(encoded, plan) {
		return fault(503, "recovering")
	}
	return nil
}
