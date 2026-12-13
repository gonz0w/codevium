// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
)

// Compare current security projections only. Operational usage/queue/work may
// have advanced since the signed snapshot and are never reset by enrollment.
func expectedAdminProjection(e securityEnvelope) (map[string][][]any, error) {
	r := e.Snapshot.Registry
	p := map[string][][]any{"roots": {}, "principals": {}, "projects": {}, "memberships": {}, "keys": {}, "authority": {}}
	principals := map[string]registryPrincipal{}
	for _, root := range r.Roots {
		cert, err := publicCertificate(root.CertificatePEM)
		if err != nil {
			return nil, err
		}
		p["roots"] = append(p["roots"], []any{root.RootID, hex.EncodeToString(cert.Raw), root.RootEpoch, root.Revoked})
	}
	for _, v := range r.Principals {
		cert, err := publicCertificate(v.CertificatePEM)
		if err != nil {
			return nil, err
		}
		var evidence, standing any
		if v.EvidencePublicKey != nil {
			evidence = hex.EncodeToString(v.EvidencePublicKey)
		}
		if v.ControllerCharter != nil {
			b, err := source.Canonical(v.ControllerCharter)
			if err != nil {
				return nil, err
			}
			standing = hex.EncodeToString(b)
		}
		principals[v.PrincipalID] = v
		p["principals"] = append(p["principals"], []any{v.PrincipalID, v.Class, v.Fingerprint, hex.EncodeToString(cert.Raw), v.CredentialEpoch, v.Revoked, time.Unix(v.NotAfter, 0).UTC().Format("2006-01-02T15:04:05.000000Z"), evidence, v.GlobalActions, standing})
	}
	for _, v := range r.Projects {
		body, err := source.Canonical(v.Charter)
		if err != nil {
			return nil, err
		}
		p["projects"] = append(p["projects"], []any{v.ID, v.Name, v.SourceProfile})
		p["authority"] = append(p["authority"], []any{v.ID, v.AuthorityVersion, v.PolicyEpoch, source.ID("policy", body), hex.EncodeToString(body), v.QuotaBytes})
	}
	for _, m := range r.Memberships {
		principal, ok := principals[m.PrincipalID]
		if !ok {
			return nil, errors.New("missing membership principal")
		}
		p["memberships"] = append(p["memberships"], []any{m.ProjectID, m.PrincipalID, m.Epoch, m.Revoked, m.Actions})
		p["keys"] = append(p["keys"], []any{m.ProjectID, m.PrincipalID, principal.CredentialEpoch, m.Revoked || principal.Revoked, true, true})
	}
	return p, nil
}

func verifyAdminProjection(ctx context.Context, tx pgx.Tx, e securityEnvelope) error {
	expected, err := expectedAdminProjection(e)
	if err != nil {
		return err
	}
	want, err := source.Canonical(expected)
	if err != nil {
		return err
	}
	var raw []byte
	if err = tx.QueryRow(ctx, adminProjectionSQL).Scan(&raw); err != nil || len(raw) == 0 || len(raw) > 16<<20 {
		return errors.New("security projection unavailable")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var got map[string]any
	if err = d.Decode(&got); err != nil {
		return err
	}
	actual, err := source.Canonical(got)
	if err != nil || !bytes.Equal(actual, want) {
		return errors.New("SQL authority differs from current signed registry")
	}
	return nil
}

const adminProjectionSQL = `SELECT CASE WHEN octet_length(p::text)<=16777216 THEN convert_to(p::text,'UTF8') END FROM (SELECT jsonb_build_object(
 'roots',(SELECT COALESCE(jsonb_agg(jsonb_build_array(id,encode(certificate,'hex'),epoch,revoked) ORDER BY id),'[]') FROM codevium.trust_roots),
 'principals',(SELECT COALESCE(jsonb_agg(jsonb_build_array(id,class,cert_sha256,encode(certificate,'hex'),credential_epoch,revoked,to_char(not_after AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),encode(evidence_key,'hex'),global_actions,encode(controller_charter,'hex')) ORDER BY id),'[]') FROM codevium.principals),
 'projects',(SELECT COALESCE(jsonb_agg(jsonb_build_array(id,name,source_profile) ORDER BY id),'[]') FROM codevium.projects),
 'memberships',(SELECT COALESCE(jsonb_agg(jsonb_build_array(project_id,principal_id,epoch,revoked,actions) ORDER BY project_id,principal_id),'[]') FROM codevium.memberships),
 'keys',(SELECT COALESCE(jsonb_agg(jsonb_build_array(k.project_id,k.principal_id,k.credential_epoch,k.revoked,k.certificate=p.certificate,k.evidence_key IS NOT DISTINCT FROM p.evidence_key) ORDER BY k.project_id,k.principal_id),'[]') FROM codevium.project_keys k LEFT JOIN codevium.principals p ON p.id=k.principal_id),
 'authority',(SELECT COALESCE(jsonb_agg(jsonb_build_array(a.project_id,a.version,a.policy_epoch,a.charter_id,encode(p.body,'hex'),u.limit_bytes) ORDER BY a.project_id),'[]') FROM codevium.project_authority a LEFT JOIN codevium.policies p ON p.project_id=a.project_id AND p.id=a.charter_id LEFT JOIN codevium.project_usage u ON u.project_id=a.project_id)
 ) p) registry`
