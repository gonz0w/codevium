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

// FinishFreshInstall is a private maintenance boundary, never a public route or
// automatic API-start side effect. Source availability is not authority to run
// it against an unqualified DB or an unadmitted recovery destination.
func FinishFreshInstall(ctx context.Context, conn *pgx.Conn, directory string, c FreshInstall) (InstallStatus, error) {
	r, err := installStatus(c)
	r.State = "unknown"
	if err != nil {
		return r, err
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return r, errors.New("installation finish transaction unavailable")
	}
	return finishFreshInstall(ctx, tx, directory, c, r)
}

func finishFreshInstall(ctx context.Context, tx pgx.Tx, directory string, c FreshInstall, r InstallStatus) (InstallStatus, error) {
	defer rollback(tx)
	if _, err := tx.Exec(ctx, `SET LOCAL search_path=pg_catalog; SET LOCAL lock_timeout='1000'; SET LOCAL statement_timeout='30000'; SET LOCAL idle_in_transaction_session_timeout='30000'`); err != nil {
		return r, err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(713893453291)`); err != nil {
		return r, err
	}
	var safe bool
	if err := tx.QueryRow(ctx, `SELECT `+installerRolePredicate+` FROM pg_roles i WHERE i.rolname=current_user`).Scan(&safe); err != nil || !safe {
		return r, errors.New("unsafe installer/runtime role separation")
	}
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE codevium_admin`); err != nil {
		return r, err
	}
	// Global lock order is DB anchor, application authority, then witness flock.
	// Both fresh activation and exact-active replay follow the same order.
	var nonce, anchorDigest string
	var epoch int64
	var active bool
	if err := tx.QueryRow(ctx, `SELECT instance_nonce,security_epoch,COALESCE(snapshot_digest,''),active FROM codevium_anchor.runtime WHERE singleton FOR UPDATE`).Scan(&nonce, &epoch, &anchorDigest, &active); err != nil {
		return r, err
	}
	var metaNonce, incarnation, digest, mode string
	var metaEpoch int64
	var version int
	var pending *string
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT schema_version,activation_nonce,resource_incarnation,security_epoch,snapshot_digest,mode,pending_security_operation,clock_timestamp() FROM codevium.server_meta WHERE singleton FOR UPDATE`).Scan(&version, &metaNonce, &incarnation, &metaEpoch, &digest, &mode, &pending, &now); err != nil {
		return r, err
	}
	if nonce != c.ActivationNonce || metaNonce != nonce || incarnation != c.ResourceIncarnation || version != 2 || metaEpoch != 1 || digest != r.SnapshotDigest || pending != nil || (!active && (epoch != 0 || anchorDigest != "" || mode != "recovering")) || (active && (epoch != 1 || anchorDigest != digest || mode != "active")) {
		return r, errors.New("exact initial authority state unavailable")
	}
	var operation string
	var body, signature []byte
	if err := tx.QueryRow(ctx, `SELECT operation_id,body,signature FROM codevium.authority_snapshots WHERE epoch=1 AND digest=$1`, digest).Scan(&operation, &body, &signature); err != nil {
		return r, err
	}
	e, err := verifyInitialRegistry(c.Witness, c.IssuerPublicKey, c.OperationID, c.BodyDigest, now)
	if err != nil {
		r.AuthorityCurrent = false
	}
	if err != nil || operation != c.OperationID || !bytes.Equal(body, c.Witness) || !bytes.Equal(signature, e.Signature) {
		return r, errors.New("exact current initial security snapshot unavailable")
	}
	if active {
		r.State = "installed-active"
		return r, errors.New("exact activation already committed; use read-only inspect, never repeat finish")
	}
	if err = verifyInstalledRegistry(ctx, tx, e); err != nil {
		return r, err
	}
	var unused bool
	if err = tx.QueryRow(ctx, freshOperationalStateSQL).Scan(&unused); err != nil || !unused {
		return r, errors.New("fresh operational state not established; activation denied")
	}
	w, err := openInitialWitness(ctx, directory, c)
	if err != nil {
		return r, err
	}
	defer w.close()
	r.State = "installed-recovering"
	if err = w.publish(ctx); err != nil {
		return r, err
	}
	// The witness operation can wait on IO. Fresh DB time and the complete
	// authority are checked again before any conditional activation update.
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return r, err
	}
	if _, err = verifyInitialRegistry(c.Witness, c.IssuerPublicKey, c.OperationID, c.BodyDigest, now); err != nil {
		r.AuthorityCurrent = false
		return r, err
	}
	for _, q := range []string{
		`UPDATE codevium_anchor.runtime SET security_epoch=1,snapshot_digest=$2,active=true WHERE singleton AND instance_nonce=$1 AND security_epoch=0 AND snapshot_digest IS NULL AND NOT active`,
		`UPDATE codevium.server_meta SET mode='active' WHERE singleton AND activation_nonce=$1 AND snapshot_digest=$2 AND security_epoch=1 AND mode='recovering' AND pending_security_operation IS NULL`,
	} {
		tag, updateErr := tx.Exec(ctx, q, c.ActivationNonce, digest)
		if updateErr != nil || tag.RowsAffected() != 1 {
			return r, errors.New("conditional fresh activation failed")
		}
	}
	if err = tx.Commit(ctx); err != nil {
		r.State = "unknown"
		return r, errors.New("activation COMMIT unresolved; possibly active; inspect exact destination without retrying activation")
	}
	r.State = "installed-active"
	return r, nil
}

const freshOperationalStateSQL = `SELECT
 (SELECT count(*)=1 FROM codevium.authority_snapshots) AND
 (SELECT count(*)=400 AND bool_and(project_id IS NULL AND task_id IS NULL) FROM codevium.queue_slots) AND
 NOT EXISTS(SELECT 1 FROM codevium.security_operations UNION ALL SELECT 1 FROM codevium.blobs UNION ALL SELECT 1 FROM codevium.trees UNION ALL SELECT 1 FROM codevium.tree_entries UNION ALL SELECT 1 FROM codevium.objectives UNION ALL SELECT 1 FROM codevium.changes UNION ALL SELECT 1 FROM codevium.revisions UNION ALL SELECT 1 FROM codevium.revision_dependencies UNION ALL SELECT 1 FROM codevium.change_heads UNION ALL SELECT 1 FROM codevium.compositions UNION ALL SELECT 1 FROM codevium.tasks UNION ALL SELECT 1 FROM codevium.evidence UNION ALL SELECT 1 FROM codevium.plans UNION ALL SELECT 1 FROM codevium.intent_batches UNION ALL SELECT 1 FROM codevium.operations UNION ALL SELECT 1 FROM codevium.acceptances UNION ALL SELECT 1 FROM codevium.bindings UNION ALL SELECT 1 FROM codevium.requests UNION ALL SELECT 1 FROM codevium.events UNION ALL SELECT 1 FROM codevium.worker_facilities UNION ALL SELECT 1 FROM codevium.worker_allocations UNION ALL SELECT 1 FROM codevium.worker_transitions)`

// Compare every imported public authority/derived row, not just a digest column
// which could remain unchanged after an accidental partial maintenance edit.
func expectedInstalledRegistry(e securityEnvelope) map[string][][]any {
	p := map[string][][]any{}
	for _, root := range e.Snapshot.Registry.Roots {
		cert, _ := publicCertificate(root.CertificatePEM)
		p["roots"] = append(p["roots"], []any{root.RootID, hex.EncodeToString(cert.Raw), int64(1), false})
	}
	for _, r := range e.Snapshot.Registry.Principals {
		cert, _ := publicCertificate(r.CertificatePEM)
		var evidence, standing any
		if r.EvidencePublicKey != nil {
			evidence = hex.EncodeToString(r.EvidencePublicKey)
		}
		if r.ControllerCharter != nil {
			body, _ := source.Canonical(r.ControllerCharter)
			standing = hex.EncodeToString(body)
		}
		p["principals"] = append(p["principals"], []any{r.PrincipalID, r.Class, r.Fingerprint, hex.EncodeToString(cert.Raw), int64(1), false, cert.NotAfter.UTC().Format("2006-01-02T15:04:05.000000Z"), evidence, r.GlobalActions, standing})
	}
	for _, r := range e.Snapshot.Registry.Projects {
		body, _ := source.Canonical(r.Charter)
		id := source.ID("policy", body)
		p["projects"] = append(p["projects"], []any{r.ID, r.Name, r.SourceProfile})
		p["policies"] = append(p["policies"], []any{r.ID, id, hex.EncodeToString(body)})
		p["authority"] = append(p["authority"], []any{r.ID, int64(1), int64(1), id})
		p["usage"] = append(p["usage"], []any{r.ID, r.QuotaBytes, int64(0), int64(0)})
		p["queue"] = append(p["queue"], []any{r.ID, int64(0), int64(0), int64(1), int64(0)})
	}
	for _, r := range e.Snapshot.Registry.Memberships {
		p["memberships"] = append(p["memberships"], []any{r.ProjectID, r.PrincipalID, int64(1), false, r.Actions})
		// The principal collection already checks its exact DER/evidence key.
		// Compare derived bindings to those verified rows in SQL, avoiding up to
		//1024 copies of a 16-KiB certificate in the maintenance projection.
		p["keys"] = append(p["keys"], []any{r.ProjectID, r.PrincipalID, int64(1), false, true, true})
	}
	return p
}

func verifyInstalledRegistry(ctx context.Context, tx pgx.Tx, e securityEnvelope) error {
	expected, err := source.Canonical(expectedInstalledRegistry(e))
	if err != nil {
		return err
	}
	var raw []byte
	if err = tx.QueryRow(ctx, installedRegistrySQL).Scan(&raw); err != nil || len(raw) == 0 || len(raw) > 16<<20 {
		return errors.New("installed authority projection unavailable")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var actual map[string]any
	if err = d.Decode(&actual); err != nil {
		return errors.New("invalid installed authority projection")
	}
	canonical, err := source.Canonical(actual)
	if err != nil || !bytes.Equal(canonical, expected) {
		return errors.New("installed authority differs from signed initial registry")
	}
	return nil
}

// The byte guard rejects changed large authority before the driver allocates
// it; actual DB aggregation/resource gates remain separately required.
const installedRegistrySQL = `SELECT CASE WHEN octet_length(p::text)<=16777216 THEN convert_to(p::text,'UTF8') END FROM (SELECT jsonb_build_object(
 'roots',(SELECT jsonb_agg(jsonb_build_array(id,encode(certificate,'hex'),epoch,revoked) ORDER BY id) FROM codevium.trust_roots),
 'principals',(SELECT jsonb_agg(jsonb_build_array(id,class,cert_sha256,encode(certificate,'hex'),credential_epoch,revoked,to_char(not_after AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),encode(evidence_key,'hex'),global_actions,encode(controller_charter,'hex')) ORDER BY id) FROM codevium.principals),
 'projects',(SELECT jsonb_agg(jsonb_build_array(id,name,source_profile) ORDER BY id) FROM codevium.projects),
 'memberships',(SELECT jsonb_agg(jsonb_build_array(project_id,principal_id,epoch,revoked,actions) ORDER BY project_id,principal_id) FROM codevium.memberships),
 'keys',(SELECT jsonb_agg(jsonb_build_array(k.project_id,k.principal_id,k.credential_epoch,k.revoked,k.certificate=p.certificate,k.evidence_key IS NOT DISTINCT FROM p.evidence_key) ORDER BY k.project_id,k.principal_id) FROM codevium.project_keys k LEFT JOIN codevium.principals p ON p.id=k.principal_id),
 'policies',(SELECT jsonb_agg(jsonb_build_array(project_id,id,encode(body,'hex')) ORDER BY project_id,id) FROM codevium.policies),
 'authority',(SELECT jsonb_agg(jsonb_build_array(project_id,version,policy_epoch,charter_id) ORDER BY project_id) FROM codevium.project_authority),
 'usage',(SELECT jsonb_agg(jsonb_build_array(project_id,limit_bytes,used_bytes,reserved_bytes) ORDER BY project_id) FROM codevium.project_usage),
 'queue',(SELECT jsonb_agg(jsonb_build_array(project_id,ready,active,active_limit,last_ticket) ORDER BY project_id) FROM codevium.project_queue)
 ) p) registry`
