// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
)

// FreshInstall is installer-owned input. Nonce/incarnation are freshly generated
// and retained by the maintenance caller BEFORE it connects to the destination.
// It consumes public authority signed elsewhere; it never mints credentials.
type FreshInstall struct {
	ActivationNonce     string `json:"activation_nonce"`
	BodyDigest          string `json:"body_digest"`
	IssuerPublicKey     []byte `json:"issuer_public_key"`
	OperationID         string `json:"operation_id"`
	ResourceIncarnation string `json:"resource_incarnation"`
	SchemaDigest        string `json:"schema_digest"`
	Witness             []byte `json:"witness"`
}

// InstallStatus is a maintenance observation, never an acknowledged Admin
// request or an activation credential. Unknown COMMIT is retained as unknown.
type InstallStatus struct {
	AuthorityCurrent    bool   `json:"authority_current"`
	ActivationNonce     string `json:"activation_nonce"`
	OperationID         string `json:"operation_id"`
	ResourceIncarnation string `json:"resource_incarnation"`
	SnapshotDigest      string `json:"snapshot_digest"`
	State               string `json:"state"`
}

func FreshSchemaDigest() string { return sha256Hex([]byte(schemaSQL)) }

// PrepareFreshInstall creates only nonsecret installation identities. The caller
// must durably retain this complete input before StageFreshInstall is invoked.
func PrepareFreshInstall(c FreshInstall) (FreshInstall, error) {
	if c.ActivationNonce != "" || c.ResourceIncarnation != "" {
		return c, errors.New("installation identity already prepared")
	}
	nonce := make([]byte, 16)
	incarnation := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return c, err
	}
	if _, err := rand.Read(incarnation); err != nil {
		return c, err
	}
	c.ActivationNonce = hex.EncodeToString(nonce)
	c.ResourceIncarnation = hex.EncodeToString(incarnation)
	_, err := installStatus(c)
	return c, err
}

func ValidateFreshInstall(c FreshInstall) error { _, err := installStatus(c); return err }

func installStatus(c FreshInstall) (InstallStatus, error) {
	r := InstallStatus{ActivationNonce: c.ActivationNonce, OperationID: c.OperationID, ResourceIncarnation: c.ResourceIncarnation, SnapshotDigest: sha256Hex(c.Witness), State: "not-installed"}
	if !source.ValidID(c.ActivationNonce, 32) || !source.ValidID(c.ResourceIncarnation, 64) || c.SchemaDigest != FreshSchemaDigest() {
		return r, errors.New("invalid fresh installation identity or schema pin")
	}
	if _, err := verifyInitialRegistry(c.Witness, c.IssuerPublicKey, c.OperationID, c.BodyDigest, time.Now()); err != nil {
		return r, err
	}
	r.AuthorityCurrent = true
	return r, nil
}

// OpenInstaller is distinct from Open: only the explicitly provisioned, separate
// installer login may create the fresh schema. The runtime pool remains fixed to
// codevium_api. No role, password or DB is created here.
func OpenInstaller(ctx context.Context, c DatabaseConfig) (*pgx.Conn, error) {
	if c.User != "codevium_installer" {
		return nil, errors.New("invalid installer role")
	}
	// Reuse exactly the API's explicit verified TLS/SCRAM transport contract.
	runtime := c
	runtime.User = "codevium_api"
	cfg, err := poolConfig(runtime)
	if err != nil {
		return nil, err
	}
	connection := cfg.ConnConfig.Copy()
	connection.User = c.User
	connection.RuntimeParams["application_name"] = "codevium-install"
	connection.RuntimeParams["statement_timeout"] = "30000"
	connection.RuntimeParams["idle_in_transaction_session_timeout"] = "30000"
	return pgx.ConnectConfig(ctx, connection)
}

// StageFreshInstall installs only a fresh destination, in recovering state. It
// does NOT publish a witness or activate any API. Caller must retain the prepared
// input on every outcome. In particular a failed COMMIT cannot authorize a retry
// against another namespace or removal of any possible committed authority.
func StageFreshInstall(ctx context.Context, conn *pgx.Conn, c FreshInstall) (InstallStatus, error) {
	r, err := installStatus(c)
	if err != nil {
		return r, err
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return r, errors.New("installation transaction unavailable")
	}
	return stageFreshInstall(ctx, tx, c, r)
}

const installerRolePredicate = `current_user='codevium_installer' AND NOT i.rolsuper AND NOT i.rolbypassrls AND NOT i.rolcreaterole AND NOT i.rolcreatedb AND NOT i.rolreplication AND NOT i.rolinherit AND i.rolcanlogin AND
 (SELECT count(*)=3 AND bool_and(NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreatedb AND NOT r.rolcreaterole AND NOT r.rolreplication AND NOT r.rolinherit AND r.rolcanlogin=(r.rolname='codevium_api') AND pg_has_role(i.oid,r.oid,'MEMBER')=(r.rolname='codevium_admin') AND NOT pg_has_role(r.oid,i.oid,'MEMBER') AND NOT has_database_privilege(r.oid,current_database(),'CREATE')) FROM pg_roles r WHERE r.rolname IN ('codevium_api','codevium_worker','codevium_admin')) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member WHERE r.rolname IN ('codevium_api','codevium_worker','codevium_admin'))`

func stageFreshInstall(ctx context.Context, tx pgx.Tx, c FreshInstall, r InstallStatus) (InstallStatus, error) {
	defer rollback(tx)
	if _, err := tx.Exec(ctx, `SET LOCAL search_path=pg_catalog; SET LOCAL lock_timeout='1000'; SET LOCAL statement_timeout='30000'; SET LOCAL idle_in_transaction_session_timeout='30000'`); err != nil {
		return r, err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(713893453291)`); err != nil {
		return r, err
	}
	var safe, empty bool
	var now time.Time
	err := tx.QueryRow(ctx, `SELECT `+installerRolePredicate+`,
 NOT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname NOT IN ('public','information_schema') AND left(nspname,3)<>'pg_') AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public') AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public') AND NOT EXISTS(SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname='public'), clock_timestamp()
 FROM pg_roles i WHERE i.rolname=current_user`).Scan(&safe, &empty, &now)
	if err != nil || !safe || !empty {
		return r, errors.New("fresh destination or separate installer/runtime roles unavailable")
	}
	e, err := verifyInitialRegistry(c.Witness, c.IssuerPublicKey, c.OperationID, c.BodyDigest, now)
	if err != nil {
		return r, err
	}
	if _, err = tx.Exec(ctx, schemaSQL); err != nil {
		return r, errors.New("fresh schema installation failed")
	}
	// FORCE RLS also applies to the owning installer. Import under the explicit
	// non-owner maintenance role, which cannot SET ROLE back to its owner.
	if _, err = tx.Exec(ctx, `SET LOCAL ROLE codevium_admin`); err != nil {
		return r, err
	}
	exec := func(q string, args ...any) error { _, err := tx.Exec(ctx, q, args...); return err }
	if err = exec(`INSERT INTO codevium.authority_snapshots(epoch,digest,operation_id,body,signature) VALUES(1,$1,$2,$3,$4)`, r.SnapshotDigest, c.OperationID, c.Witness, e.Signature); err != nil {
		return r, err
	}
	if err = exec(`INSERT INTO codevium_anchor.runtime(singleton,instance_nonce) VALUES(true,$1)`, c.ActivationNonce); err != nil {
		return r, err
	}
	if err = exec(`INSERT INTO codevium.server_meta(singleton,schema_version,activation_nonce,resource_incarnation,security_epoch,snapshot_digest,mode) VALUES(true,2,$1,$2,1,$3,'recovering')`, c.ActivationNonce, c.ResourceIncarnation, r.SnapshotDigest); err != nil {
		return r, err
	}
	for _, root := range e.Snapshot.Registry.Roots {
		cert, _ := publicCertificate(root.CertificatePEM)
		if err = exec(`INSERT INTO codevium.trust_roots(id,certificate,epoch,revoked) VALUES($1,$2,1,false)`, root.RootID, cert.Raw); err != nil {
			return r, err
		}
	}
	principals := map[string]registryPrincipal{}
	for _, p := range e.Snapshot.Registry.Principals {
		cert, _ := publicCertificate(p.CertificatePEM)
		var authority []byte
		if p.ControllerCharter != nil {
			authority, _ = source.Canonical(p.ControllerCharter)
		}
		if err = exec(`INSERT INTO codevium.principals(id,class,cert_sha256,certificate,credential_epoch,revoked,not_after,evidence_key,global_actions,controller_charter) VALUES($1,$2,$3,$4,1,false,$5,$6,$7,$8)`, p.PrincipalID, p.Class, p.Fingerprint, cert.Raw, cert.NotAfter, p.EvidencePublicKey, p.GlobalActions, authority); err != nil {
			return r, err
		}
		principals[p.PrincipalID] = p
	}
	for _, p := range e.Snapshot.Registry.Projects {
		body, _ := source.Canonical(p.Charter)
		id := source.ID("policy", body)
		for _, query := range []struct {
			q    string
			args []any
		}{
			{`INSERT INTO codevium.projects(id,name,source_profile) VALUES($1,$2,$3)`, []any{p.ID, p.Name, p.SourceProfile}},
			{`INSERT INTO codevium.policies(project_id,id,body) VALUES($1,$2,$3)`, []any{p.ID, id, body}},
			{`INSERT INTO codevium.project_authority(project_id,version,policy_epoch,charter_id) VALUES($1,1,1,$2)`, []any{p.ID, id}},
			{`INSERT INTO codevium.project_usage(project_id,limit_bytes) VALUES($1,$2)`, []any{p.ID, p.QuotaBytes}},
			{`INSERT INTO codevium.project_queue(project_id,active_limit) VALUES($1,1)`, []any{p.ID}},
		} {
			if err = exec(query.q, query.args...); err != nil {
				return r, err
			}
		}
	}
	for _, m := range e.Snapshot.Registry.Memberships {
		p := principals[m.PrincipalID]
		cert, _ := publicCertificate(p.CertificatePEM)
		if err = exec(`INSERT INTO codevium.memberships(project_id,principal_id,epoch,revoked,actions) VALUES($1,$2,1,false,$3)`, m.ProjectID, m.PrincipalID, m.Actions); err != nil {
			return r, err
		}
		if err = exec(`INSERT INTO codevium.project_keys(project_id,principal_id,credential_epoch,revoked,certificate,evidence_key) VALUES($1,$2,1,false,$3,$4)`, m.ProjectID, m.PrincipalID, cert.Raw, p.EvidencePublicKey); err != nil {
			return r, err
		}
	}
	// A slow installation must not commit authority that expired while waiting.
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return r, err
	}
	if _, err = verifyInitialRegistry(c.Witness, c.IssuerPublicKey, c.OperationID, c.BodyDigest, now); err != nil {
		return r, err
	}
	if err = tx.Commit(ctx); err != nil {
		r.State = "unknown"
		return r, errors.New("installation COMMIT unresolved; retain input and inspect exact destination")
	}
	r.State = "installed-recovering"
	return r, nil
}

// InspectFreshInstall reconciles only the exact committed stage. Absence/error
// is UNKNOWN, not permission to retry: no auto-reinitialization or activation.
func InspectFreshInstall(ctx context.Context, conn *pgx.Conn, c FreshInstall) (InstallStatus, error) {
	if _, _, err := observeInstallIdentity(c, time.Now()); err != nil {
		return InstallStatus{State: "unknown"}, err
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return InstallStatus{State: "unknown"}, errors.New("installation observation unavailable")
	}
	return inspectFreshInstall(ctx, tx, c, time.Now())
}

// Observation verifies static signed identity, not current authority. Expired
// certificates/charters must not erase the ability to reconcile a lost COMMIT.
func observeInstallIdentity(c FreshInstall, now time.Time) (InstallStatus, securityEnvelope, error) {
	r := InstallStatus{ActivationNonce: c.ActivationNonce, OperationID: c.OperationID, ResourceIncarnation: c.ResourceIncarnation, SnapshotDigest: sha256Hex(c.Witness), State: "unknown"}
	if !source.ValidID(c.ActivationNonce, 32) || !source.ValidID(c.ResourceIncarnation, 64) || c.SchemaDigest != FreshSchemaDigest() {
		return r, securityEnvelope{}, errors.New("invalid retained installation identity")
	}
	e, err := verifyInitialEnvelope(c.Witness, c.IssuerPublicKey, c.OperationID, c.BodyDigest)
	if err != nil {
		return r, e, err
	}
	_, err = verifyInitialRegistry(c.Witness, c.IssuerPublicKey, c.OperationID, c.BodyDigest, now)
	r.AuthorityCurrent = err == nil
	return r, e, nil
}

func ValidateFreshInstallObservation(c FreshInstall) error {
	_, _, err := observeInstallIdentity(c, time.Now())
	return err
}

func inspectFreshInstall(ctx context.Context, tx pgx.Tx, c FreshInstall, now time.Time) (InstallStatus, error) {
	defer rollback(tx)
	r, e, err := observeInstallIdentity(c, now)
	if err != nil {
		return r, err
	}
	if _, err = tx.Exec(ctx, `SET LOCAL search_path=pg_catalog; SET LOCAL ROLE codevium_admin`); err != nil {
		return r, err
	}
	var state string
	err = tx.QueryRow(ctx, `SELECT CASE
 WHEN NOT a.active AND a.security_epoch=0 AND a.snapshot_digest IS NULL AND m.mode='recovering' THEN 'installed-recovering'
 WHEN a.active AND a.security_epoch=1 AND a.snapshot_digest=$3 AND m.mode='active' THEN 'installed-active'
 ELSE 'unknown' END
 FROM codevium_anchor.runtime a CROSS JOIN codevium.server_meta m JOIN codevium.authority_snapshots s ON s.epoch=m.security_epoch AND s.digest=m.snapshot_digest
 WHERE a.singleton AND m.singleton AND a.instance_nonce=$1 AND m.schema_version=2 AND m.activation_nonce=$1 AND m.resource_incarnation=$2 AND m.security_epoch=1 AND m.snapshot_digest=$3 AND m.pending_security_operation IS NULL AND s.operation_id=$4 AND s.body=$5 AND s.signature=$6`, c.ActivationNonce, c.ResourceIncarnation, r.SnapshotDigest, c.OperationID, c.Witness, e.Signature).Scan(&state)
	if err != nil || (state != "installed-recovering" && state != "installed-active") {
		return r, errors.New("exact initial installation not established; retain input")
	}
	r.State = state
	return r, nil
}
