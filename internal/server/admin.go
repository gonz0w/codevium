// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AdminConfig is explicit private server configuration. It accepts no signer,
// arbitrary registry or durability callback. The public issuer pin and floor
// come from the operator configuration, never an HTTP request or DB snapshot.
type AdminConfig struct {
	Database         DatabaseConfig `json:"database"`
	IssuerPublicKey  []byte         `json:"issuer_public_key"`
	MinimumEpoch     int64          `json:"minimum_epoch"`
	WitnessDirectory string         `json:"witness_directory"`
}
type Admin struct {
	pool      *pgxpool.Pool
	nonce     string
	config    AdminConfig
	slots     chan struct{}
	closeOnce sync.Once
}
type adminState struct {
	previous                        []byte
	current                         securityEnvelope
	pending                         *string
	mode, actor, nonce, incarnation string
	action                          string
	target                          string
	now                             time.Time
}
type adminResult struct {
	OperationID           string `json:"operation_id"`
	PlannedSnapshotDigest string `json:"planned_snapshot_digest"`
	SecurityEpoch         int64  `json:"security_epoch"`
	Snapshot              []byte `json:"snapshot"`
	State                 string `json:"state"`
}

func adminOutcome(r adminPrincipalRequest, plan []byte, state string) []byte {
	snapshot := plan
	if state == "complete" {
		snapshot = nil
	}
	body, _ := source.Canonical(adminResult{OperationID: r.RequestID, PlannedSnapshotDigest: sha256Hex(plan), SecurityEpoch: r.ExpectedSecurityEpoch + 1, Snapshot: snapshot, State: state})
	return body
}

func validateAdminConfig(c AdminConfig, nonce string) error {
	if !source.ValidID(nonce, 32) || c.Database.User != "codevium_admin_login" || len(c.IssuerPublicKey) != ed25519.PublicKeySize || c.MinimumEpoch < 1 || !filepath.IsAbs(c.WitnessDirectory) || filepath.Clean(c.WitnessDirectory) != c.WitnessDirectory {
		return errors.New("invalid explicit Admin configuration")
	}
	return nil
}

const adminLoginSafeSQL = `SELECT current_user='codevium_admin_login' AND rolcanlogin AND NOT rolinherit AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication
 AND NOT has_database_privilege(current_user,current_database(),'CREATE') AND NOT has_schema_privilege(current_user,'codevium','CREATE') AND NOT has_schema_privilege(current_user,'codevium_anchor','CREATE')
 AND (SELECT count(*)=1 AND bool_and(r.rolname='codevium_admin' AND NOT m.admin_option AND NOT m.inherit_option AND m.set_option) FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid WHERE m.member=(SELECT oid FROM pg_roles WHERE rolname=current_user))
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.roleid=(SELECT oid FROM pg_roles WHERE rolname=current_user))
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('codevium','codevium_anchor') AND c.relowner IN (SELECT oid FROM pg_roles WHERE rolname IN (current_user,'codevium_admin')))
 AND (SELECT NOT rolcanlogin AND NOT rolinherit AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT has_database_privilege(oid,current_database(),'CREATE') AND NOT has_schema_privilege(oid,'codevium','CREATE') AND NOT has_schema_privilege(oid,'codevium_anchor','CREATE') AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=pg_roles.oid) FROM pg_roles WHERE rolname='codevium_admin') FROM pg_roles WHERE rolname=current_user`

func OpenAdmin(ctx context.Context, c AdminConfig, nonce string) (*Admin, error) {
	if err := validateAdminConfig(c, nonce); err != nil {
		return nil, err
	}
	runtime := c.Database
	runtime.User = "codevium_api"
	cfg, err := poolConfig(runtime)
	if err != nil {
		return nil, err
	}
	cfg.MaxConns = 2
	cfg.ConnConfig.User = c.Database.User
	cfg.ConnConfig.RuntimeParams["application_name"] = "codevium-admin"
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "30000"
	cfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = "30000"
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		var safe bool
		if err := conn.QueryRow(ctx, adminLoginSafeSQL).Scan(&safe); err != nil || !safe {
			return errors.New("unsafe separate Admin role")
		}
		return nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, errors.New("Admin database unavailable")
	}
	if err = pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, errors.New("Admin database unavailable")
	}
	c.IssuerPublicKey = bytes.Clone(c.IssuerPublicKey)
	return &Admin{pool: pool, nonce: nonce, config: c, slots: make(chan struct{}, 2)}, nil
}
func (a *Admin) Close() { a.closeOnce.Do(func() { a.pool.Close() }) }

func (a *Admin) current(ctx context.Context, tx pgx.Tx, certs []*x509.Certificate) (adminState, error) {
	return a.currentFor(ctx, tx, certs, "server:principals:manage")
}

func (a *Admin) currentFor(ctx context.Context, tx pgx.Tx, certs []*x509.Certificate, action string) (adminState, error) {
	return a.currentForTarget(ctx, tx, certs, action, "")
}
func (a *Admin) currentForTarget(ctx context.Context, tx pgx.Tx, certs []*x509.Certificate, action, target string) (adminState, error) {
	st := adminState{action: action, target: target}
	if len(certs) == 0 {
		return st, fault(401, "identity-rejected")
	}
	var safe bool
	if err := tx.QueryRow(ctx, adminLoginSafeSQL).Scan(&safe); err != nil || !safe {
		return st, fault(503, "admin-unavailable")
	}
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE codevium_admin`); err != nil {
		return st, fault(503, "unavailable")
	}
	var nonce, digest, metaNonce, metaDigest string
	var epoch, metaEpoch int64
	var active bool
	var version int
	// Exclusive from the outset: never upgrade locks held by ordinary requests.
	if err := tx.QueryRow(ctx, `SELECT instance_nonce,security_epoch,COALESCE(snapshot_digest,''),active FROM codevium_anchor.runtime WHERE singleton FOR UPDATE`).Scan(&nonce, &epoch, &digest, &active); err != nil || !active || nonce != a.nonce || epoch < a.config.MinimumEpoch {
		return st, fault(503, "recovering")
	}
	st.nonce = nonce
	if err := tx.QueryRow(ctx, `SELECT schema_version,activation_nonce,security_epoch,snapshot_digest,mode,pending_security_operation,resource_incarnation,clock_timestamp() FROM codevium.server_meta WHERE singleton FOR UPDATE`).Scan(&version, &metaNonce, &metaEpoch, &metaDigest, &st.mode, &st.pending, &st.incarnation, &st.now); err != nil || version != 2 || !source.ValidID(st.incarnation, 64) || metaNonce != nonce || epoch != metaEpoch || digest != metaDigest || (st.mode != "active" && st.mode != "recovering") || (st.mode == "active") != (st.pending == nil) {
		return st, fault(503, "recovering")
	}
	if err := tx.QueryRow(ctx, `SELECT body FROM codevium.authority_snapshots WHERE epoch=$1 AND digest=$2 AND octet_length(body)<=16777216`, epoch, digest).Scan(&st.previous); err != nil || sha256Hex(st.previous) != digest {
		return st, fault(503, "recovering")
	}
	var err error
	st.current, err = verifySecurityEnvelope(st.previous, a.config.IssuerPublicKey, a.config.MinimumEpoch)
	if err != nil || st.current.Snapshot.Epoch != epoch {
		return st, fault(503, "recovering")
	}
	if err = verifyAdminProjection(ctx, tx, st.current); err != nil {
		return st, fault(503, "recovering")
	}
	if err = a.authorize(ctx, tx, &st, certs); err != nil {
		return st, err
	}
	return st, nil
}

func (a *Admin) authorize(ctx context.Context, tx pgx.Tx, st *adminState, certs []*x509.Certificate) error {
	// Re-read DB time after row waits and filesystem IO before every effect.
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&st.now); err != nil {
		return fault(503, "unavailable")
	}
	roots, err := adminRoots(st.current.Snapshot.Registry, st.now)
	if err != nil {
		return fault(503, "recovering")
	}
	actor, err := security.Identity(certs[0])
	if err != nil {
		return fault(401, "identity-rejected")
	}
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	if _, err = certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: st.now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fault(401, "identity-rejected")
	}
	st.actor = actor
	for _, p := range st.current.Snapshot.Registry.Principals {
		if p.PrincipalID == actor {
			cert, e := publicCertificate(p.CertificatePEM)
			if e != nil || !bytes.Equal(cert.Raw, certs[0].Raw) || p.Revoked || p.Class != "controller" || validateAdminPrincipal(p, roots, st.now) != nil || !adminStateActionAllowed(st, p.GlobalActions) || !slices.Contains(p.GlobalActions, "server:recover") {
				return fault(403, "scope-rejected")
			}
			st.actor = actor
			return nil
		}
	}
	return fault(401, "identity-rejected")
}

func (a *Admin) TLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert, NextProtos: []string{"http/1.1"}, VerifyConnection: func(cs tls.ConnectionState) error {
		select {
		case a.slots <- struct{}{}:
			defer func() { <-a.slots }()
		default:
			return errors.New("Admin admission unavailable")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		tx, err := a.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			return errors.New("Admin identity unavailable")
		}
		defer rollback(tx)
		// No request route exists during connection admission. Require recovery
		// plus one implemented maintenance action; HTTP checks its exact action.
		if _, err = a.currentFor(ctx, tx, cs.PeerCertificates, "server:recover"); err != nil {
			return errors.New("Admin identity rejected")
		}
		return tx.Commit(ctx)
	}}
}

func (a *Admin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.PeerCertificates) == 0 {
		writeFault(w, fault(401, "identity-rejected"))
		return
	}
	if r.Method != "POST" || !supportedAdminRoute(r.URL.Path) || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeFault(w, fault(404, "not-found"))
		return
	}
	if r.ContentLength < 0 || r.ContentLength > 65536 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Content-Encoding") != "" {
		writeFault(w, fault(400, "invalid-envelope"))
		return
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		writeFault(w, fault(429, "overloaded"))
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 65537))
	if err != nil || len(raw) > 65536 || int64(len(raw)) != r.ContentLength {
		writeFault(w, fault(400, "invalid-envelope"))
		return
	}
	operation, err := decodeAdminMutation(r.URL.Path, raw)
	if err != nil {
		writeFault(w, fault(400, "invalid-envelope"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	tx, err := a.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		writeFault(w, fault(503, "unavailable"))
		return
	}
	body, status, err := a.mutation(ctx, tx, r.TLS.PeerCertificates, operation, raw)
	if err != nil {
		writeFault(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (a *Admin) principal(ctx context.Context, tx pgx.Tx, certs []*x509.Certificate, r adminPrincipalRequest, raw []byte) ([]byte, int, error) {
	return a.mutation(ctx, tx, certs, adminMutation{principal: r}, raw)
}
func (a *Admin) mutation(ctx context.Context, tx pgx.Tx, certs []*x509.Certificate, op adminMutation, raw []byte) ([]byte, int, error) {
	defer rollback(tx)
	st, err := a.currentForTarget(ctx, tx, certs, op.action(), op.target)
	if err != nil {
		return nil, 0, err
	}
	return a.mutationAuthorized(ctx, tx, certs, op, raw, st)
}

// The HTTP entry point always establishes signed current authority first. This
// phase keeps operation persistence and replay in one transaction.
func (a *Admin) principalAuthorized(ctx context.Context, tx pgx.Tx, certs []*x509.Certificate, r adminPrincipalRequest, raw []byte, st adminState) ([]byte, int, error) {
	return a.mutationAuthorized(ctx, tx, certs, adminMutation{principal: r}, raw, st)
}
func (a *Admin) mutationAuthorized(ctx context.Context, tx pgx.Tx, certs []*x509.Certificate, op adminMutation, raw []byte, st adminState) ([]byte, int, error) {
	r := op.identity()
	st.action = op.action()
	st.target = op.target
	var err error
	digest := adminDigest(st.actor, op.route(), raw)
	var actor, method, route, storedDigest, state string
	var storedBody, plan, response []byte
	var expected int64
	var status *int
	err = tx.QueryRow(ctx, `SELECT principal_id,method,route,body_digest,body,expected_epoch,planned_snapshot,state,response,status FROM codevium.security_operations WHERE id=$1 FOR UPDATE`, r.RequestID).Scan(&actor, &method, &route, &storedDigest, &storedBody, &expected, &plan, &state, &response, &status)
	if err == nil {
		if actor != st.actor || method != "POST" || route != op.route() || storedDigest != digest || !bytes.Equal(storedBody, raw) || expected != r.ExpectedSecurityEpoch {
			return nil, 0, fault(409, "idempotency-conflict")
		}
		if state == "complete" {
			var saved adminResult
			var planned securitySnapshot
			if status == nil || *status != 200 || st.mode != "active" || st.current.Snapshot.Epoch < expected+1 || len(response) > 1<<20 || decodeSecurityObject(response, &saved) != nil || decodeSecurityObject(plan, &planned) != nil || saved.OperationID != r.RequestID || saved.State != "complete" || saved.Snapshot != nil || saved.SecurityEpoch != expected+1 || saved.PlannedSnapshotDigest != sha256Hex(plan) || planned.Epoch != expected+1 || planned.BodyDigest != digest || planned.OperationID != r.RequestID || planned.ControllerID != st.actor {
				return nil, 0, fault(503, "recovering")
			}
			if op.project != nil || op.authority != nil {
				if err = a.authorize(ctx, tx, &st, certs); err != nil {
					return nil, 0, err
				}
			}
			if err = tx.Commit(ctx); err != nil {
				return nil, 0, fault(503, "commit-unknown")
			}
			return response, *status, nil
		}
		if state != "pending" || st.mode != "recovering" || st.pending == nil || *st.pending != r.RequestID || st.current.Snapshot.Epoch != expected {
			return nil, 0, fault(503, "recovering")
		}
		// Same operation remains recoverable after the original request expiry.
		return a.reconcileMutation(ctx, tx, &st, certs, op, raw, plan)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, fault(503, "unavailable")
	}
	if st.mode != "active" || st.pending != nil {
		return nil, 0, fault(503, "recovering")
	}
	if err = op.checkUsage(ctx, tx, st.current); err != nil {
		return nil, 0, err
	}
	snapshot, err := op.plan(st.current, st.actor, raw, st.now, false)
	if err != nil {
		return nil, 0, fault(409, "authority-rejected")
	}
	plan, _ = source.Canonical(snapshot)
	if _, err = tx.Exec(ctx, `INSERT INTO codevium.security_operations(id,principal_id,method,route,body_digest,body,expected_epoch,planned_snapshot,state) VALUES($1,$2,'POST',$3,$4,$5,$6,$7,'pending')`, r.RequestID, st.actor, op.route(), digest, raw, r.ExpectedSecurityEpoch, plan); err != nil {
		return nil, 0, fault(503, "unavailable")
	}
	tag, err := tx.Exec(ctx, `UPDATE codevium.server_meta SET mode='recovering',pending_security_operation=$1 WHERE singleton AND mode='active' AND pending_security_operation IS NULL AND security_epoch=$2 AND snapshot_digest=$3`, r.RequestID, r.ExpectedSecurityEpoch, sha256Hex(st.previous))
	if err != nil || tag.RowsAffected() != 1 {
		return nil, 0, fault(503, "recovering")
	}
	if err = a.authorize(ctx, tx, &st, certs); err != nil {
		return nil, 0, err
	}
	fresh, planErr := op.plan(st.current, st.actor, raw, st.now, false)
	if planErr != nil {
		return nil, 0, fault(409, "authority-rejected")
	}
	freshBytes, _ := source.Canonical(fresh)
	if !bytes.Equal(freshBytes, plan) {
		return nil, 0, fault(503, "recovering")
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, 0, fault(503, "commit-unknown")
	}
	body := adminOutcome(r, plan, "pending-signature")
	return body, 202, nil
}

func (a *Admin) reconcileMutation(ctx context.Context, tx pgx.Tx, st *adminState, certs []*x509.Certificate, op adminMutation, raw, plan []byte) ([]byte, int, error) {
	r := op.identity()
	// The pending body is immutable identity, but its deadline no longer bars
	// exact reconciliation. Re-plan against fresh current authority, not a
	// caller supplied registry or a blindly trusted planned_snapshot column.

	if err := op.checkUsage(ctx, tx, st.current); err != nil {
		return nil, 0, err
	}
	snapshot, err := op.plan(st.current, st.actor, raw, st.now, true)
	if err != nil {
		return nil, 0, fault(409, "authority-rejected")
	}
	canonical, _ := source.Canonical(snapshot)
	if !bytes.Equal(plan, canonical) {
		return nil, 0, fault(503, "recovering")
	}
	root, err := os.OpenRoot(a.config.WitnessDirectory)
	if err != nil {
		return nil, 0, fault(503, "witness-unavailable")
	}
	reader := initialWitness{root: root}
	next, err := reader.read(fmt.Sprintf("epoch-%d.json", snapshot.Epoch), 16<<20)
	_ = root.Close()
	if errors.Is(err, os.ErrNotExist) {
		if err = a.revalidateProjectPending(ctx, tx, st, certs, op, raw, plan); err != nil {
			return nil, 0, err
		}
		if err = tx.Commit(ctx); err != nil {
			return nil, 0, fault(503, "commit-unknown")
		}
		body := adminOutcome(r, plan, "pending-signature")
		return body, 202, nil
	}
	if err != nil {
		return nil, 0, fault(503, "witness-unavailable")
	}
	e, err := verifySecurityEnvelope(next, a.config.IssuerPublicKey, a.config.MinimumEpoch)
	if err != nil {
		return nil, 0, fault(503, "witness-rejected")
	}
	signed, _ := source.Canonical(e.Snapshot)
	if !bytes.Equal(signed, plan) {
		return nil, 0, fault(409, "witness-conflict")
	}
	w, err := openAdminWitness(ctx, a.config.WitnessDirectory, st.previous, next, a.config.IssuerPublicKey, a.config.MinimumEpoch)
	if err != nil {
		return nil, 0, fault(503, "witness-rejected")
	}
	defer w.close()
	ready, err := w.currentNext()
	if err != nil {
		return nil, 0, fault(503, "witness-rejected")
	}
	if !ready {
		if err = a.revalidateProjectPending(ctx, tx, st, certs, op, raw, plan); err != nil {
			return nil, 0, err
		}
		if err = tx.Commit(ctx); err != nil {
			return nil, 0, fault(503, "commit-unknown")
		}
		body := adminOutcome(r, plan, "pending-publication")
		return body, 202, nil
	}
	if err = w.syncCurrent(ctx); err != nil {
		return nil, 0, fault(503, "witness-unavailable")
	}
	if err = a.authorize(ctx, tx, st, certs); err != nil {
		return nil, 0, err
	}

	fresh, err := op.plan(st.current, st.actor, raw, st.now, true)
	if err != nil {
		return nil, 0, fault(409, "authority-rejected")
	}
	freshBytes, _ := source.Canonical(fresh)
	if !bytes.Equal(freshBytes, plan) {
		return nil, 0, fault(503, "recovering")
	}
	return a.activateMutation(ctx, tx, st, certs, op, raw, e, next, plan)
}

func (a *Admin) activatePrincipal(ctx context.Context, tx pgx.Tx, st *adminState, certs []*x509.Certificate, r adminPrincipalRequest, raw []byte, e securityEnvelope, next, plan []byte) ([]byte, int, error) {
	return a.activateMutation(ctx, tx, st, certs, adminMutation{principal: r}, raw, e, next, plan)
}
func (a *Admin) activateMutation(ctx context.Context, tx pgx.Tx, st *adminState, certs []*x509.Certificate, op adminMutation, raw []byte, e securityEnvelope, next, plan []byte) ([]byte, int, error) {
	r := op.identity()
	st.action = op.action()
	st.target = op.target
	var err error
	if err = op.checkUsage(ctx, tx, st.current); err != nil {
		return nil, 0, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO codevium.authority_snapshots(epoch,digest,operation_id,body,signature) VALUES($1,$2,$3,$4,$5)`, e.Snapshot.Epoch, sha256Hex(next), r.RequestID, next, e.Signature); err != nil {
		return nil, 0, fault(503, "unavailable")
	}
	if err = op.apply(ctx, tx, e, st.current); err != nil {
		return nil, 0, err
	}
	if err = verifyAdminProjection(ctx, tx, e); err != nil {
		return nil, 0, fault(503, "recovering")
	}
	if err = a.authorize(ctx, tx, st, certs); err != nil {
		return nil, 0, err
	}

	fresh, err := op.plan(st.current, st.actor, raw, st.now, true)
	if err != nil {
		return nil, 0, fault(409, "authority-rejected")
	}
	freshBytes, _ := source.Canonical(fresh)
	if !bytes.Equal(freshBytes, plan) {
		return nil, 0, fault(503, "recovering")
	}
	response := adminOutcome(r, plan, "complete")
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE codevium_anchor.runtime SET security_epoch=$1,snapshot_digest=$2 WHERE singleton AND instance_nonce=$3 AND active AND security_epoch=$4 AND snapshot_digest=$5`, []any{e.Snapshot.Epoch, sha256Hex(next), st.nonce, r.ExpectedSecurityEpoch, sha256Hex(st.previous)}},
		{`UPDATE codevium.server_meta SET security_epoch=$1,snapshot_digest=$2,mode='active',pending_security_operation=NULL WHERE singleton AND mode='recovering' AND pending_security_operation=$3 AND security_epoch=$4 AND snapshot_digest=$5 AND activation_nonce=$6 AND resource_incarnation=$7`, []any{e.Snapshot.Epoch, sha256Hex(next), r.RequestID, r.ExpectedSecurityEpoch, sha256Hex(st.previous), st.nonce, st.incarnation}},
		{`UPDATE codevium.security_operations SET state='complete',response=$1,status=200 WHERE id=$2 AND state='pending' AND planned_snapshot=$3 AND response IS NULL`, []any{response, r.RequestID, plan}},
	} {
		tag, updateErr := tx.Exec(ctx, q.sql, q.args...)
		if updateErr != nil || tag.RowsAffected() != 1 {
			return nil, 0, fault(503, "recovering")
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, 0, fault(503, "commit-unknown")
	}
	return response, 200, nil
}

func applyAdminPrincipal(ctx context.Context, tx pgx.Tx, r adminPrincipalRequest, e securityEnvelope) error {
	var p registryPrincipal
	for _, candidate := range e.Snapshot.Registry.Principals {
		if candidate.PrincipalID == r.PrincipalID {
			p = candidate
		}
	}
	cert, err := publicCertificate(p.CertificatePEM)
	if err != nil {
		return fault(503, "recovering")
	}

	if r.ExpectedCredentialEpoch == 0 {
		_, err = tx.Exec(ctx, `INSERT INTO codevium.principals(id,class,cert_sha256,certificate,credential_epoch,revoked,not_after,evidence_key,global_actions,controller_charter) VALUES($1,$2,$3,$4,1,$5,$6,$7,'{}',NULL)`, p.PrincipalID, p.Class, p.Fingerprint, cert.Raw, p.Revoked, cert.NotAfter, p.EvidencePublicKey)
	} else {
		var rows int64
		tag, updateErr := tx.Exec(ctx, `UPDATE codevium.principals SET cert_sha256=$1,certificate=$2,credential_epoch=$3,revoked=$4,not_after=$5,evidence_key=$6 WHERE id=$7 AND credential_epoch=$8 AND class=$9 AND class<>'controller'`, p.Fingerprint, cert.Raw, p.CredentialEpoch, p.Revoked, cert.NotAfter, p.EvidencePublicKey, p.PrincipalID, r.ExpectedCredentialEpoch, p.Class)
		err = updateErr
		rows = tag.RowsAffected()
		if err == nil && rows != 1 {
			err = errors.New("principal condition changed")
		}
	}
	if err != nil {
		return fault(503, "recovering")
	}
	if _, err = tx.Exec(ctx, `UPDATE codevium.project_keys k SET credential_epoch=p.credential_epoch,revoked=(p.revoked OR m.revoked),certificate=p.certificate,evidence_key=p.evidence_key FROM codevium.principals p,codevium.memberships m WHERE p.id=$1 AND k.principal_id=p.id AND m.principal_id=p.id AND m.project_id=k.project_id`, p.PrincipalID); err != nil {
		return fault(503, "unavailable")
	}
	return nil
}
