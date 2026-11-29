// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestPrincipalHandoffRealEntryRejectsRecoveryOnlySignedController(t *testing.T) {
	e, raw, pub, now := handoffPublicFixture(t)
	r, body := handoffRequest(e, now)
	projection, err := expectedAdminProjection(e)
	if err != nil {
		t.Fatal(err)
	}
	projected, _ := source.Canonical(projection)
	cert, _ := publicCertificate(e.Snapshot.Registry.Principals[0].CertificatePEM)
	nonce := strings.Repeat("c", 32)
	tx := &handoffTx{t: t, steps: []revisionSQL{
		{kind: "row", fragment: "current_user='codevium_admin_login'", values: []any{true}},
		{kind: "exec", fragment: "SET LOCAL ROLE codevium_admin"},
		{kind: "row", fragment: "codevium_anchor.runtime WHERE singleton FOR UPDATE", values: []any{nonce, int64(1), sha256Hex(raw), true}},
		{kind: "row", fragment: "codevium.server_meta WHERE singleton FOR UPDATE", values: []any{2, nonce, int64(1), sha256Hex(raw), "active", (*string)(nil), strings.Repeat("d", 64), now}},
		{kind: "row", fragment: "FROM codevium.authority_snapshots", values: []any{raw}},
		{kind: "row", fragment: "jsonb_build_object", values: []any{projected}},
		{kind: "row", fragment: "clock_timestamp()", values: []any{now}},
	}}
	a := &Admin{nonce: nonce, config: AdminConfig{IssuerPublicKey: pub, MinimumEpoch: 1}}
	out, _, err := a.principal(context.Background(), tx, []*x509.Certificate{cert}, r, body)
	if err == nil || out != nil || tx.commits != 0 || tx.rollbacks != 1 || len(tx.steps) != 0 {
		t.Fatal("signed recovery-only controller reached operation persistence", err)
	}
}

func TestPrincipalHandoffWitnessSyncPrimitivesRetainNewerOrPending(t *testing.T) {
	// Public inert file bytes isolate readback/sync/inventory from the required
	// crypto entry point; this is not a fabricated signed-successor test.
	for _, which := range []string{"exact", "newer", "candidate", "conflicting-next"} {
		t.Run(which, func(t *testing.T) {
			dir := t.TempDir()
			_ = os.Chmod(dir, 0700)
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			base := &initialWitness{root: root, pending: "current-inert.tmp"}
			base.directory, err = root.Open(".")
			if err != nil {
				t.Fatal(err)
			}
			base.lock, err = root.OpenFile("lock", os.O_CREATE|os.O_RDWR, 0600)
			if err != nil {
				t.Fatal(err)
			}
			defer base.close()
			if err = syscall.Flock(int(base.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
				t.Fatal(err)
			}
			w := adminWitness{initialWitness: base, previous: []byte("public prior"), next: []byte("public next"), epoch: 2}
			w.pointer, _ = source.Canonical(initialWitnessPointer{sha256Hex(w.next), 2, "codevium.security-witness-pointer/v1"})
			for name, body := range map[string][]byte{"epoch-1.json": w.previous, "epoch-2.json": w.next, "current.json": w.pointer} {
				if err = root.WriteFile(name, body, 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch which {
			case "newer":
				err = root.WriteFile("epoch-3.json", []byte("retained newer"), 0600)
			case "candidate":
				err = root.WriteFile(w.pending, []byte("retained candidate"), 0600)
			case "conflicting-next":
				err = root.WriteFile("epoch-2.json", []byte("conflicting retained"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			err = w.syncCurrent(context.Background())
			if which == "exact" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("unresolved witness accepted", which)
			}
			if which == "newer" {
				if b, _ := root.ReadFile("epoch-3.json"); string(b) != "retained newer" {
					t.Fatal("newer evidence removed")
				}
			}
			if which == "candidate" {
				if _, err = root.Stat(w.pending); err != nil {
					t.Fatal("candidate removed")
				}
			}
		})
	}
}

// Inert state transformation only. Certificate/signature verification is a
// separate mandatory boundary; this test creates no credential or private key.
func TestPrincipalHandoffRotationPreservesMemberships(t *testing.T) {
	id := strings.Repeat("1", 32)
	old := registryPrincipal{PrincipalID: id, Class: "agent", CredentialEpoch: 4, Fingerprint: strings.Repeat("a", 64)}
	r := securityRegistry{Principals: []registryPrincipal{old}, Memberships: []registryMembership{{PrincipalID: id, ProjectID: strings.Repeat("2", 32), Epoch: 3, Actions: []string{"content:read"}}}}
	next := old
	next.CredentialEpoch, next.Fingerprint = 5, strings.Repeat("b", 64)
	got, err := replaceAdminPrincipal(r, next, 4)
	if err != nil || !reflect.DeepEqual(got.Memberships, r.Memberships) || got.Principals[0].CredentialEpoch != 5 || r.Principals[0].CredentialEpoch != 4 {
		t.Fatal("rotation must replace credential, retain memberships and leave current snapshot immutable", err)
	}
	if _, err := replaceAdminPrincipal(r, next, 3); err == nil {
		t.Fatal("stale credential epoch accepted")
	}
	if _, err := replaceAdminPrincipal(r, next, 0); err == nil {
		t.Fatal("enrollment overwrote existing principal")
	}
}

func handoffPublicFixture(t *testing.T) (securityEnvelope, []byte, []byte, time.Time) {
	t.Helper()
	raw, err := os.ReadFile("testdata/admin-handoff/epoch-1.fixture")
	if err != nil {
		t.Fatal(err)
	}
	encodedPublic, err := os.ReadFile("testdata/admin-handoff/issuer-public-base64.txt")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSuffix(string(encodedPublic), "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if sha256Hex(raw) != "b97b2f44c37d212055829a7a261c67bf8cdb0711301417019d5946c3fb31cbe1" || sha256Hex(pub) != "3c48c9237ef2ee34234752bed95f3ab71e8002f00e02cae48ac16a63ee8db5db" {
		t.Fatal("public historical fixture identity changed")
	}
	now := time.Date(2026, 10, 29, 0, 30, 0, 0, time.UTC)
	e, err := verifySecurityEnvelope(raw, pub, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = verifyInitialRegistry(raw, pub, e.Snapshot.OperationID, e.Snapshot.BodyDigest, now); err != nil {
		t.Fatal(err)
	}
	return e, raw, pub, now
}
func handoffRequest(e securityEnvelope, now time.Time) (adminPrincipalRequest, []byte) {
	p := e.Snapshot.Registry.Principals[1]
	r := adminPrincipalRequest{CertificatePEM: p.CertificatePEM, Class: p.Class, EvidencePublicKey: p.EvidencePublicKey, ExpectedCredentialEpoch: p.CredentialEpoch, ExpectedSecurityEpoch: e.Snapshot.Epoch, ExpiresUnix: now.Add(time.Minute).Unix(), GlobalActions: []string{}, PrincipalID: p.PrincipalID, RequestID: strings.Repeat("a", 32), Revoked: true, Schema: "codevium.admin.principal/v1"}
	raw, _ := source.Canonical(r)
	return r, raw
}

func TestPrincipalHandoffPublicSignaturePlanAndRejections(t *testing.T) {
	e, parent, pub, now := handoffPublicFixture(t)
	r, raw := handoffRequest(e, now)
	if _, err := decodeAdminPrincipal(raw); err != nil {
		t.Fatal(err)
	}
	s, err := planAdminPrincipal(e, r, e.Snapshot.ControllerID, raw, now)
	if err != nil {
		t.Fatal(err)
	}
	if s.Epoch != 2 || s.Previous != sha256Hex(parent) || s.OperationID != r.RequestID || s.BodyDigest != principalAdminDigest(e.Snapshot.ControllerID, raw) || s.Registry.Principals[1].CredentialEpoch != 2 || !s.Registry.Principals[1].Revoked || !reflect.DeepEqual(s.Registry.Memberships, e.Snapshot.Registry.Memberships) {
		t.Fatal("plan lost exact causal identity or memberships")
	}
	still, _ := source.Canonical(e)
	if !bytes.Equal(still, parent) {
		t.Fatal("planning mutated signed parent")
	}
	if principalAdminDigest(strings.Repeat("b", 32), raw) == s.BodyDigest {
		t.Fatal("digest lost controller identity")
	}
	for _, which := range []string{"stale-security", "stale-credential", "expired", "wrong-id", "class-change", "bad-cert", "controller"} {
		t.Run(which, func(t *testing.T) {
			q := r
			switch which {
			case "stale-security":
				q.ExpectedSecurityEpoch++
			case "stale-credential":
				q.ExpectedCredentialEpoch++
			case "expired":
				q.ExpiresUnix = now.Unix()
			case "wrong-id":
				q.PrincipalID = strings.Repeat("b", 32)
			case "class-change":
				q.Class = "runner"
			case "bad-cert":
				q.CertificatePEM = "bad"
			case "controller":
				q.PrincipalID = e.Snapshot.ControllerID
				q.CertificatePEM = e.Snapshot.Registry.Principals[0].CertificatePEM
			}
			if _, err := planAdminPrincipal(e, q, e.Snapshot.ControllerID, raw, now); err == nil {
				t.Fatal("invalid mutation planned")
			}
		})
	}
	for _, b := range [][]byte{append(bytes.Clone(raw), '\n'), bytes.Replace(raw, []byte(`"revoked":true`), []byte(`"revoked":null`), 1), bytes.Replace(raw, []byte(`"global_actions":[]`), []byte(`"global_actions":null`), 1), []byte(`{}`), make([]byte, 65537)} {
		if _, err := decodeAdminPrincipal(b); err == nil {
			t.Fatal("alternate or oversized Admin payload accepted")
		}
	}
	if _, err = verifySecurityEnvelope(parent, pub, 2); err == nil {
		t.Fatal("witness floor ignored")
	}
	wrong := bytes.Repeat([]byte{1}, 32)
	if _, err = verifySecurityEnvelope(parent, wrong, 1); err == nil {
		t.Fatal("unconfigured issuer accepted")
	}
	unsigned, _ := source.Canonical(securityEnvelope{Schema: e.Schema, Snapshot: s, Signature: e.Signature})
	if _, err = verifySecurityEnvelope(unsigned, pub, 1); err == nil {
		t.Fatal("old signature accepted on successor")
	}
	dir := t.TempDir()
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err = PublishPrincipalWitness(context.Background(), dir, parent, unsigned, pub, 1); err == nil {
		t.Fatal("unsigned successor published")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatal("signature rejection touched witness directory")
	}
	complete := adminOutcome(r, make([]byte, 2<<20), "complete")
	if len(complete) >= 1<<20 {
		t.Fatal("completed receipt exceeds SQL response cap")
	}
	var result adminResult
	if json.Unmarshal(complete, &result) != nil || result.Snapshot != nil || result.PlannedSnapshotDigest == "" {
		t.Fatal("completed receipt lost plan identity")
	}
}

// This synthetic pgx boundary checks phase ordering/arguments only; it neither
// verifies a synthetic signature nor substitutes for the actual DB gate.
type handoffTx struct {
	pgx.Tx
	t                  *testing.T
	steps              []revisionSQL
	commits, rollbacks int
	commitErr          error
	seen               []string
}

func (tx *handoffTx) take(kind, sql string, args []any) revisionSQL {
	tx.t.Helper()
	if len(tx.steps) == 0 {
		tx.t.Fatal("unexpected SQL", sql)
	}
	s := tx.steps[0]
	tx.steps = tx.steps[1:]
	tx.seen = append(tx.seen, sql)
	if s.kind != kind || !strings.Contains(sql, s.fragment) {
		tx.t.Fatalf("got %s %s; want %s %s", kind, sql, s.kind, s.fragment)
	}
	if s.check != nil {
		s.check(args)
	}
	return s
}
func (tx *handoffTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	s := tx.take("exec", sql, args)
	return pgconn.NewCommandTag(fmt.Sprintf("UPDATE %d", s.affected)), s.err
}
func (tx *handoffTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	s := tx.take("row", sql, args)
	return revisionRow{tx.t, s.values, s.err}
}
func (tx *handoffTx) Commit(context.Context) error   { tx.commits++; return tx.commitErr }
func (tx *handoffTx) Rollback(context.Context) error { tx.rollbacks++; return nil }

func TestPrincipalHandoffControllerNeedsCurrentManageAndRecover(t *testing.T) {
	e, _, _, now := handoffPublicFixture(t)
	cert, err := publicCertificate(e.Snapshot.Registry.Principals[0].CertificatePEM)
	if err != nil {
		t.Fatal(err)
	}
	a := &Admin{}
	for _, which := range []string{"missing-manage", "allowed", "expired-after-wait", "revoked"} {
		t.Run(which, func(t *testing.T) {
			st := adminState{current: e}
			st.current.Snapshot.Registry.Principals = append([]registryPrincipal(nil), e.Snapshot.Registry.Principals...)
			st.current.Snapshot.Registry.Principals[0].GlobalActions = []string{"server:principals:manage", "server:recover"}
			fresh := now
			if which == "missing-manage" {
				st.current = e
			}
			if which == "expired-after-wait" {
				fresh = time.Unix(cert.NotAfter.Unix(), 0)
			}
			if which == "revoked" {
				st.current.Snapshot.Registry.Principals[0].Revoked = true
			}
			tx := &handoffTx{t: t, steps: []revisionSQL{{kind: "row", fragment: "clock_timestamp()", values: []any{fresh}}}}
			err := a.authorize(context.Background(), tx, &st, []*x509.Certificate{cert})
			if which == "allowed" {
				if err != nil || st.actor != e.Snapshot.ControllerID {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("controller authority accepted", which)
			}
		})
	}
}

func TestPrincipalHandoffExplicitHTTPBoundary(t *testing.T) {
	a := &Admin{slots: make(chan struct{}, 2)}
	for _, which := range []string{"no-tls", "public-route", "query", "content-type", "chunked", "oversized", "invalid-body"} {
		t.Run(which, func(t *testing.T) {
			r := httptest.NewRequest("POST", principalAdminRoute, strings.NewReader("{}"))
			r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{{}}}
			r.Header.Set("Content-Type", "application/json")
			want := 400
			switch which {
			case "no-tls":
				r.TLS = nil
				want = 401
			case "public-route":
				r.URL.Path = "/v1/projects"
				want = 404
			case "query":
				r.URL.ForceQuery = true
				want = 404
			case "content-type":
				r.Header.Set("Content-Type", "text/plain")
			case "chunked":
				r.TransferEncoding = []string{"chunked"}
				r.ContentLength = -1
			case "oversized":
				r.ContentLength = 65537
			}
			w := httptest.NewRecorder()
			a.ServeHTTP(w, r)
			if w.Code != want {
				t.Fatal(which, w.Code, w.Body.String())
			}
		})
	}
}

func TestPrincipalHandoffActivationSQLConditionalAndUnknownCommit(t *testing.T) {
	e, parent, _, now := handoffPublicFixture(t)
	r, raw := handoffRequest(e, now)
	// The phase unit receives a constructed already-authorized state. Its
	// signature is intentionally not asserted valid; full current() verification
	// is mandatory on every real HTTP path and has no injectable bypass.
	e.Snapshot.Registry.Principals[0].GlobalActions = []string{"server:principals:manage", "server:recover"}
	parent, _ = source.Canonical(e)
	planned, err := planAdminPrincipal(e, r, e.Snapshot.ControllerID, raw, now)
	if err != nil {
		t.Fatal(err)
	}
	plan, _ := source.Canonical(planned)
	next := securityEnvelope{Schema: e.Schema, Snapshot: planned, Signature: e.Signature}
	nextBytes, _ := source.Canonical(next)
	projection, err := expectedAdminProjection(next)
	if err != nil {
		t.Fatal(err)
	}
	projectionBytes, _ := source.Canonical(projection)
	cert, _ := publicCertificate(e.Snapshot.Registry.Principals[0].CertificatePEM)
	for _, which := range []string{"complete", "principal-condition", "anchor-condition", "commit-unknown", "expiry-after-projection"} {
		t.Run(which, func(t *testing.T) {
			st := adminState{current: e, previous: parent, nonce: strings.Repeat("c", 32), actor: e.Snapshot.ControllerID, now: now}
			tx := &handoffTx{t: t}
			a := &Admin{}
			tx.steps = []revisionSQL{{kind: "exec", fragment: "INSERT INTO codevium.authority_snapshots", affected: 1}, {kind: "exec", fragment: "UPDATE codevium.principals SET", affected: 1, check: func(args []any) {
				if args[2] != int64(2) || args[6] != r.PrincipalID || args[7] != int64(1) {
					t.Fatal("rotation lost expected credential epoch", args)
				}
			}}}
			if which == "principal-condition" {
				tx.steps[1].affected = 0
			} else {
				tx.steps = append(tx.steps, revisionSQL{kind: "exec", fragment: "UPDATE codevium.project_keys", affected: 1}, revisionSQL{kind: "row", fragment: "jsonb_build_object", values: []any{projectionBytes}}, revisionSQL{kind: "row", fragment: "clock_timestamp()", values: []any{now}})
				if which == "expiry-after-projection" {
					tx.steps[len(tx.steps)-1].values = []any{cert.NotAfter}
				} else {
					tx.steps = append(tx.steps, revisionSQL{kind: "exec", fragment: "UPDATE codevium_anchor.runtime", affected: 1, check: func(args []any) {
						if args[2] != st.nonce || args[3] != int64(1) || args[4] != sha256Hex(parent) {
							t.Fatal("anchor lost expected identity", args)
						}
					}})
					if which == "anchor-condition" {
						tx.steps[len(tx.steps)-1].affected = 0
					} else {
						tx.steps = append(tx.steps, revisionSQL{kind: "exec", fragment: "UPDATE codevium.server_meta", affected: 1}, revisionSQL{kind: "exec", fragment: "UPDATE codevium.security_operations", affected: 1})
						if which == "commit-unknown" {
							tx.commitErr = errors.New("lost COMMIT ack")
						}
					}
				}
			}
			body, status, err := a.activatePrincipal(context.Background(), tx, &st, []*x509.Certificate{cert}, r, raw, next, nextBytes, plan)
			if which == "complete" {
				if err != nil || status != 200 || len(body) > 1<<20 || tx.commits != 1 {
					t.Fatal("activation phase failed", err, status, tx.commits)
				}
			} else if err == nil || body != nil {
				t.Fatal("failed/unknown activation acknowledged", which)
			}
			if len(tx.steps) != 0 {
				t.Fatal("unused SQL steps", len(tx.steps))
			}
			if which != "complete" && which != "commit-unknown" && tx.commits != 0 {
				t.Fatal("conditional failure committed")
			}
		})
	}
}

func TestPrincipalHandoffProjectionRevocationAndNoWorkReset(t *testing.T) {
	e, _, _, now := handoffPublicFixture(t)
	r, raw := handoffRequest(e, now)
	s, err := planAdminPrincipal(e, r, e.Snapshot.ControllerID, raw, now)
	if err != nil {
		t.Fatal(err)
	}
	e.Snapshot = s
	projection, err := expectedAdminProjection(e)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range projection["keys"] {
		if key[1] == r.PrincipalID && (key[2] != int64(2) || key[3] != true) {
			t.Fatal("old certificate epoch remains projected", key)
		}
	}
	for _, forbidden := range []string{"queue_slots", "tasks", "worker_allocations", "resource_incarnation"} {
		if strings.Contains(adminProjectionSQL, forbidden) {
			t.Fatal("principal projection reads/resets unrelated operational state")
		}
	}
	var p map[string]any
	body, _ := source.Canonical(projection)
	if json.Unmarshal(body, &p) != nil {
		t.Fatal("projection not canonical")
	}
	// The file primitive retains conflicts. No private key or signed successor
	// fixture is fabricated to exercise immutable write/readback behavior.
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	w := initialWitness{root: root}
	if err = w.immutable("inert", []byte("public bytes")); err != nil {
		t.Fatal(err)
	}
	if err = w.immutable("inert", []byte("different bytes")); err == nil {
		t.Fatal("conflict overwritten")
	}
	b, _ := os.ReadFile(filepath.Join(dir, "inert"))
	if string(b) != "public bytes" {
		t.Fatal("conflict altered retained evidence")
	}
}

func TestPrincipalHandoffPendingCommitAndExactExpiredReplay(t *testing.T) {
	e, _, _, now := handoffPublicFixture(t)
	e.Snapshot.Registry.Principals[0].GlobalActions = []string{"server:principals:manage", "server:recover"}
	parent, _ := source.Canonical(e)
	r, raw := handoffRequest(e, now)
	planned, err := planAdminPrincipal(e, r, e.Snapshot.ControllerID, raw, now)
	if err != nil {
		t.Fatal(err)
	}
	plan, _ := source.Canonical(planned)
	cert, _ := publicCertificate(e.Snapshot.Registry.Principals[0].CertificatePEM)
	digest := principalAdminDigest(e.Snapshot.ControllerID, raw)
	for _, which := range []string{"stage", "stage-commit-unknown", "stage-condition", "stage-expiry", "pending-after-request-expiry", "changed-body", "other-operation", "complete-replay", "corrupt-receipt", "invalid-next-signature"} {
		t.Run(which, func(t *testing.T) {
			st := adminState{current: e, previous: parent, actor: e.Snapshot.ControllerID, mode: "active", now: now}
			tx := &handoffTx{t: t}
			a := &Admin{config: AdminConfig{WitnessDirectory: t.TempDir(), IssuerPublicKey: make([]byte, 32), MinimumEpoch: 1}}
			var completed []byte
			var status *int
			state := "pending"
			storedDigest := digest
			if which == "changed-body" {
				storedDigest = strings.Repeat("d", 64)
			}
			if which == "complete-replay" || which == "corrupt-receipt" {
				st.current.Snapshot.Epoch = 2
				state = "complete"
				value := 200
				status = &value
				completed = adminOutcome(r, plan, "complete")
				if which == "corrupt-receipt" {
					completed = []byte(`{}`)
				}
			}
			operation := revisionSQL{kind: "row", fragment: "FROM codevium.security_operations", values: []any{st.actor, "POST", principalAdminRoute, storedDigest, raw, r.ExpectedSecurityEpoch, plan, state, completed, status}}
			if strings.HasPrefix(which, "stage") {
				operation.err = pgx.ErrNoRows
				tx.steps = append(tx.steps, operation, revisionSQL{kind: "exec", fragment: "INSERT INTO codevium.security_operations", affected: 1, check: func(args []any) {
					if args[0] != r.RequestID || args[3] != digest || !bytes.Equal(args[6].([]byte), plan) {
						t.Fatal("pending operation lost exact binding")
					}
				}}, revisionSQL{kind: "exec", fragment: "UPDATE codevium.server_meta SET mode='recovering'", affected: 1})
				if which == "stage-condition" {
					tx.steps[len(tx.steps)-1].affected = 0
				} else {
					fresh := now
					if which == "stage-expiry" {
						fresh = time.Unix(r.ExpiresUnix, 0)
					}
					tx.steps = append(tx.steps, revisionSQL{kind: "row", fragment: "clock_timestamp()", values: []any{fresh}})
				}
				if which == "stage-commit-unknown" {
					tx.commitErr = errors.New("lost stage COMMIT")
				}
			} else {
				tx.steps = append(tx.steps, operation)
				if which == "pending-after-request-expiry" || which == "invalid-next-signature" {
					st.mode = "recovering"
					st.pending = &r.RequestID
					st.now = time.Unix(r.ExpiresUnix+1, 0)
					if which == "invalid-next-signature" {
						_ = os.Chmod(a.config.WitnessDirectory, 0700)
						if err := os.WriteFile(filepath.Join(a.config.WitnessDirectory, "epoch-2.json"), []byte(`{}`), 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
				if which == "other-operation" {
					st.mode = "recovering"
					other := strings.Repeat("e", 32)
					st.pending = &other
				}
			}
			body, code, err := a.principalAuthorized(context.Background(), tx, []*x509.Certificate{cert}, r, raw, st)
			wantSuccess := which == "stage" || which == "pending-after-request-expiry" || which == "complete-replay"
			if wantSuccess {
				wantCode := 202
				if which == "complete-replay" {
					wantCode = 200
				}
				if err != nil || code != wantCode || tx.commits != 1 {
					t.Fatal("exact operation did not commit expected phase", which, err, code, tx.commits)
				}
				var result adminResult
				if json.Unmarshal(body, &result) != nil || result.OperationID != r.RequestID {
					t.Fatal("lost operation identity")
				}
			} else if err == nil || body != nil {
				t.Fatal("failed or ambiguous operation acknowledged", which)
			}
			if which != "stage-commit-unknown" && !wantSuccess && tx.commits != 0 {
				t.Fatal("failure committed")
			}
			if len(tx.steps) != 0 {
				t.Fatal("unused operation phase SQL", len(tx.steps))
			}
		})
	}
}
