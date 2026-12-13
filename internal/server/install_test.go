// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func signInstall(t *testing.T, e securityEnvelope, key ed25519.PrivateKey) []byte {
	t.Helper()
	b, err := source.Canonical(e.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	e.Signature = ed25519.Sign(key, b)
	b, err = source.Canonical(e)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Actual fixture authority for the existing PostgreSQL workflow driver. Only the
// certificates/signing key are synthetic; production decoding and SQL are used.
func workflowInstallFixture(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, agent, peer *x509.Certificate) (FreshInstall, tls.Certificate, securityEnvelope, ed25519.PrivateKey) {
	t.Helper()
	now := time.Now()
	controllerID := strings.Repeat("3", 32)
	pair, controller, _, _ := leaf(t, ca, caKey, controllerID, "")
	content := []string{"content:read", "content:write", "heartbeat", "project:discover"}
	work := []string{"checkpoint", "claim", "content:read", "content:write", "create-objective", "heartbeat", "inspect", "publish-revision"}
	all := slices.Concat(content, work)
	slices.Sort(all)
	all = slices.Compact(all)
	standing := &controllerCharter{now.Add(time.Hour).Unix(), []string{"server:recover"}, 512 << 20, 4, all, "codevium.controller-charter/v1"}
	r := securityRegistry{Schema: "codevium.security-registry/v1", Principals: []registryPrincipal{}, Projects: []registryProject{}, Memberships: []registryMembership{}, Roots: []registryRoot{{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})), security.Fingerprint(ca.Raw), false, 1, security.Fingerprint(ca.Raw)}}}
	for _, item := range []struct {
		id   string
		cert *x509.Certificate
	}{{strings.Repeat("1", 32), agent}, {strings.Repeat("2", 32), peer}, {controllerID, controller}} {
		p := registryPrincipal{CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: item.cert.Raw})), Class: "agent", CredentialEpoch: 1, Fingerprint: security.Fingerprint(item.cert.Raw), GlobalActions: []string{}, NotAfter: item.cert.NotAfter.Unix(), PrincipalID: item.id}
		if item.id == controllerID {
			p.Class = "controller"
			p.ControllerCharter = standing
			p.GlobalActions = []string{"server:recover"}
		}
		r.Principals = append(r.Principals, p)
	}
	for _, id := range []string{strings.Repeat("4", 32), strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)} {
		actions := content
		deadline := now.Add(time.Hour).Unix()
		name := "project-" + id[:1]
		members := []string{strings.Repeat("1", 32), controllerID}
		if id == strings.Repeat("c", 32) {
			members = []string{strings.Repeat("2", 32), controllerID}
		}
		if id == strings.Repeat("4", 32) {
			actions = work
			deadline = now.Add(10 * time.Minute).Unix()
			name = "first-workflow"
			members = []string{strings.Repeat("1", 32), strings.Repeat("2", 32), controllerID}
		}
		r.Projects = append(r.Projects, registryProject{1, charter{actions, 100, deadline, []string{"."}}, id, name, 1, 512 << 20, source.ServerSourceProfile})
		for _, who := range members {
			r.Memberships = append(r.Memberships, registryMembership{actions, 1, who, id, false})
		}
	}
	e := securityEnvelope{Schema: "codevium.security-witness/v1", Snapshot: securitySnapshot{strings.Repeat("d", 64), controllerID, 1, strings.Repeat("7", 32), "", r}}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := FreshInstall{strings.Repeat("9", 32), e.Snapshot.BodyDigest, pub, e.Snapshot.OperationID, strings.Repeat("8", 64), FreshSchemaDigest(), signInstall(t, e, key)}
	return c, pair, e, key
}
func installFixture(t *testing.T) (FreshInstall, securityEnvelope, ed25519.PrivateKey) {
	t.Helper()
	ca, key, _ := testCA(t)
	_, a, _, _ := leaf(t, ca, key, strings.Repeat("1", 32), "")
	_, b, _, _ := leaf(t, ca, key, strings.Repeat("2", 32), "")
	c, _, e, k := workflowInstallFixture(t, ca, key, a, b)
	return c, e, k
}

func TestFreshInstallRejectsInvalidAuthorityBeforeDatabase(t *testing.T) {
	c, e, key := installFixture(t)
	if _, err := installStatus(c); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func(*securityEnvelope)
	}{
		{"epoch", func(e *securityEnvelope) { e.Snapshot.Epoch = 2 }},
		{"chain", func(e *securityEnvelope) { e.Snapshot.Previous = strings.Repeat("a", 64) }},
		{"operation", func(e *securityEnvelope) { e.Snapshot.OperationID = strings.Repeat("6", 32) }},
		{"body", func(e *securityEnvelope) { e.Snapshot.BodyDigest = strings.Repeat("6", 64) }},
		{"controller-charter", func(e *securityEnvelope) { e.Snapshot.Registry.Principals[2].ControllerCharter = nil }},
		{"unknown-action", func(e *securityEnvelope) {
			e.Snapshot.Registry.Principals[2].ControllerCharter.ProjectActions = []string{"sudo"}
		}},
		{"delegation", func(e *securityEnvelope) {
			e.Snapshot.Registry.Principals[2].ControllerCharter.MaxProjectQuotaBytes = 1
		}},
		{"no-recovery", func(e *securityEnvelope) { e.Snapshot.Registry.Principals[2].GlobalActions = []string{} }},
		{"duplicate-principal", func(e *securityEnvelope) { e.Snapshot.Registry.Principals[1] = e.Snapshot.Registry.Principals[0] }},
		{"fingerprint", func(e *securityEnvelope) { e.Snapshot.Registry.Principals[0].Fingerprint = strings.Repeat("e", 64) }},
		{"evidence-key", func(e *securityEnvelope) { e.Snapshot.Registry.Principals[0].EvidencePublicKey = make([]byte, 32) }},
		{"revoked", func(e *securityEnvelope) { e.Snapshot.Registry.Roots[0].Revoked = true }},
		{"membership", func(e *securityEnvelope) { e.Snapshot.Registry.Memberships[0].Actions = []string{"step"} }},
		{"reference", func(e *securityEnvelope) { e.Snapshot.Registry.Memberships[0].PrincipalID = strings.Repeat("f", 32) }},
		{"expired", func(e *securityEnvelope) { e.Snapshot.Registry.Projects[0].Charter.Deadline = 1 }},
		{"null-array", func(e *securityEnvelope) { e.Snapshot.Registry.Principals[0].GlobalActions = nil }},
	} {
		t.Run(test.name, func(t *testing.T) {
			var changed securityEnvelope
			raw, _ := source.Canonical(e)
			if err := source.DecodeCanonical(raw, &changed); err != nil {
				t.Fatal(err)
			}
			test.change(&changed)
			bad := c
			bad.Witness = signInstall(t, changed, key)
			if _, err := StageFreshInstall(context.Background(), nil, bad); err == nil {
				t.Fatal("invalid authority reached DB")
			}
		})
	}
	for _, raw := range [][]byte{append([]byte(" "), c.Witness...), bytes.Replace(c.Witness, []byte(`"schema":"codevium.security-witness/v1"`), []byte(`"schema":"codevium.security-witness/v1","schema":"codevium.security-witness/v1"`), 1), append(bytes.Clone(c.Witness), '\n'), make([]byte, (16<<20)+1)} {
		if _, err := verifyInitialRegistry(raw, c.IssuerPublicKey, c.OperationID, c.BodyDigest, time.Now()); err == nil {
			t.Fatal("alternate witness accepted")
		}
	}
	bad := c
	bad.IssuerPublicKey = make([]byte, 32)
	if _, err := installStatus(bad); err == nil {
		t.Fatal("wrong signer")
	}
	bad = c
	bad.SchemaDigest = strings.Repeat("0", 64)
	if _, err := installStatus(bad); err == nil {
		t.Fatal("wrong schema")
	}
}

type installTx struct {
	pgx.Tx
	t                  *testing.T
	safe, empty        bool
	seen               []string
	args               [][]any
	now                time.Time
	commitErr, errorAt error
	fail               int
	commits, rollbacks int
	observedState      string
}

func (tx *installTx) Exec(_ context.Context, q string, args ...any) (pgconn.CommandTag, error) {
	tx.seen = append(tx.seen, q)
	tx.args = append(tx.args, args)
	if tx.fail > 0 && len(tx.seen) == tx.fail {
		return pgconn.CommandTag{}, tx.errorAt
	}
	return pgconn.NewCommandTag("INSERT 1"), nil
}
func (tx *installTx) QueryRow(_ context.Context, q string, _ ...any) pgx.Row {
	tx.seen = append(tx.seen, q)
	if strings.Contains(q, "FROM codevium_anchor.runtime") {
		state := tx.observedState
		if state == "" {
			state = "installed-recovering"
		}
		return revisionRow{tx.t, []any{state}, nil}
	}
	if strings.Contains(q, "FROM pg_roles i") {
		return revisionRow{tx.t, []any{tx.safe, tx.empty, tx.now}, nil}
	}
	return revisionRow{tx.t, []any{tx.now}, nil}
}

func TestFreshInstallExpiredActiveCommitReconcilesReadOnly(t *testing.T) {
	c, _, _ := installFixture(t)
	now := time.Now().Add(24 * time.Hour)
	tx := &installTx{t: t, now: now, observedState: "installed-active"}
	r, err := inspectFreshInstall(context.Background(), tx, c, now)
	if err != nil || r.State != "installed-active" || r.AuthorityCurrent || tx.commits != 0 || tx.rollbacks != 1 {
		t.Fatal(r, err)
	}
	if len(tx.seen) != 2 {
		t.Fatal("active reconciliation changed state or did not query")
	}
}
func (tx *installTx) Commit(context.Context) error   { tx.commits++; return tx.commitErr }
func (tx *installTx) Rollback(context.Context) error { tx.rollbacks++; return nil }

func TestFreshInstallTransactionRetainsRecoveryDebt(t *testing.T) {
	c, _, _ := installFixture(t)
	r, err := installStatus(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name        string
		safe, empty bool
		fail        int
		commitErr   error
		want        string
	}{{"stage", true, true, 0, nil, "installed-recovering"}, {"unsafe-role", false, true, 0, nil, "not-installed"}, {"populated", true, false, 0, nil, "not-installed"}, {"schema-failure", true, true, 4, nil, "not-installed"}, {"import-failure", true, true, 10, nil, "not-installed"}, {"commit-loss", true, true, 0, errors.New("lost"), "unknown"}} {
		t.Run(test.name, func(t *testing.T) {
			tx := &installTx{t: t, safe: test.safe, empty: test.empty, fail: test.fail, errorAt: errors.New("write failed"), commitErr: test.commitErr, now: time.Now()}
			got, err := stageFreshInstall(context.Background(), tx, c, r)
			if got.State != test.want || (err == nil) != (test.want == "installed-recovering") {
				t.Fatal(got, err)
			}
			if tx.rollbacks != 1 {
				t.Fatal("transaction not closed")
			}
			if test.want == "not-installed" && tx.commits != 0 {
				t.Fatal("failed stage committed")
			}
			if test.want == "installed-recovering" {
				joined := strings.Join(tx.seen, "\n")
				if !strings.Contains(joined, "pg_advisory_xact_lock") || !strings.Contains(joined, "SET LOCAL ROLE codevium_admin") || !strings.Contains(joined, "'recovering'") {
					t.Fatal("missing installation fence")
				}
				for _, q := range tx.seen {
					if q == schemaSQL {
						continue
					}
					if strings.Contains(q, "UPDATE ") || strings.Contains(q, "DROP ") || strings.Contains(q, "security_operations(") || strings.Contains(q, "requests(") {
						t.Fatal("installer attempts activation, reset or receipt", q)
					}
				}
				if strings.Count(joined, "INSERT INTO codevium.project_keys(") != lenMustMemberships(t, c) {
					t.Fatal("missing public key projections")
				}
			}
		})
	}
}
func lenMustMemberships(t *testing.T, c FreshInstall) int {
	e, err := verifyInitialRegistry(c.Witness, c.IssuerPublicKey, c.OperationID, c.BodyDigest, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return len(e.Snapshot.Registry.Memberships)
}

func TestFreshInstallPreparationNeverReusesIdentity(t *testing.T) {
	c, _, _ := installFixture(t)
	c.ActivationNonce = ""
	c.ResourceIncarnation = ""
	a, err := PrepareFreshInstall(c)
	if err != nil {
		t.Fatal(err)
	}
	b, err := PrepareFreshInstall(c)
	if err != nil {
		t.Fatal(err)
	}
	if a.ActivationNonce == b.ActivationNonce || a.ResourceIncarnation == b.ResourceIncarnation {
		t.Fatal("reused identity")
	}
	if _, err := PrepareFreshInstall(a); err == nil {
		t.Fatal("prepared identity overwritten")
	}
}

func TestFreshInstallExpiredAuthorityStillReconcilesExactStage(t *testing.T) {
	c, _, _ := installFixture(t)
	now := time.Now().Add(24 * time.Hour)
	if _, err := verifyInitialRegistry(c.Witness, c.IssuerPublicKey, c.OperationID, c.BodyDigest, now); err == nil {
		t.Fatal("fixture authority did not expire")
	}
	tx := &installTx{t: t, now: now}
	r, err := inspectFreshInstall(context.Background(), tx, c, now)
	if err != nil || r.State != "installed-recovering" || r.AuthorityCurrent || tx.rollbacks != 1 {
		t.Fatal(r, err)
	}
	if len(tx.seen) != 2 || !strings.Contains(tx.seen[1], "s.body=$5 AND s.signature=$6") {
		t.Fatal("exact stage not queried")
	}
	if tx.commits != 0 {
		t.Fatal("observation committed changes")
	}
}

func TestFreshInstallWitnessAbovePublicCapUsesPrivateBound(t *testing.T) {
	c, e, key := installFixture(t)
	paths := make([]string, 1000)
	for i := range paths {
		paths[i] = fmt.Sprintf("%04d/%s", i, strings.Repeat("a", 40))
	}
	r := &e.Snapshot.Registry
	r.Principals[2].ControllerCharter.MaxTotalProjects = 32
	project := r.Projects[0]
	project.Charter.Paths = paths
	r.Projects = []registryProject{}
	r.Memberships = []registryMembership{}
	for i := range 32 {
		p := project
		p.ID = fmt.Sprintf("%032x", i+16)
		r.Projects = append(r.Projects, p)
		for _, who := range []string{r.Principals[0].PrincipalID, r.Principals[2].PrincipalID} {
			r.Memberships = append(r.Memberships, registryMembership{p.Charter.Actions, 1, who, p.ID, false})
		}
	}
	c.Witness = signInstall(t, e, key)
	if len(c.Witness) <= 1<<20 {
		t.Fatal("private-bound fixture too small")
	}
	if _, err := verifyInitialRegistry(c.Witness, c.IssuerPublicKey, c.OperationID, c.BodyDigest, time.Now()); err != nil {
		t.Fatal(err)
	}
}
