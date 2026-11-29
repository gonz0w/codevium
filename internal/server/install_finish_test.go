// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type finishTx struct {
	pgx.Tx
	t                           *testing.T
	c                           FreshInstall
	e                           securityEnvelope
	roles, unused, active       bool
	now, after                  time.Time
	projection                  []byte
	commitErr                   error
	updateRows                  int64
	schemaVersion               int
	seen                        []string
	commits, rollbacks, updates int
}

func (tx *finishTx) Exec(_ context.Context, q string, args ...any) (pgconn.CommandTag, error) {
	tx.seen = append(tx.seen, q)
	if strings.HasPrefix(q, "UPDATE ") {
		tx.updates++
		if len(args) != 2 || args[0] != tx.c.ActivationNonce || args[1] != sha256Hex(tx.c.Witness) {
			tx.t.Fatal("activation lost exact pins")
		}
		if !strings.Contains(q, "singleton") || !strings.Contains(q, "security_epoch=") {
			tx.t.Fatal("activation lost conditional authority")
		}
		if tx.updateRows == 1 {
			return pgconn.NewCommandTag("UPDATE 1"), nil
		}
		return pgconn.NewCommandTag("UPDATE 0"), nil
	}
	return pgconn.NewCommandTag("SET"), nil
}
func (tx *finishTx) QueryRow(_ context.Context, q string, _ ...any) pgx.Row {
	tx.seen = append(tx.seen, q)
	var values []any
	switch {
	case strings.Contains(q, "FROM pg_roles i"):
		values = []any{tx.roles}
	case strings.Contains(q, "FROM codevium_anchor.runtime"):
		epoch := int64(0)
		digest := ""
		if tx.active {
			epoch = 1
			digest = sha256Hex(tx.c.Witness)
		}
		values = []any{tx.c.ActivationNonce, epoch, digest, tx.active}
	case strings.Contains(q, "FROM codevium.server_meta"):
		mode := "recovering"
		if tx.active {
			mode = "active"
		}
		version := tx.schemaVersion
		if version == 0 {
			version = 2
		}
		values = []any{version, tx.c.ActivationNonce, tx.c.ResourceIncarnation, int64(1), sha256Hex(tx.c.Witness), mode, (*string)(nil), tx.now}
	case strings.Contains(q, "FROM codevium.authority_snapshots WHERE epoch=1"):
		values = []any{tx.c.OperationID, tx.c.Witness, tx.e.Signature}
	case q == installedRegistrySQL:
		values = []any{tx.projection}
	case q == freshOperationalStateSQL:
		values = []any{tx.unused}
	case q == `SELECT clock_timestamp()`:
		values = []any{tx.after}
	default:
		tx.t.Fatal("unexpected finish query", q)
	}
	return revisionRow{tx.t, values, nil}
}
func (tx *finishTx) Commit(context.Context) error   { tx.commits++; return tx.commitErr }
func (tx *finishTx) Rollback(context.Context) error { tx.rollbacks++; return nil }
func newFinishTx(t *testing.T, c FreshInstall) *finishTx {
	t.Helper()
	e, err := verifyInitialRegistry(c.Witness, c.IssuerPublicKey, c.OperationID, c.BodyDigest, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	projection, err := source.Canonical(expectedInstalledRegistry(e))
	if err != nil {
		t.Fatal(err)
	}
	return &finishTx{t: t, c: c, e: e, roles: true, unused: true, now: time.Now(), after: time.Now(), projection: projection, updateRows: 1}
}
func privateWitnessDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestFreshInstallFinishPublishesBeforeAtomicActivation(t *testing.T) {
	c, _, _ := installFixture(t)
	tx := newFinishTx(t, c)
	r, err := installStatus(c)
	if err != nil {
		t.Fatal(err)
	}
	r.State = "unknown"
	dir := privateWitnessDir(t)
	got, err := finishFreshInstall(context.Background(), tx, dir, c, r)
	if err != nil || got.State != "installed-active" || tx.commits != 1 || tx.updates != 2 || tx.rollbacks != 1 {
		t.Fatal(got, err)
	}
	body, err := os.ReadFile(filepath.Join(dir, "epoch-1.json"))
	if err != nil || !bytes.Equal(body, c.Witness) {
		t.Fatal("missing exact durable witness")
	}
	pointer, err := os.ReadFile(filepath.Join(dir, "current.json"))
	if err != nil {
		t.Fatal(err)
	}
	var p initialWitnessPointer
	if source.DecodeCanonical(pointer, &p) != nil || p.Digest != sha256Hex(c.Witness) || p.Epoch != 1 {
		t.Fatal("bad witness pointer")
	}
	joined := strings.Join(tx.seen, "\n")
	if strings.Index(joined, "FROM codevium_anchor.runtime") > strings.Index(joined, "FROM codevium.server_meta") {
		t.Fatal("authority lock order changed")
	}
	if strings.Index(joined, "SELECT clock_timestamp()") > strings.Index(joined, "UPDATE codevium_anchor.runtime") {
		t.Fatal("activation precedes fresh-time check")
	}
}

func TestFreshInstallFinishRetainsEveryUncertainBoundary(t *testing.T) {
	c, _, _ := installFixture(t)
	r, _ := installStatus(c)
	r.State = "unknown"
	for _, name := range []string{"unsafe-role", "corrupt-import", "operational-debt", "expired-before", "expired-after-witness", "conflicting-witness", "conditional-miss", "commit-loss"} {
		t.Run(name, func(t *testing.T) {
			tx := newFinishTx(t, c)
			dir := privateWitnessDir(t)
			want := "unknown"
			wantUpdates, wantCommits := 0, 0
			switch name {
			case "unsafe-role":
				tx.roles = false
			case "corrupt-import":
				var p map[string]any
				if json.Unmarshal(tx.projection, &p) != nil {
					t.Fatal("invalid projection")
				}
				p["keys"] = []any{}
				tx.projection, _ = source.Canonical(p)
			case "operational-debt":
				tx.unused = false
			case "expired-before":
				tx.now = tx.now.Add(24 * time.Hour)
			case "expired-after-witness":
				tx.after = tx.after.Add(24 * time.Hour)
				want = "installed-recovering"
			case "conflicting-witness":
				if err := os.WriteFile(filepath.Join(dir, "epoch-1.json"), []byte("retained partial bytes"), 0600); err != nil {
					t.Fatal(err)
				}
				want = "installed-recovering"
			case "conditional-miss":
				tx.updateRows = 0
				want = "installed-recovering"
				wantUpdates = 1
			case "commit-loss":
				tx.commitErr = errors.New("backend committed; acknowledgement lost")
				wantUpdates = 2
				wantCommits = 1
			}
			got, err := finishFreshInstall(context.Background(), tx, dir, c, r)
			if err == nil || got.State != want || tx.updates != wantUpdates || tx.commits != wantCommits || tx.rollbacks != 1 {
				t.Fatal(got, err, tx.updates, tx.commits)
			}
			if name == "expired-after-witness" || name == "commit-loss" {
				if _, err := os.Stat(filepath.Join(dir, "current.json")); err != nil {
					t.Fatal("witness debt discarded")
				}
			}
			if name == "conflicting-witness" {
				b, _ := os.ReadFile(filepath.Join(dir, "epoch-1.json"))
				if string(b) != "retained partial bytes" {
					t.Fatal("conflicting evidence overwritten")
				}
			}
		})
	}
}

func TestFreshInstallWitnessExactReplayAndRetainedConflict(t *testing.T) {
	c, _, _ := installFixture(t)
	dir := privateWitnessDir(t)
	w, err := openInitialWitness(context.Background(), dir, c)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	w.close()
	before, err := os.Stat(filepath.Join(dir, "epoch-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	w, err = openInitialWitness(context.Background(), dir, c)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.publish(context.Background()); err != nil {
		t.Fatal("exact replay denied", err)
	}
	w.close()
	after, _ := os.Stat(filepath.Join(dir, "epoch-1.json"))
	if !os.SameFile(before, after) {
		t.Fatal("immutable witness inode replaced")
	}
	if err = os.WriteFile(filepath.Join(dir, "epoch-2.json"), []byte("unexplained newer epoch"), 0600); err != nil {
		t.Fatal(err)
	}
	if w, err = openInitialWitness(context.Background(), dir, c); err == nil {
		w.close()
		t.Fatal("newer retained epoch ignored")
	}
}

func TestFreshInstallWitnessDirectorySyncFailureRetainsPublication(t *testing.T) {
	c, _, _ := installFixture(t)
	dir := privateWitnessDir(t)
	w, err := openInitialWitness(context.Background(), dir, c)
	if err != nil {
		t.Fatal(err)
	}
	// A deliberately closed owned descriptor makes the real final fsync fail.
	// This tests error retention, not storage/power-loss durability.
	if err = w.directory.Close(); err != nil {
		t.Fatal(err)
	}
	if err = w.publish(context.Background()); err == nil {
		t.Fatal("failed directory sync acknowledged")
	}
	w.close()
	for _, name := range []string{"lock", "epoch-1.json", "current.json"} {
		if _, err = os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatal("publication evidence discarded", name, err)
		}
	}
	w, err = openInitialWitness(context.Background(), dir, c)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	if err = w.publish(context.Background()); err != nil {
		t.Fatal("exact retained publication could not be resynchronized", err)
	}
}

func TestFreshInstallWitnessInterruptedPointerAndLockDeadline(t *testing.T) {
	c, _, _ := installFixture(t)
	dir := privateWitnessDir(t)
	w, err := openInitialWitness(context.Background(), dir, c)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.immutable("epoch-1.json", w.body); err != nil {
		t.Fatal(err)
	}
	if err = w.immutable(w.pending, w.pointer); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if other, err := openInitialWitness(ctx, dir, c); err == nil {
		other.close()
		t.Fatal("concurrent witness lock admitted")
	}
	w.close()
	w, err = openInitialWitness(context.Background(), dir, c)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	if err = w.publish(context.Background()); err != nil {
		t.Fatal("exact interrupted pointer could not resume", err)
	}
}

func TestFreshInstallWitnessRejectsSymlinkAndMalformedPointer(t *testing.T) {
	c, _, _ := installFixture(t)
	for _, name := range []string{"symlink", "bad-pointer", "partial-pointer"} {
		t.Run(name, func(t *testing.T) {
			dir := privateWitnessDir(t)
			switch name {
			case "symlink":
				if err := os.Symlink("lock", filepath.Join(dir, "epoch-1.json")); err != nil {
					t.Fatal(err)
				}
			case "bad-pointer":
				if err := os.WriteFile(filepath.Join(dir, "current.json"), []byte(`{"digest":"wrong"}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "partial-pointer":
				if err := os.WriteFile(filepath.Join(dir, "current-"+c.OperationID+"-"+sha256Hex(c.Witness)+".tmp"), []byte("partial"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			w, err := openInitialWitness(context.Background(), dir, c)
			if err != nil {
				return
			}
			defer w.close()
			if err = w.publish(context.Background()); err == nil {
				t.Fatal("invalid witness artifact admitted")
			}
		})
	}
}

func TestFreshInstallFinishNeverRepeatsCommittedActivation(t *testing.T) {
	c, _, _ := installFixture(t)
	r, _ := installStatus(c)
	r.State = "unknown"
	tx := newFinishTx(t, c)
	tx.active = true
	dir := privateWitnessDir(t)
	got, err := finishFreshInstall(context.Background(), tx, dir, c, r)
	if err == nil || got.State != "installed-active" || tx.updates != 0 || tx.commits != 0 {
		t.Fatal(got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("active reconciliation wrote a witness artifact")
	}
}

func TestFreshInstallWitnessFIFORefusesBeforeBlockingRead(t *testing.T) {
	c, _, _ := installFixture(t)
	for _, name := range []string{"current.json", "epoch-1.json", "lock"} {
		t.Run(name, func(t *testing.T) {
			dir := privateWitnessDir(t)
			if err := syscall.Mkfifo(filepath.Join(dir, name), 0600); err != nil {
				t.Fatal(err)
			}
			w, err := openInitialWitness(context.Background(), dir, c)
			if err != nil {
				return
			}
			defer w.close()
			if err = w.publish(context.Background()); err == nil {
				t.Fatal("retained nonregular witness file admitted")
			}
		})
	}
}

func TestFreshInstallLargeCertificateMembershipsFitFinishProjection(t *testing.T) {
	// A valid initial registry can project 1024 public bindings. Encoding full
	// DER per binding used to exceed finish's cap despite a small signed input.
	c, e, key := installFixture(t)
	ca, caKey, _ := testCA(t)
	r := &e.Snapshot.Registry
	r.Roots = []registryRoot{{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})), security.Fingerprint(ca.Raw), false, 1, security.Fingerprint(ca.Raw)}}
	standing := *r.Principals[2].ControllerCharter
	standing.MaxTotalProjects = 32
	r.Principals = []registryPrincipal{}
	controller := fmt.Sprintf("%032x", 32)
	e.Snapshot.ControllerID = controller
	for i := range 32 {
		id := fmt.Sprintf("%032x", i+1)
		pair, cert, _, _ := leaf(t, ca, caKey, id, "")
		template := *cert
		template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 99}, Value: make([]byte, 14500)}}
		der, err := x509.CreateCertificate(rand.Reader, &template, ca, &pair.PrivateKey.(*ecdsa.PrivateKey).PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		large, err := x509.ParseCertificate(der)
		if err != nil || len(der) > 16384 {
			t.Fatal("invalid large fixture certificate", err)
		}
		p := registryPrincipal{CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), Class: "agent", CredentialEpoch: 1, Fingerprint: security.Fingerprint(der), GlobalActions: []string{}, NotAfter: large.NotAfter.Unix(), PrincipalID: id}
		if id == controller {
			p.Class = "controller"
			p.ControllerCharter = &standing
			p.GlobalActions = []string{"server:recover"}
		}
		r.Principals = append(r.Principals, p)
	}
	project := r.Projects[0]
	r.Projects = []registryProject{}
	r.Memberships = []registryMembership{}
	oldCertificateCopies := 0
	for i := range 32 {
		p := project
		p.ID = fmt.Sprintf("%032x", i+16)
		r.Projects = append(r.Projects, p)
		for _, principal := range r.Principals {
			r.Memberships = append(r.Memberships, registryMembership{p.Charter.Actions, 1, principal.PrincipalID, p.ID, false})
			cert, _ := publicCertificate(principal.CertificatePEM)
			oldCertificateCopies += 2 * len(cert.Raw)
		}
	}
	c.Witness = signInstall(t, e, key)
	verified, err := verifyInitialRegistry(c.Witness, c.IssuerPublicKey, c.OperationID, c.BodyDigest, time.Now())
	if err != nil {
		t.Fatal("large valid initial authority rejected", err)
	}
	projection, err := source.Canonical(expectedInstalledRegistry(verified))
	if err != nil {
		t.Fatal(err)
	}
	if oldCertificateCopies <= 16<<20 || len(projection) > 16<<20 {
		t.Fatal("valid derived representation does not fit", oldCertificateCopies, len(projection))
	}
	if !strings.Contains(installedRegistrySQL, "k.certificate=p.certificate") || !strings.Contains(installedRegistrySQL, "k.evidence_key IS NOT DISTINCT FROM p.evidence_key") {
		t.Fatal("derived keys no longer compare exact principal material")
	}
}

func TestFreshInstallRefusesOldSchemaBeforeWitness(t *testing.T) {
	c, _, _ := installFixture(t)
	tx := newFinishTx(t, c)
	tx.schemaVersion = 1
	r, err := installStatus(c)
	if err != nil {
		t.Fatal(err)
	}
	dir := privateWitnessDir(t)
	_, err = finishFreshInstall(context.Background(), tx, dir, c, r)
	if err == nil || tx.commits != 0 || tx.updates != 0 {
		t.Fatal("format1 admitted new writer", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("old schema touched witness", err)
	}
}
