// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/synthetic"
	"github.com/gonz0w/codevium/internal/validation"
)

func evidenceLab(t *testing.T) *authLab {
	return evidenceLabProfile(t, "")
}
func evidenceLabProfile(t *testing.T, profile string) *authLab {
	t.Helper()
	l := authorityLab(t)
	if e := l.s.ConfigureSynthetic([]string{"alpha", "beta"}); e != nil {
		t.Fatal(e)
	}
	goBinary, e := filepath.Abs("../../.tools/go/bin/go")
	if e != nil {
		t.Fatal(e)
	}
	if e = l.s.ConfigureValidationProfile(goBinary, profile); e != nil {
		t.Fatal(e)
	}
	l.s.providers = map[string]synthetic.Provider{}
	for _, a := range []string{"alpha", "beta"} {
		p, e := synthetic.Open(filepath.Join(l.s.root, "providers", a), a, l.s.objective)
		if e != nil {
			t.Fatal(e)
		}
		l.s.providers[a] = p
		t.Cleanup(func() { _ = p.Close() })
	}
	if _, e = l.s.Activate(); e != nil {
		t.Fatal(e)
	}
	return l
}
func completeVariant(t *testing.T, l *authLab, task Task, short, cache, status, repair bool) {
	t.Helper()
	if task.State != "owned" {
		task = l.claim(t, "agent-a", task)
	}
	tree, blobs := validation.Variant(short, cache, status, repair)
	files := map[string]string{}
	for _, entry := range tree {
		files[entry.Path] = string(blobs[*entry.Blob])
	}
	published := publish(t, l.s, task.SourceRevision, "", files)
	l.must(t, "agent-a", l.command(t, "publish-candidate", struct {
		RevisionID string `json:"revision_id"`
	}{published.RevisionID}, &task))
}
func jobFor(t *testing.T, l *authLab) *ValidationJob {
	t.Helper()
	l.must(t, "controller", l.command(t, "step", struct {
		Advance int `json:"advance"`
	}{0}, nil))
	l.must(t, "controller", l.command(t, "step", struct {
		Advance int `json:"advance"`
	}{0}, nil))
	j, e := l.s.loadSecurity()
	if e != nil {
		t.Fatal(e)
	}
	job, e := l.s.validationJob(l.s.db, j)
	if e != nil || job == nil {
		t.Fatal(job, e)
	}
	return job
}

// This helper is a private transaction mechanism fixture. Actual builds and
// public verifier execution are separately required by the compiled CLI lane.
func proof(t *testing.T, l *authLab, job *ValidationJob, fail bool) validation.Envelope {
	t.Helper()
	artifact := []byte("transaction mechanism fixture " + job.CompositionID)
	id := source.ID("blob", artifact)
	l.must(t, "verifier", l.command(t, "put-blob", Chunk{BlobID: id, Bytes: artifact, Final: true, TotalBytes: len(artifact)}, nil))
	j, e := l.s.loadSecurity()
	if e != nil {
		t.Fatal(e)
	}
	p := validation.Expected(job.Manifest, job.Composition, job.CompositionID, id, validation.Raw(artifact), j.Charter.Contract, j.PolicyEpoch, j.TrustEpoch, job.IssuerEpoch, job.Authority.LogicalTime)
	if fail {
		p.Passed = false
		p.Failures = []string{"SESSION-EXPIRED-CACHE-HIT"}
	}
	key, e := evidenceKey(l.s.securityDir())
	if e != nil {
		t.Fatal(e)
	}
	envelope, e := validation.Sign(p, key)
	if e != nil {
		t.Fatal(e)
	}
	return envelope
}
func TestEvidenceFailureCreatesBoundRepairAndAtomicPromotionIntent(t *testing.T) {
	l := evidenceLab(t)
	tasks := l.create(t)
	for _, task := range tasks {
		completeVariant(t, l, task, task.Checkpoint.Role == "expiration", task.Checkpoint.Role == "cache", task.Checkpoint.Role == "status", false)
	}
	job := jobFor(t, l)
	base := *job.Objective.AcceptedRevision
	envelope := proof(t, l, job, true)
	c := l.command(t, "publish-evidence", envelope, nil)
	l.must(t, "verifier", c)
	l.must(t, "verifier", c)
	if scalar(t, l.s, "SELECT count(*) FROM evidence") != 1 || scalar(t, l.s, "SELECT count(*) FROM operations") != 0 {
		t.Fatal("failure/replay allocated effects")
	}
	head, _ := l.s.Head()
	if head != base {
		t.Fatal("failed composition promoted")
	}
	all, e := l.s.taskList(l.s.db)
	if e != nil {
		t.Fatal(e)
	}
	var repair Task
	for _, task := range all {
		if task.Checkpoint.Role == "repair" {
			repair = task
		}
	}
	if !strings.Contains(string(repair.Checkpoint.Context), job.CompositionID) || repair.SourceRevision == nil || *repair.SourceRevision != base {
		t.Fatal("repair context not bound")
	}
	if repair.FixtureDigest == nil {
		t.Fatal("authoritative repair binding missing")
	}
	bindingID := *repair.FixtureDigest
	repair = l.claim(t, "agent-a", repair)
	response := l.must(t, "agent-a", l.command(t, "checkpoint", struct {
		Context json.RawMessage `json:"context"`
	}{json.RawMessage(`{"untrusted-agent-note":"replace repair history"}`)}, &repair))
	if e = json.Unmarshal(response.Data, &repair); e != nil {
		t.Fatal(e)
	}
	if repair.FixtureDigest == nil || *repair.FixtureDigest != bindingID || l.s.repairIntegrity(l.s.db, repair) != nil {
		t.Fatal("agent checkpoint altered governing repair context")
	}
	completeVariant(t, l, repair, true, true, true, true)
	job = jobFor(t, l)
	envelope = proof(t, l, job, false)
	c = l.command(t, "publish-evidence", envelope, nil)
	// A real deferred FK failure at COMMIT must roll back evidence, accepted head,
	// receipt, plan, reservation and intent together.
	l.s.beforeCommit = func(tx *sql.Tx) error {
		if _, e := tx.Exec("PRAGMA defer_foreign_keys=ON"); e != nil {
			return e
		}
		_, e := tx.Exec("INSERT INTO changes VALUES(?,?,'deferred evidence commit failure')", strings.Repeat("f", 32), strings.Repeat("e", 32))
		return e
	}
	_, e = l.do("verifier", c)
	if e == nil {
		t.Fatal("COMMIT failure accepted")
	}
	l.s.beforeCommit = nil
	head, _ = l.s.Head()
	if head != base || scalar(t, l.s, "SELECT count(*) FROM evidence") != 1 || scalar(t, l.s, "SELECT count(*) FROM operations") != 0 || scalar(t, l.s, "SELECT budget_reserved FROM objectives") != 0 {
		t.Fatal("failed acceptance leaked partial state")
	}
	l.must(t, "verifier", c)
	l.must(t, "verifier", c)
	o, e := l.s.objectiveState(l.s.db)
	if e != nil {
		t.Fatal(e)
	}
	if o.State != "deploying" || *o.AcceptedRevision == base || o.BudgetReserved != 1 || scalar(t, l.s, "SELECT count(*) FROM operations") != 1 {
		t.Fatal("promotion/intent not atomic", o)
	}
	if scalar(t, l.s, "SELECT attempts FROM operations") != 0 {
		t.Fatal("effect dispatched during acceptance")
	}
	if e = l.s.VerifyAuthority(); e != nil {
		t.Fatal(e)
	}
	providers := l.s.providers
	l.s.providers = nil
	l.must(t, "verifier", c) // A lost acceptance reply remains recoverable during provider outage.
	l.s.providers = providers
	l.must(t, "controller", l.command(t, "step", struct {
		Advance int `json:"advance"`
	}{0}, nil))
	if scalar(t, l.s, "SELECT count(*) FROM bindings") != 1 {
		t.Fatal("committed intent not driven")
	}
}
func TestEvidenceCurrentEpochAndLateCommitAuthority(t *testing.T) {
	for _, mode := range []string{"issuer-revoked", "policy-before", "trust-before", "policy-at-commit", "substituted-artifact", "agent-cannot-publish"} {
		t.Run(mode, func(t *testing.T) {
			l := evidenceLab(t)
			tasks := l.create(t)
			for _, task := range tasks {
				completeVariant(t, l, task, task.Checkpoint.Role == "expiration", task.Checkpoint.Role == "cache", task.Checkpoint.Role == "status", task.Checkpoint.Role == "cache")
			}
			job := jobFor(t, l)
			envelope := proof(t, l, job, false)
			command := l.command(t, "publish-evidence", envelope, nil)
			label := "verifier"
			switch mode {
			case "issuer-revoked":
				if _, e := l.s.ChangeCredential(job.Manifest.Issuer, true, l.now); e != nil {
					t.Fatal(e)
				}
			case "policy-before", "trust-before":
				j, _ := l.s.loadSecurity()
				j.Generation++
				if mode == "policy-before" {
					j.PolicyEpoch++
				} else {
					j.TrustEpoch++
				}
				if e := security.Save(l.s.securityDir(), j); e != nil {
					t.Fatal(e)
				}
				if e := l.s.transaction(func(tx *sql.Tx) error { return l.s.mirrorSecurity(tx, j) }); e != nil {
					t.Fatal(e)
				}
			case "policy-at-commit":
				l.s.beforeCommit = func(*sql.Tx) error {
					j, e := l.s.loadSecurity()
					if e != nil {
						return e
					}
					j.Generation++
					j.PolicyEpoch++
					return security.Save(l.s.securityDir(), j)
				}
			case "substituted-artifact":
				var p validation.Predicate
				_ = json.Unmarshal(envelope.Payload, &p)
				p.ArtifactBlob = strings.Repeat("a", 64)
				key, _ := evidenceKey(l.s.securityDir())
				envelope, _ = validation.Sign(p, key)
				command = l.command(t, "publish-evidence", envelope, nil)
			case "agent-cannot-publish":
				label = "agent-a"
			}
			if _, e := l.do(label, command); e == nil {
				t.Fatal("stale/unauthorized proof accepted")
			}
			l.s.beforeCommit = nil
			head, _ := l.s.Head()
			if head != *job.Objective.AcceptedRevision || scalar(t, l.s, "SELECT count(*) FROM evidence") != 0 || scalar(t, l.s, "SELECT count(*) FROM operations") != 0 {
				t.Fatal("rejected proof changed state")
			}
		})
	}
}
func TestFixtureConfigurationAndDesiredSubjectsAreGoverned(t *testing.T) {
	l := evidenceLab(t)
	if e := l.s.ConfigureValidation("/bin/sh"); e == nil {
		t.Fatal("fixture reconfiguration allowed")
	}
	if e := l.s.validationMetadata(l.s.db); e != nil {
		t.Fatal(e)
	}
	if e := os.Remove(filepath.Join(l.s.securityDir(), "validation.configured")); e != nil {
		t.Fatal(e)
	}
	if e := os.Remove(filepath.Join(l.s.securityDir(), "validation.manifest")); e != nil {
		t.Fatal(e)
	}
	if _, e := l.s.Activate(); e == nil {
		t.Fatal("deleted manifest metadata activated")
	}
	_, e := l.do("controller", l.command(t, "step", struct {
		Advance int `json:"advance"`
	}{0}, nil))
	if e == nil {
		t.Fatal("deleted manifest metadata authorized")
	}
}

func TestManagedStateInspectionToleratesOwnedScratchRetirement(t *testing.T) {
	s := newStore(t)
	scratch := filepath.Join(s.root, "scratch", "compiler-transient")
	if e := os.Mkdir(scratch, 0700); e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-done:
				return
			default:
			}
			for _, name := range []string{"a", "b", "c", "d"} {
				path := filepath.Join(scratch, name)
				_ = os.WriteFile(path, []byte("compiler intermediate"), 0600)
				_ = os.Remove(path)
			}
		}
	}()
	defer func() { close(done); <-stopped }()
	for n := 0; n < 200; n++ {
		if _, e := s.managedBytes(); e != nil {
			t.Fatal("retired temporary file blocked authority inspection", e)
		}
	}
}

func TestHistoricalEvidenceIntegrityAndBackupRejectCorruption(t *testing.T) {
	l := evidenceLab(t)
	tasks := l.create(t)
	for _, task := range tasks {
		completeVariant(t, l, task, task.Checkpoint.Role == "expiration", task.Checkpoint.Role == "cache", task.Checkpoint.Role == "status", task.Checkpoint.Role == "cache")
	}
	job := jobFor(t, l)
	l.must(t, "verifier", l.command(t, "publish-evidence", proof(t, l, job, false), nil))
	if _, e := l.s.ChangeCredential(job.Manifest.Issuer, true, l.now); e != nil {
		t.Fatal(e)
	}
	// Revocation denies new work; it must not erase truthful historical proofs.
	if e := l.s.VerifyAuthority(); e != nil {
		t.Fatal(e)
	}
	backup, e := l.s.BackupAuthority()
	if e != nil {
		t.Fatal(e)
	}
	blob, e := os.ReadFile(filepath.Join(backup, "snapshot.db"))
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(blob), "PRIVATE KEY") {
		t.Fatal("private key entered authority backup")
	}
	if _, e = l.s.db.Exec("DROP TRIGGER immutable_evidence"); e != nil {
		t.Fatal(e)
	}
	if _, e = l.s.db.Exec("UPDATE evidence SET signature=zeroblob(64)"); e != nil {
		t.Fatal(e)
	}
	if e = l.s.VerifyAuthority(); e == nil {
		t.Fatal("corrupt historical evidence verified")
	}
	if _, e = l.s.BackupAuthority(); e == nil {
		t.Fatal("corrupt historical evidence backed up")
	}
}

func TestVerifierCleanupDebtBlocksAcceptanceAndTerminalCancellation(t *testing.T) {
	l := evidenceLab(t)
	tasks := l.create(t)
	for _, task := range tasks {
		completeVariant(t, l, task, task.Checkpoint.Role == "expiration", task.Checkpoint.Role == "cache", task.Checkpoint.Role == "status", task.Checkpoint.Role == "cache")
	}
	job := jobFor(t, l)
	command := l.command(t, "publish-evidence", proof(t, l, job, false), nil)
	if e := security.Atomic(filepath.Join(l.s.securityDir(), "validation.failure"), []byte("independently unproved owned cleanup")); e != nil {
		t.Fatal(e)
	}
	if _, e := l.do("verifier", command); e == nil {
		t.Fatal("cleanup debt allowed acceptance")
	}
	head, _ := l.s.Head()
	if head != *job.Objective.AcceptedRevision || scalar(t, l.s, "SELECT count(*) FROM evidence") != 0 {
		t.Fatal("debt changed acceptance")
	}
	l.must(t, "controller", l.command(t, "step", struct {
		Advance int `json:"advance"`
	}{0}, nil))
	o, _ := l.s.objectiveState(l.s.db)
	if o.State != "blocked" || o.BlockReason == nil || *o.BlockReason != "verifier-unavailable-or-cleanup-debt" {
		t.Fatal("worker loss not durably blocked", o)
	}
	l.must(t, "controller", l.command(t, "cancel", struct{}{}, nil))
	l.must(t, "controller", l.command(t, "step", struct {
		Advance int `json:"advance"`
	}{0}, nil))
	o, _ = l.s.objectiveState(l.s.db)
	if o.State != "cancelling" {
		t.Fatal("unproved cleanup declared cancelled", o)
	}
}

func TestGovernedTargetCannotDiscardRequiredAgentFeatures(t *testing.T) {
	l := evidenceLab(t)
	for _, task := range l.create(t) {
		completeVariant(t, l, task, task.Checkpoint.Role == "expiration", false, task.Checkpoint.Role == "status", false)
	}
	for n := 0; n < 2; n++ {
		l.must(t, "controller", l.command(t, "step", struct {
			Advance int `json:"advance"`
		}{0}, nil))
	}
	o, e := l.s.objectiveState(l.s.db)
	if e != nil {
		t.Fatal(e)
	}
	if o.State != "blocked" || o.BlockReason == nil || *o.BlockReason != "fixture-not-allowlisted" {
		t.Fatal("dropping cache goal reached governing acceptance", o)
	}
	if scalar(t, l.s, "SELECT count(*) FROM evidence") != 0 || scalar(t, l.s, "SELECT count(*) FROM operations") != 0 {
		t.Fatal("discarded goal promoted or executed")
	}
}
