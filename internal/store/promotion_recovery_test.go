// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/synthetic"
	"github.com/gonz0w/codevium/internal/wire"
)

// This exercises native SQLite/process-loss atomicity with private transaction
// artifacts. It does not substitute those artifacts for compiled Go/HTTP proof.
func TestPromotionCrashWorker(t *testing.T) {
	root := os.Getenv("CODEVIUM_TEST_PROMOTION_ROOT")
	if root == "" {
		return
	}
	s, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.providers = map[string]synthetic.Provider{}
	for _, adapter := range []string{"alpha", "beta"} {
		p, err := synthetic.Open(filepath.Join(root, "providers", adapter), adapter, s.objective)
		if err != nil {
			t.Fatal(err)
		}
		s.providers[adapter] = p
		defer p.Close()
	}
	if _, err = s.Activate(); err != nil {
		t.Fatal(err)
	}
	credential, err := security.LoadCredential(filepath.Join(root, "security", "verifier.json"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(credential.Certificate)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	l := &authLab{s: s, now: time.Now(), certs: map[string]*x509.Certificate{"verifier": cert}}
	j, err := s.loadSecurity()
	if err != nil {
		t.Fatal(err)
	}
	job, err := s.validationJob(s.db, j)
	if err != nil || job == nil {
		t.Fatal("persisted validation job missing", job, err)
	}
	envelope := proof(t, l, job, false)
	command := l.command(t, "publish-evidence", envelope, nil)
	body, err := source.Canonical(command)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "scratch", "promotion-request.json"), body, 0600); err != nil {
		t.Fatal(err)
	}
	pause := func() {
		if err := os.WriteFile(filepath.Join(root, "scratch", "promotion-boundary"), []byte("ready"), 0600); err != nil {
			t.Fatal(err)
		}
		for {
			time.Sleep(time.Second)
		}
	}
	if os.Getenv("CODEVIUM_TEST_PROMOTION_POINT") == "before" {
		s.beforeCommit = func(tx *sql.Tx) error {
			var promotions int
			if err := tx.QueryRow("SELECT count(*) FROM events WHERE kind='governing-acceptance'").Scan(&promotions); err != nil {
				return err
			}
			if promotions != 1 {
				t.Fatal("not paused at the promotion COMMIT", promotions)
			}
			pause()
			return nil
		}
	}
	l.must(t, "verifier", command)
	pause()
}

func TestKilledPromotionCommitPreservesAtomicSourceProofIntentAndReceipt(t *testing.T) {
	for _, point := range []string{"before", "after"} {
		t.Run(point, func(t *testing.T) {
			l := evidenceLab(t)
			for _, task := range l.create(t) {
				role := task.Checkpoint.Role
				completeVariant(t, l, task, role == "expiration", role == "cache", role == "status", role == "cache")
			}
			job := jobFor(t, l)
			initial := job.Composition.BaseRevision
			root := l.s.root
			for _, p := range l.s.providers {
				_ = p.Close()
			}
			l.s.providers = nil
			if err := l.s.Close(); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestPromotionCrashWorker$")
			cmd.Env = append(os.Environ(), "CODEVIUM_TEST_PROMOTION_ROOT="+root, "CODEVIUM_TEST_PROMOTION_POINT="+point)
			var diagnostic bytes.Buffer
			cmd.Stdout, cmd.Stderr = &diagnostic, &diagnostic
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			// Always reap our exact child, including a missing/failed boundary.
			defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
			deadline := time.Now().Add(10 * time.Second)
			marker := filepath.Join(root, "scratch", "promotion-boundary")
			var err error
			for time.Now().Before(deadline) {
				if _, err = os.Stat(marker); err == nil {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			if err != nil {
				t.Fatal("promotion boundary not reached", point, diagnostic.String())
			}
			l.s, err = Open(root)
			if err != nil {
				t.Fatal(err)
			}
			defer l.s.Close()
			body, err := os.ReadFile(filepath.Join(root, "scratch", "promotion-request.json"))
			if err != nil {
				t.Fatal(err)
			}
			var command wire.Command
			if err = source.DecodeCanonical(body, &command); err != nil {
				t.Fatal(err)
			}
			want := 0
			if point == "after" {
				want = 1
			}
			for _, query := range []string{"SELECT count(*) FROM evidence", "SELECT count(*) FROM operations", "SELECT count(*) FROM events WHERE kind='governing-acceptance'"} {
				if n := scalar(t, l.s, query); n != want {
					t.Fatal("partial promotion survived process loss", query, n, want)
				}
			}
			var requests int
			if err = l.s.db.QueryRow("SELECT count(*) FROM requests WHERE request_id=?", command.RequestID).Scan(&requests); err != nil || requests != want {
				t.Fatal("receipt and promotion diverged", requests, want, err)
			}
			o, err := l.s.objectiveState(l.s.db)
			if err != nil || (point == "before") != (*o.AcceptedRevision == initial) || o.BudgetReserved != int64(want) || o.BudgetSpent != 0 {
				t.Fatal("head/accounting and promotion diverged", o, err)
			}
			if want == 1 {
				revision, _, err := l.s.Revision(*o.AcceptedRevision)
				if err != nil || revision.ParentID == nil || *revision.ParentID != initial || revision.TreeID != job.Composition.TreeID || !slices.Equal(revision.Dependencies.Revisions, job.Composition.Members) {
					t.Fatal("committed revision lost parent/tree/causal members", revision, err)
				}
				var event []byte
				if err = l.s.db.QueryRow("SELECT body FROM events WHERE kind='governing-acceptance'").Scan(&event); err != nil {
					t.Fatal(err)
				}
				var accepted struct {
					Artifact      string `json:"artifact"`
					CompositionID string `json:"composition_id"`
					EvidenceID    string `json:"evidence_id"`
					RevisionID    string `json:"revision_id"`
				}
				if json.Unmarshal(event, &accepted) != nil || accepted.CompositionID != job.CompositionID || accepted.RevisionID != *o.AcceptedRevision || accepted.EvidenceID != source.ID("evidence", command.Payload) {
					t.Fatal("accepted causal identity changed", accepted)
				}
				var response []byte
				var digest string
				if err = l.s.db.QueryRow("SELECT response,body_digest FROM requests WHERE request_id=?", command.RequestID).Scan(&response, &digest); err != nil {
					t.Fatal(err)
				}
				if digest != source.ID("request", body) {
					t.Fatal("committed receipt changed canonical request identity")
				}
				var receipt wire.Response
				var committed Objective
				if source.DecodeCanonical(response, &receipt) != nil || json.Unmarshal(receipt.Data, &committed) != nil || committed.AcceptedRevision == nil || *committed.AcceptedRevision != accepted.RevisionID || committed.BudgetReserved != 1 {
					t.Fatal("durable receipt lost committed head/reservation")
				}
			}
			l.s.providers = map[string]synthetic.Provider{}
			for _, adapter := range []string{"alpha", "beta"} {
				p, err := synthetic.Open(filepath.Join(root, "providers", adapter), adapter, l.s.objective)
				if err != nil {
					t.Fatal(err)
				}
				defer p.Close()
				l.s.providers[adapter] = p
				view, err := p.Call(context.Background(), synthetic.Request{Action: "inventory"})
				if err != nil || len(view.Snapshot.View.Resources) != 0 {
					t.Fatal("promotion COMMIT dispatched an external effect", view, err)
				}
			}
			if _, err = l.s.Activate(); err != nil {
				t.Fatal(err)
			}
			l.now = time.Now() // The helper issued this envelope on the real clock.
			_, err = l.do("verifier", command)
			expectFault(t, err, "authority-changed")
			if err = l.s.VerifyAuthority(); err != nil {
				t.Fatal("recovered atomic state failed integrity", err)
			}
		})
	}
}
