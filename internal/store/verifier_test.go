// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/validation"
)

func TestVerifierReplacementResumesExactPersistedValidation(t *testing.T) {
	l := evidenceLab(t)
	for _, task := range l.create(t) {
		completeVariant(t, l, task, task.Checkpoint.Role == "expiration", task.Checkpoint.Role == "cache", task.Checkpoint.Role == "status", false)
	}
	before := jobFor(t, l)
	path := filepath.Join(l.s.securityDir(), "validation.unavailable")
	if e := security.Atomic(path, []byte("replacement in progress")); e != nil {
		t.Fatal(e)
	}
	deliveryStep(t, l)
	deliveryState(t, l, "blocked")
	if e := validation.RemovePrivate(path); e != nil {
		t.Fatal(e)
	}
	deliveryStep(t, l)
	deliveryState(t, l, "validating")
	j, e := l.s.loadSecurity()
	if e != nil {
		t.Fatal(e)
	}
	after, e := l.s.validationJob(l.s.db, j)
	if e != nil || after == nil || after.CompositionID != before.CompositionID || !sameID(after.Objective.AcceptedRevision, before.Objective.AcceptedRevision) {
		t.Fatal("lost durable validation context", after, e)
	}
	if e = security.Atomic(filepath.Join(l.s.securityDir(), "validation.failure"), []byte("unproved cleanup")); e != nil {
		t.Fatal(e)
	}
	deliveryStep(t, l)
	deliveryStep(t, l)
	deliveryState(t, l, "blocked")
}

func TestCancellationWaitsForOwnedSessionAndReplacementBarrier(t *testing.T) {
	for _, mode := range []string{"session", "replacement", "unavailable-without-debt"} {
		t.Run(mode, func(t *testing.T) {
			l := evidenceLab(t)
			l.create(t)
			var session validation.Session
			var e error
			if mode == "session" {
				session, e = validation.NewSession(l.s.root)
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { _ = os.RemoveAll(session.Cache) })
			} else {
				if e = security.Atomic(filepath.Join(l.s.securityDir(), "validation.unavailable"), []byte("no current verifier")); e != nil {
					t.Fatal(e)
				}
				if mode == "replacement" {
					if e = security.Atomic(filepath.Join(l.s.securityDir(), "validation.replacing"), []byte("ownership barrier")); e != nil {
						t.Fatal(e)
					}
				}
			}
			l.must(t, "controller", l.command(t, "cancel", struct{}{}, nil))
			deliveryStep(t, l)
			if mode == "unavailable-without-debt" {
				deliveryState(t, l, "cancelled")
				return
			}
			deliveryState(t, l, "cancelling")
			if mode == "session" {
				e = validation.RetireSession(context.Background(), l.s.root, session)
			} else {
				e = validation.RemovePrivate(filepath.Join(l.s.securityDir(), "validation.replacing"))
			}
			if e != nil {
				t.Fatal(e)
			}
			deliveryStep(t, l)
			deliveryState(t, l, "cancelled")
		})
	}
}

func TestRestoreDoesNotCloneOwnedVerifierAndPreservesSessionBudget(t *testing.T) {
	l := evidenceLab(t)
	l.create(t)
	if e := validation.ChargeSession(l.s.root); e != nil {
		t.Fatal(e)
	}
	session, e := validation.NewSession(l.s.root)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(session.Cache) })
	response := l.must(t, "agent-b", l.command(t, "inspect", struct {
		ID     *string `json:"id"`
		Kind   string  `json:"kind"`
		Offset int     `json:"offset"`
	}{nil, "objective", 0}, nil))
	var projected struct {
		Verifier *VerifierStatus `json:"verifier"`
	}
	if e = json.Unmarshal(response.Data, &projected); e != nil || projected.Verifier == nil || projected.Verifier.SessionsStarted != 1 || projected.Verifier.MaxSessions != 4 || !projected.Verifier.CleanupPending || projected.Verifier.Unavailable {
		t.Fatal("incorrect public facility projection", projected, e)
	}
	backup, e := l.s.BackupAuthority()
	if e != nil {
		t.Fatal(e)
	}
	if s, err := RestoreAuthority(filepath.Join(t.TempDir(), "blocked"), backup, l.s.securityDir()); err == nil {
		s.Close()
		t.Fatal("cloned ownership over current verifier")
	}
	if e = validation.RetireSession(context.Background(), l.s.root, session); e != nil {
		t.Fatal(e)
	}
	restored, e := RestoreAuthority(filepath.Join(t.TempDir(), "restored"), backup, l.s.securityDir())
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	if body, err := os.ReadFile(filepath.Join(restored.securityDir(), "validation.starts")); err != nil || string(body) != "1" {
		t.Fatal("restore reset facility attempts", err)
	}
}

func TestMissingVerifierCounterCannotResetAuthority(t *testing.T) {
	l := evidenceLab(t)
	if e := os.Remove(filepath.Join(l.s.securityDir(), "validation.starts")); e != nil {
		t.Fatal(e)
	}
	if _, e := l.s.Activate(); e == nil {
		t.Fatal("missing verifier counter silently reset")
	}
	if _, e := l.s.BackupAuthority(); e == nil {
		t.Fatal("missing current attempt authority backed up")
	}
}
