// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
)

func completeWorkload(t *testing.T, l *authLab, task Task, mask uint8, repair bool) {
	t.Helper()
	task = l.claim(t, "agent-a", task)
	tree, blobs := validation.WorkloadVariant(mask, repair)
	files := map[string]string{}
	for _, entry := range tree {
		files[entry.Path] = string(blobs[*entry.Blob])
	}
	p := publish(t, l.s, task.SourceRevision, "", files)
	l.must(t, "agent-a", l.command(t, "publish-candidate", struct {
		RevisionID string `json:"revision_id"`
	}{p.RevisionID}, &task))
}

func TestWorkloadEightTasksCompositionRepairAndAtomicAcceptance(t *testing.T) {
	// Private transaction artifacts isolate promotion/binding mechanics. Actual
	// fifty-file Go builds and public TLS clients are required by the native lane.
	l := evidenceLabProfile(t, validation.WorkloadProfile)
	tasks := l.create(t)
	if len(tasks) != 8 {
		t.Fatal("wrong task count", len(tasks))
	}
	roles := validation.WorkloadRoles()
	for _, task := range tasks {
		i := slices.Index(roles, task.Checkpoint.Role)
		if i < 0 {
			t.Fatal("unknown controller-owned role")
		}
		completeWorkload(t, l, task, 1<<i, false)
	}
	job := jobFor(t, l)
	if job.Manifest.Profile != validation.WorkloadProfile || len(job.Composition.Members) != 8 || len(job.Tree) != 50 || len(job.Manifest.Required) != 8 {
		t.Fatal("governing job lost profile, source or member identity")
	}
	for _, id := range job.Composition.Members {
		r, err := loadRevision(l.s.db, id, l.s.objective)
		if err != nil || len(r.Dependencies.Writes) != 1 || r.ParentID == nil || *r.ParentID != job.Composition.BaseRevision {
			t.Fatal("candidate is not a distinct fixed-base edit", err)
		}
	}
	l.must(t, "verifier", l.command(t, "publish-evidence", proof(t, l, job, true), nil))
	after, err := l.s.taskList(l.s.db)
	if err != nil {
		t.Fatal(err)
	}
	var repair Task
	for _, task := range after {
		if task.Checkpoint.Role == "repair" {
			repair = task
		}
	}
	if repair.ID == "" || repair.FixtureDigest == nil {
		t.Fatal("negative proof did not create a bound repair")
	}
	if err := l.s.repairIntegrity(l.s.db, repair); err != nil {
		t.Fatal(err)
	}
	completeWorkload(t, l, repair, 255, true)
	positive := jobFor(t, l)
	if len(positive.Composition.Members) != 1 || positive.Composition.BaseRevision != job.Composition.BaseRevision {
		t.Fatal("repair lost accepted baseline or replacement identity")
	}
	l.must(t, "verifier", l.command(t, "publish-evidence", proof(t, l, positive, false), nil))
	o, err := l.s.objectiveState(l.s.db)
	if err != nil || o.State != "deploying" || o.AcceptedRevision == nil || *o.AcceptedRevision == job.Composition.BaseRevision || o.BudgetReserved != 1 {
		t.Fatal("wide promotion was not atomic", o, err)
	}
	r, err := loadRevision(l.s.db, *o.AcceptedRevision, l.s.objective)
	if err != nil || r.TreeID != positive.Composition.TreeID || !reflect.DeepEqual(r.Dependencies.Revisions, positive.Composition.Members) {
		t.Fatal("accepted revision lost exact causal lineage", err)
	}
	if scalar(t, l.s, "SELECT count(*) FROM evidence") != 2 || scalar(t, l.s, "SELECT count(*) FROM events WHERE kind='governing-acceptance'") != 1 {
		t.Fatal("proposal count became promotion count")
	}
}

func TestWorkloadConfigurationCannotExpandOrLoseItsGoverningMarkers(t *testing.T) {
	for _, mode := range []string{"unknown", "missing-markers", "profile-swap"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "unknown" {
				l := authorityLab(t)
				if err := l.s.ConfigureValidationProfile("not-a-tool", "agent-selected"); err == nil {
					t.Fatal("unknown initialization profile admitted")
				}
				if _, err := os.Lstat(filepath.Join(l.s.securityDir(), "validation.configured")); !os.IsNotExist(err) {
					t.Fatal("unknown profile changed governing state", err)
				}
				return
			}
			l := evidenceLabProfile(t, validation.WorkloadProfile)
			dir := l.s.securityDir()
			if mode == "missing-markers" {
				for _, name := range []string{"validation.configured", "validation.manifest"} {
					if err := os.Remove(filepath.Join(dir, name)); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				body, err := os.ReadFile(filepath.Join(dir, "validation.manifest"))
				if err != nil {
					t.Fatal(err)
				}
				var m validation.Manifest
				if err := json.Unmarshal(body, &m); err != nil {
					t.Fatal(err)
				}
				m.Profile = ""
				body, _ = source.Canonical(m)
				if err := os.WriteFile(filepath.Join(dir, "validation.manifest"), body, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := l.s.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := Open(l.s.root)
			if err != nil {
				return
			}
			defer reopened.Close()
			if _, err := reopened.Activate(); err == nil {
				t.Fatal("damaged profile activated with reduced authority")
			}
		})
	}
}
