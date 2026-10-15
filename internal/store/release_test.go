// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/infra"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/synthetic"
)

// Transaction fixtures use mechanism artifacts, never claim deployed HTTP health.
func deliveryLab(t *testing.T) *authLab {
	t.Helper()
	l := evidenceLab(t)
	for _, task := range l.create(t) {
		completeVariant(t, l, task, task.Checkpoint.Role == "expiration", task.Checkpoint.Role == "cache", task.Checkpoint.Role == "status", task.Checkpoint.Role == "cache")
	}
	job := jobFor(t, l)
	l.must(t, "verifier", l.command(t, "publish-evidence", proof(t, l, job, false), nil))
	return l
}
func deliveryStep(t *testing.T, l *authLab) {
	t.Helper()
	l.must(t, "controller", l.command(t, "step", struct {
		Advance int `json:"advance"`
	}{0}, nil))
}
func deliveryState(t *testing.T, l *authLab, want string) {
	t.Helper()
	o, e := l.s.objectiveState(l.s.db)
	if e != nil || o.State != want {
		t.Fatal("objective", o, e, "want", want)
	}
}
func TestReleaseFreshObservationDriftRepairRetirementAndRestore(t *testing.T) {
	l := deliveryLab(t)
	deliveryStep(t, l)
	deliveryState(t, l, "deploying")
	deliveryStep(t, l)
	deliveryState(t, l, "deploying") // Effects and cached ready flags are insufficient.
	deliveryStep(t, l)
	deliveryState(t, l, "observing")
	first, e := l.s.releaseList(l.s.db)
	if e != nil || len(first) != 1 || l.s.VerifyAuthority() != nil {
		t.Fatal(first, e)
	}
	// Preserve accepted source/evidence and observed release while installing fresh
	// authority fences against the same independently persistent providers.
	backup, e := l.s.BackupAuthority()
	if e != nil {
		t.Fatal(e)
	}
	restored, e := RestoreAuthority(filepath.Join(t.TempDir(), "restored"), backup, l.s.securityDir())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = restored.Close() })
	restored.providers = l.s.providers
	if a, err := restored.Activate(); err != nil || a.Mode != "active" {
		t.Fatal(a, err)
	}
	l.s = restored
	after, e := l.s.releaseList(l.s.db)
	if e != nil || !infra.Same(first, after) {
		t.Fatal("restore changed historical observation", after, e)
	}
	bindings, e := l.s.bindingList(l.s.db)
	if e != nil {
		t.Fatal(e)
	}
	r := bindings[0].Resource
	r.Parameters.Size = 2
	provider := l.s.providers[r.AdapterID]
	if response, err := provider.Call(context.Background(), synthetic.Request{Action: "fixture-observation", Resource: &r}); err != nil || response.Status != "ok" {
		t.Fatal(response, err)
	}
	deliveryStep(t, l) // Rebuilds a fresh plan and repairs drift, not a health claim.
	if scalar(t, l.s, "SELECT count(*) FROM events WHERE kind='release-healthy'") != 0 {
		t.Fatal("drift became healthy before observation")
	}
	views, e := l.s.providerViews(context.Background())
	if e != nil || views[0].Resources[0].Parameters.Size != 1 {
		t.Fatal("drift not repaired", views, e)
	}
	deliveryStep(t, l)
	deliveryState(t, l, "observing")
	if scalar(t, l.s, "SELECT count(*) FROM events WHERE kind='release-healthy'") != 1 {
		t.Fatal("repaired inventory not observed")
	}
	for range 3 {
		deliveryStep(t, l)
	}
	deliveryState(t, l, "complete")
	views, e = l.s.providerViews(context.Background())
	if e != nil || len(views[0].Resources)+len(views[1].Resources) != 0 {
		t.Fatal("cleanup not proved", views, e)
	}
	if e = l.s.VerifyAuthority(); e != nil {
		t.Fatal(e)
	}
	response := l.must(t, "agent-b", l.command(t, "inspect", struct {
		ID     *string `json:"id"`
		Kind   string  `json:"kind"`
		Offset int     `json:"offset"`
	}{nil, "release", 0}, nil))
	var records []ReleaseObservation
	if e = json.Unmarshal(response.Data, &records); e != nil || len(records) != 3 || records[2].Subject != first[0].Subject || records[2].Phase != "release-complete" {
		t.Fatal(records, e)
	}
	deliveryStep(t, l)
	if scalar(t, l.s, "SELECT count(*) FROM events WHERE kind LIKE 'release-%'") != 3 {
		t.Fatal("terminal step re-observed")
	}
	if _, e = l.s.db.Exec("DELETE FROM events WHERE kind='release-complete'"); e != nil {
		t.Fatal(e)
	}
	if _, e = l.s.BackupAuthority(); e == nil {
		t.Fatal("terminal success without cleanup observation backed up")
	}
}

func TestReleaseReadinessDebtAndFailedCommitCannotComplete(t *testing.T) {
	l := deliveryLab(t)
	deliveryStep(t, l)
	deliveryStep(t, l)
	bindings, e := l.s.bindingList(l.s.db)
	if e != nil {
		t.Fatal(e)
	}
	r := bindings[1].Resource
	r.Ready = false
	provider := l.s.providers[r.AdapterID]
	if _, e = provider.Call(context.Background(), synthetic.Request{Action: "fixture-observation", Resource: &r}); e != nil {
		t.Fatal(e)
	}
	deliveryStep(t, l)
	deliveryState(t, l, "deploying")
	if scalar(t, l.s, "SELECT count(*) FROM events WHERE kind LIKE 'release-%'") != 0 {
		t.Fatal("unready deployment released")
	}
	r.Ready = true
	if _, e = provider.Call(context.Background(), synthetic.Request{Action: "fixture-observation", Resource: &r}); e != nil {
		t.Fatal(e)
	}
	l.s.beforeCommit = func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow("SELECT count(*) FROM events WHERE kind='release-observed'").Scan(&n); err != nil || n == 0 {
			return err
		}
		if _, err := tx.Exec("PRAGMA defer_foreign_keys=ON"); err != nil {
			return err
		}
		_, err := tx.Exec("INSERT INTO changes VALUES(?,?,'failed release commit')", strings.Repeat("a", 32), strings.Repeat("b", 32))
		return err
	}
	deliveryStep(t, l) // Step receipt exists; failed observation transaction does not.
	deliveryState(t, l, "deploying")
	if scalar(t, l.s, "SELECT count(*) FROM events WHERE kind='release-observed'") != 0 {
		t.Fatal("failed observation committed")
	}
	l.s.beforeCommit = nil
	deliveryStep(t, l)
	deliveryState(t, l, "observing")
	// Historical observations are checked during backup, not merely displayed.
	var body []byte
	if e = l.s.db.QueryRow("SELECT body FROM events WHERE kind='release-observed'").Scan(&body); e != nil {
		t.Fatal(e)
	}
	var record ReleaseObservation
	if e = source.DecodeCanonical(body, &record); e != nil {
		t.Fatal(e)
	}
	record.Subject.Artifact = strings.Repeat("0", 64)
	body, _ = source.Canonical(record)
	if _, e = l.s.db.Exec("UPDATE events SET body=? WHERE kind='release-observed'", body); e != nil {
		t.Fatal(e)
	}
	if _, e = l.s.BackupAuthority(); e == nil {
		t.Fatal("corrupt release backed up")
	}
}

func TestReleaseInventoryCannotHideOwnedResources(t *testing.T) {
	l := deliveryLab(t)
	deliveryStep(t, l)
	deliveryStep(t, l)
	deliveryStep(t, l)
	records, e := l.s.releaseList(l.s.db)
	if e != nil || len(records) != 1 {
		t.Fatal(records, e)
	}
	p := records[0].Plan
	foreign := p.Observations[0].Resources[0]
	foreign.ID = strings.Repeat("f", 32)
	p.Observations[0].Resources = append(p.Observations[0].Resources, foreign)
	if closedInventory(p) == nil {
		t.Fatal("unaccounted owned resource hidden")
	}
}

func TestReleaseRetirementFailureRetainsDependenciesAndCompletionDebt(t *testing.T) {
	l := deliveryLab(t)
	for range 4 {
		deliveryStep(t, l)
	}
	deliveryState(t, l, "observing")
	if _, e := l.s.providers["beta"].Call(context.Background(), synthetic.Request{Action: "inject", Fault: "fail-next"}); e != nil {
		t.Fatal(e)
	}
	deliveryStep(t, l)
	deliveryState(t, l, "observing")
	if scalar(t, l.s, "SELECT count(*) FROM bindings") != 2 || scalar(t, l.s, "SELECT count(*) FROM events WHERE kind='release-complete'") != 0 {
		t.Fatal("failed dependent retirement discarded resources or completion debt")
	}
	deliveryStep(t, l) // Backoff remains durable; no upstream delete may skip it.
	if scalar(t, l.s, "SELECT count(*) FROM bindings") != 2 {
		t.Fatal("backoff skipped dependent failure")
	}
	l.must(t, "controller", l.command(t, "step", struct {
		Advance int `json:"advance"`
	}{1}, nil))
	if scalar(t, l.s, "SELECT count(*) FROM bindings WHERE adapter_id='alpha'") != 1 || scalar(t, l.s, "SELECT count(*) FROM bindings WHERE adapter_id='beta'") != 0 {
		t.Fatal("reverse retirement did not preserve upstream until dependent absence")
	}
	deliveryStep(t, l)
	deliveryStep(t, l)
	deliveryState(t, l, "complete")
}

type unavailableInventory struct{ synthetic.Provider }

func (p unavailableInventory) Call(ctx context.Context, r synthetic.Request) (synthetic.Response, error) {
	if r.Action == "inventory" {
		return synthetic.Response{}, errors.New("fixture inventory unavailable")
	}
	return p.Provider.Call(ctx, r)
}

func TestCancellationRequiresFreshOwnedAbsenceEvenWithEmptyBindings(t *testing.T) {
	l, _ := infraLab(t)
	provider := l.s.providers["alpha"]
	l.s.providers["alpha"] = unavailableInventory{provider}
	l.must(t, "controller", l.command(t, "cancel", struct{}{}, nil))
	deliveryState(t, l, "cancelling")
	deliveryStep(t, l)
	deliveryState(t, l, "cancelling")
	l.s.providers["alpha"] = provider
	deliveryStep(t, l)
	deliveryState(t, l, "cancelled")
}
