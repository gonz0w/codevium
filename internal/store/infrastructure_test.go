// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/infra"
	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/synthetic"
)

func infraLab(t *testing.T) (*authLab, map[string]*synthetic.Engine) {
	t.Helper()
	l := authorityLab(t)
	if e := l.s.ConfigureSynthetic([]string{"alpha", "beta"}); e != nil {
		t.Fatal(e)
	}
	providers := map[string]*synthetic.Engine{}
	l.s.providers = map[string]synthetic.Provider{}
	for _, id := range []string{"alpha", "beta"} {
		p, e := synthetic.Open(filepath.Join(l.s.root, "providers", id), id, l.s.objective)
		if e != nil {
			t.Fatal(e)
		}
		providers[id] = p
		l.s.providers[id] = p
		t.Cleanup(func() { _ = p.Close() })
	}
	if a, e := l.s.Activate(); e != nil || a.Mode != "active" {
		t.Fatal(a, e)
	}
	l.create(t)
	// Internal mechanism fixture supplies the future acceptance integration seam.
	// No public command can put a candidate into this phase before K04 exists.
	if _, e := l.s.db.Exec("UPDATE objectives SET state='deploying' WHERE id=?", l.s.objective); e != nil {
		t.Fatal(e)
	}
	return l, providers
}
func infraResource(l *authLab, adapter, id string) infra.Resource {
	hash := strings.Repeat("b", 64)
	size := int64(1)
	zone := "zone-a"
	return infra.Resource{AdapterID: adapter, LogicalID: id, Kind: infra.Kind, Owner: l.s.objective, Scope: "fixture", DependsOn: []string{}, Inputs: []infra.Input{}, Properties: []infra.Value{{Name: "artifact", State: "known", String: &hash, Type: "string"}, {Name: "size", State: "known", Integer: &size, Type: "integer"}, {Name: "zone", State: "known", String: &zone, Type: "string"}}}
}
func planInfra(t *testing.T, l *authLab, d infra.Desired, imports map[string]string) infra.Plan {
	t.Helper()
	views, e := l.s.providerViews(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	bindings, e := l.s.bindingList(l.s.db)
	if e != nil {
		t.Fatal(e)
	}
	m, e := l.s.infrastructureManifest()
	if e != nil {
		t.Fatal(e)
	}
	j, e := l.s.loadSecurity()
	if e != nil {
		t.Fatal(e)
	}
	p, e := infra.Build(d, views, bindings, m.Grant, imports, j.PolicyEpoch, j.TrustEpoch)
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func intent(t *testing.T, l *authLab, p infra.Plan, task *Task) string {
	t.Helper()
	principal, e := security.Identity(l.certs["controller"])
	if e != nil {
		t.Fatal(e)
	}
	if task != nil {
		principal = *task.Owner
	}
	var id string
	e = l.s.transaction(func(tx *sql.Tx) error {
		var e error
		id, e = l.s.prepareInfrastructure(tx, p, principal, task)
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	return id
}
func drive(t *testing.T, l *authLab, id string) {
	t.Helper()
	if e := l.s.driveOperation(context.Background(), id, func() time.Time { return l.now }); e != nil {
		t.Fatal(e)
	}
}
func providerCall(t *testing.T, p synthetic.Provider, r synthetic.Request) synthetic.Response {
	t.Helper()
	reply, e := p.Call(context.Background(), r)
	if e != nil {
		t.Fatal(e)
	}
	return reply
}
func TestNativeInfrastructureDependencyDriftReplacementAndCleanup(t *testing.T) {
	l, providers := infraLab(t)
	a := infraResource(l, "alpha", "base")
	b := infraResource(l, "beta", "api")
	b.DependsOn = []string{"alpha/base"}
	b.Inputs = []infra.Input{{Field: "endpoint", ResourceID: "alpha/base"}}
	desired := infra.Desired{Resources: []infra.Resource{a, b}, Schema: "codevium.resources/v1"}
	drive(t, l, intent(t, l, planInfra(t, l, desired, map[string]string{}), nil))
	upstream := providerCall(t, providers["alpha"], synthetic.Request{Action: "inventory"}).Snapshot.View.Resources[0]
	providerCall(t, providers["beta"], synthetic.Request{Action: "inject", Fault: "fail-next"})
	failed := intent(t, l, planInfra(t, l, desired, map[string]string{}), nil)
	drive(t, l, failed)
	o, _ := l.s.objectiveState(l.s.db)
	if o.BudgetSpent != 1 || o.BudgetReserved != 0 || scalar(t, l.s, "SELECT count(*) FROM bindings") != 1 {
		t.Fatal("partial failure lost upstream/accounting", o)
	}
	drive(t, l, intent(t, l, planInfra(t, l, desired, map[string]string{}), nil))
	downstream := providerCall(t, providers["beta"], synthetic.Request{Action: "inventory"}).Snapshot.View.Resources[0]
	if downstream.Parameters.Upstream != upstream.Endpoint {
		t.Fatal("unresolved output dispatched")
	}
	drift := upstream
	drift.Parameters.Size = 9
	providerCall(t, providers["alpha"], synthetic.Request{Action: "fixture-observation", Resource: &drift})
	p := planInfra(t, l, desired, map[string]string{})
	if p.Effects[0].Action != "update" {
		t.Fatal("drift not planned")
	}
	drive(t, l, intent(t, l, p, nil))
	zone := "zone-b"
	desired.Resources[0].Properties[2].String = &zone
	providerCall(t, providers["alpha"], synthetic.Request{Action: "inject", Fault: "unready-next"})
	drive(t, l, intent(t, l, planInfra(t, l, desired, map[string]string{}), nil))
	bindings, _ := l.s.bindingList(l.s.db)
	if bindings[0].Pending == nil || bindings[0].Resource.ID != upstream.ID {
		t.Fatal("old service retired before readiness")
	}
	if p = planInfra(t, l, desired, map[string]string{}); len(p.Effects) != 0 || p.Wait != "replacement-readiness" {
		t.Fatal("unready replacement dispatched", p)
	}
	ready := *bindings[0].Pending
	ready.Ready = true
	providerCall(t, providers["alpha"], synthetic.Request{Action: "fixture-observation", Resource: &ready})
	drive(t, l, intent(t, l, planInfra(t, l, desired, map[string]string{}), nil))
	// Rebind dependent endpoints before the old upstream can be retired.
	p = planInfra(t, l, desired, map[string]string{})
	if p.Effects[0].AdapterID != "beta" || p.Effects[0].Action != "update" {
		t.Fatal("old endpoint retired while still referenced", p)
	}
	drive(t, l, intent(t, l, p, nil))
	providerCall(t, providers["alpha"], synthetic.Request{Action: "inject", Fault: "fail-next"})
	drive(t, l, intent(t, l, planInfra(t, l, desired, map[string]string{}), nil))
	bindings, _ = l.s.bindingList(l.s.db)
	if len(bindings[0].Retiring) != 1 {
		t.Fatal("retirement failure erased debt")
	}
	drive(t, l, intent(t, l, planInfra(t, l, desired, map[string]string{}), nil))
	// The live graph and output bindings now require no further effects.
	if p = planInfra(t, l, desired, map[string]string{}); len(p.Effects) != 0 || p.Wait != "" {
		t.Fatal("replacement did not converge", p)
	}
	cleanup := infra.Desired{Resources: []infra.Resource{}, Schema: "codevium.resources/v1"}
	p = planInfra(t, l, cleanup, map[string]string{})
	if p.Effects[0].LogicalID != "api" {
		t.Fatal("cleanup removed upstream first")
	}
	providerCall(t, providers["beta"], synthetic.Request{Action: "inject", Fault: "fail-next"})
	drive(t, l, intent(t, l, p, nil))
	if p = planInfra(t, l, cleanup, map[string]string{}); p.Effects[0].LogicalID != "api" {
		t.Fatal("failed downstream cleanup skipped dependency")
	}
	for range 2 {
		drive(t, l, intent(t, l, planInfra(t, l, cleanup, map[string]string{}), nil))
	}
	for _, provider := range providers {
		if len(providerCall(t, provider, synthetic.Request{Action: "inventory"}).Snapshot.View.Resources) != 0 {
			t.Fatal("owned resources leaked")
		}
	}
	if scalar(t, l.s, "SELECT count(*) FROM bindings") != 0 {
		t.Fatal("bindings leaked")
	}
	if e := l.s.VerifyAuthority(); e != nil {
		t.Fatal(e)
	}
}
func TestInfrastructureLostReceiptRecoveryAndBackupBoundary(t *testing.T) {
	for _, boundary := range []string{"before-provider", "after-provider", "after-receipt"} {
		t.Run(boundary, func(t *testing.T) {
			l, providers := infraLab(t)
			d := infra.Desired{Resources: []infra.Resource{infraResource(l, "alpha", "api")}, Schema: "codevium.resources/v1"}
			id := intent(t, l, planInfra(t, l, d, map[string]string{}), nil)
			backup, e := l.s.BackupAuthority()
			if e != nil {
				t.Fatal(e)
			}
			if boundary != "after-receipt" {
				l.s.effectBoundary = func(point, operation string) error {
					if point == boundary {
						return errors.New("injected control loss")
					}
					return nil
				}
			}
			e = l.s.driveOperation(context.Background(), id, func() time.Time { return l.now })
			if boundary != "after-receipt" && e == nil {
				t.Fatal("fault did not interrupt")
			}
			l.s.effectBoundary = nil
			restored, e := RestoreAuthority(filepath.Join(t.TempDir(), "restored"), backup, l.s.securityDir())
			if e != nil {
				t.Fatal(e)
			}
			defer restored.Close()
			restored.providers = map[string]synthetic.Provider{}
			for name, p := range providers {
				restored.providers[name] = p
			}
			a, e := restored.Activate()
			if e != nil || a.Mode != "active" {
				t.Fatal("recovery failed", a, e)
			}
			op, e := restored.operation(restored.db, id)
			if e != nil {
				t.Fatal(e)
			}
			count := len(providerCall(t, providers["alpha"], synthetic.Request{Action: "inventory"}).Snapshot.View.Resources)
			if boundary == "before-provider" {
				if count != 0 || op.Reserved != 0 || op.State != "blocked" {
					t.Fatal("unstarted work revived", count, op)
				}
			} else {
				if count != 1 || op.State != "reconciled" || op.Reserved != 0 {
					t.Fatal("lost receipt duplicated or lost effect", count, op)
				}
			}
			if e = restored.VerifyAuthority(); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestInfrastructureOrphanBlocksRestoreAndKeepsForeignResources(t *testing.T) {
	l, providers := infraLab(t)
	backup, e := l.s.BackupAuthority()
	if e != nil {
		t.Fatal(e)
	}
	d := infra.Desired{Resources: []infra.Resource{infraResource(l, "alpha", "api")}, Schema: "codevium.resources/v1"}
	drive(t, l, intent(t, l, planInfra(t, l, d, map[string]string{}), nil))
	restored, e := RestoreAuthority(filepath.Join(t.TempDir(), "restored"), backup, l.s.securityDir())
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	restored.providers = map[string]synthetic.Provider{"alpha": providers["alpha"], "beta": providers["beta"]}
	a, e := restored.Activate()
	if e != nil || a.Mode != "recovering" {
		t.Fatal("orphan activated", a, e)
	}
	if len(providerCall(t, providers["alpha"], synthetic.Request{Action: "inventory"}).Snapshot.View.Resources) != 1 {
		t.Fatal("orphan deleted")
	}
}
func TestInfrastructureDispatchRejectsLateAuthorityAndStaleInputs(t *testing.T) {
	for _, change := range []string{"policy", "revocation", "deadline", "task", "observation", "capability", "commit"} {
		t.Run(change, func(t *testing.T) {
			l, providers := infraLab(t)
			d := infra.Desired{Resources: []infra.Resource{infraResource(l, "alpha", "api")}, Schema: "codevium.resources/v1"}
			p := planInfra(t, l, d, map[string]string{})
			var task *Task
			if change == "task" {
				tasks, _ := l.s.taskList(l.s.db)
				if _, e := l.s.db.Exec("UPDATE objectives SET state='running'"); e != nil {
					t.Fatal(e)
				}
				claimed := l.claim(t, "agent-a", tasks[0])
				task = &claimed
				if _, e := l.s.db.Exec("UPDATE objectives SET state='deploying'"); e != nil {
					t.Fatal(e)
				}
			}
			id := intent(t, l, p, task)
			if change == "observation" || change == "capability" { // Tampering an immutable plan is independently detected before dispatch.
				if _, e := l.s.db.Exec("UPDATE plans SET observations=?", []byte("[]")); e != nil {
					t.Fatal(e)
				}
			} else if change == "commit" {
				l.s.beforeCommit = func(*sql.Tx) error { return errors.New("injected commit failure") }
			} else {
				l.s.effectBoundary = func(point, operation string) error {
					if point != "before-provider" {
						return nil
					}
					switch change {
					case "policy":
						j, e := l.s.loadSecurity()
						if e != nil {
							return e
						}
						j.Generation++
						j.PolicyEpoch++
						return security.Save(l.s.securityDir(), j)
					case "revocation":
						j, e := l.s.loadSecurity()
						if e != nil {
							return e
						}
						for i := range j.Principals {
							if j.Principals[i].Class == "controller" {
								j.Principals[i].Revoked = true
							}
						}
						j.Generation++
						j.TrustEpoch++
						return security.Save(l.s.securityDir(), j)
					case "deadline":
						l.now = l.now.Add(2 * time.Hour)
					case "task":
						_, e := l.s.db.Exec("UPDATE tasks SET owner_epoch=owner_epoch+1 WHERE id=?", task.ID)
						return e
					}
					return nil
				}
			}
			if e := l.s.driveOperation(context.Background(), id, func() time.Time { return l.now }); e == nil {
				t.Fatal("stale dispatch accepted")
			}
			l.s.beforeCommit = nil
			l.s.effectBoundary = nil
			if n := len(providerCall(t, providers["alpha"], synthetic.Request{Action: "inventory"}).Snapshot.View.Resources); n != 0 {
				t.Fatal("stale effect reached provider")
			}
		})
	}
}

func TestInfrastructureImportForeignOwnershipAndCancellation(t *testing.T) {
	l, providers := infraLab(t)
	r := infraResource(l, "alpha", "api")
	d := infra.Desired{Resources: []infra.Resource{r}, Schema: "codevium.resources/v1"}
	// An explicitly owned, preexisting fixture resource is introduced independently
	// of controller intents. It must be imported explicitly, never matched by name.
	p := planInfra(t, l, d, map[string]string{})
	f := p.Effects[0]
	a, _ := l.s.Current()
	token, _ := source.NewID()
	providerCall(t, providers["alpha"], synthetic.Request{Action: "epoch", Epoch: 1, Incarnation: a.Incarnation, TaskID: l.s.objective})
	receipt := providerCall(t, providers["alpha"], synthetic.Request{Action: "apply", Effect: &f, Epoch: 1, Incarnation: a.Incarnation, OperationID: token, TaskID: l.s.objective}).Receipt
	views, _ := l.s.providerViews(context.Background())
	m, _ := l.s.infrastructureManifest()
	j, _ := l.s.loadSecurity()
	if _, e := infra.Build(d, views, []infra.Binding{}, m.Grant, map[string]string{}, j.PolicyEpoch, j.TrustEpoch); e == nil {
		t.Fatal("implicit adoption")
	}
	imported := planInfra(t, l, d, map[string]string{"alpha/api": receipt.Resource.ID})
	if imported.Effects[0].Action != "import" {
		t.Fatal("missing explicit import")
	}
	drive(t, l, intent(t, l, imported, nil))
	if a, e := l.s.Activate(); e != nil || a.Mode != "active" {
		t.Fatal("explicit import did not recover", a, e)
	}
	// Foreign resources are never importable or cleanup candidates.
	foreign := *receipt.Resource
	foreign.Owner = strings.Repeat("f", 32)
	providerCall(t, providers["alpha"], synthetic.Request{Action: "fixture-observation", Resource: &foreign})
	views, _ = l.s.providerViews(context.Background())
	bindings, _ := l.s.bindingList(l.s.db)
	if _, e := infra.Build(infra.Desired{Resources: []infra.Resource{}, Schema: d.Schema}, views, bindings, m.Grant, map[string]string{}, j.PolicyEpoch, j.TrustEpoch); e == nil {
		t.Fatal("foreign deletion planned")
	}
	foreign.Owner = l.s.objective
	providerCall(t, providers["alpha"], synthetic.Request{Action: "fixture-observation", Resource: &foreign})
	l.must(t, "controller", l.command(t, "cancel", struct{}{}, nil))
	o, _ := l.s.objectiveState(l.s.db)
	if o.State != "cancelling" {
		t.Fatal("cancel hid owned resource", o)
	}
	for range 3 {
		l.must(t, "controller", l.command(t, "step", struct {
			Advance int `json:"advance"`
		}{0}, nil))
	}
	o, _ = l.s.objectiveState(l.s.db)
	if o.State != "cancelled" || len(providerCall(t, providers["alpha"], synthetic.Request{Action: "inventory"}).Snapshot.View.Resources) != 0 {
		t.Fatal("cleanup not completed", o)
	}
}

func TestInfrastructureCrashWorker(t *testing.T) {
	root := os.Getenv("CODEVIUM_TEST_INFRA_ROOT")
	if root == "" {
		return
	}
	point := os.Getenv("CODEVIUM_TEST_INFRA_POINT")
	s, e := Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	s.providers = map[string]synthetic.Provider{}
	for _, adapter := range []string{"alpha", "beta"} {
		p, e := synthetic.Open(filepath.Join(root, "providers", adapter), adapter, s.objective)
		if e != nil {
			t.Fatal(e)
		}
		s.providers[adapter] = p
	}
	signal := func(id string) {
		if e := os.WriteFile(filepath.Join(root, "scratch", "crash-boundary"), []byte(id), 0600); e != nil {
			t.Fatal(e)
		}
		select {}
	}
	if point == "before-intent" {
		signal("")
	}
	lab := &authLab{s: s}
	d := infra.Desired{Resources: []infra.Resource{infraResource(lab, "alpha", "api")}, Schema: "codevium.resources/v1"}
	p := planInfra(t, lab, d, map[string]string{})
	j, _ := s.loadSecurity()
	controller := ""
	for _, principal := range j.Principals {
		if principal.Class == "controller" {
			controller = principal.ID
		}
	}
	var id string
	e = s.transaction(func(tx *sql.Tx) error { var e error; id, e = s.prepareInfrastructure(tx, p, controller, nil); return e })
	if e != nil {
		t.Fatal(e)
	}
	if point == "after-intent" {
		signal(id)
	}
	s.effectBoundary = func(boundary, operation string) error {
		if boundary == point {
			signal(operation)
		}
		return nil
	}
	if e = s.driveOperation(context.Background(), id, time.Now); e != nil {
		t.Fatal(e)
	}
	if point == "after-receipt" {
		signal(id)
	}
	t.Fatal("unknown crash boundary")
}
func TestInfrastructureRealProcessCrashBoundaries(t *testing.T) {
	for _, point := range []string{"before-intent", "after-intent", "before-provider", "after-provider", "after-receipt"} {
		t.Run(point, func(t *testing.T) {
			l, providers := infraLab(t)
			root := l.s.root
			l.s.providers = nil
			for _, p := range providers {
				_ = p.Close()
			}
			if e := l.s.Close(); e != nil {
				t.Fatal(e)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestInfrastructureCrashWorker$")
			cmd.Env = append(os.Environ(), "CODEVIUM_TEST_INFRA_ROOT="+root, "CODEVIUM_TEST_INFRA_POINT="+point)
			var output bytes.Buffer
			cmd.Stdout = &output
			cmd.Stderr = &output
			if e := cmd.Start(); e != nil {
				t.Fatal(e)
			}
			deadline := time.Now().Add(10 * time.Second)
			marker := filepath.Join(root, "scratch", "crash-boundary")
			var body []byte
			var e error
			for time.Now().Before(deadline) {
				body, e = os.ReadFile(marker)
				if e == nil {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			if e != nil {
				t.Fatal("worker did not reach boundary", point, output.String())
			}
			s, e := Open(root)
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			s.providers = map[string]synthetic.Provider{}
			for _, id := range []string{"alpha", "beta"} {
				p, e := synthetic.Open(filepath.Join(root, "providers", id), id, s.objective)
				if e != nil {
					t.Fatal(e)
				}
				s.providers[id] = p
			}
			a, e := s.Activate()
			if e != nil || a.Mode != "active" {
				t.Fatal("crashed authority did not recover", point, a, e)
			}
			snapshot := providerCall(t, s.providers["alpha"], synthetic.Request{Action: "inventory"}).Snapshot
			expected := 0
			if point == "after-provider" || point == "after-receipt" {
				expected = 1
			}
			if len(snapshot.View.Resources) != expected {
				t.Fatal("crash lost/duplicated effect", point, snapshot)
			}
			if len(body) > 0 {
				op, e := s.operation(s.db, string(body))
				if e != nil {
					t.Fatal(e)
				}
				if expected == 1 && op.State != "reconciled" || op.Reserved != 0 {
					t.Fatal("crash accounting lost", point, op)
				}
			}
			if e = s.VerifyAuthority(); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestInfrastructureRetryBackoffAndUnknownReservationSurvive(t *testing.T) {
	l, providers := infraLab(t)
	d := infra.Desired{Resources: []infra.Resource{infraResource(l, "alpha", "api")}, Schema: "codevium.resources/v1"}
	id := intent(t, l, planInfra(t, l, d, map[string]string{}), nil)
	l.s.effectBoundary = func(point, operation string) error {
		if point == "before-provider" {
			return errors.New("request not delivered")
		}
		return nil
	}
	if e := l.s.driveOperation(context.Background(), id, func() time.Time { return l.now }); e == nil {
		t.Fatal("dispatch fault absent")
	}
	if e := l.s.driveOperation(context.Background(), id, func() time.Time { return l.now }); e == nil || e.Error() != "retry-backoff" {
		t.Fatal("immediate retry skipped backoff", e)
	}
	// A fresh controller tick can retry the SAME durable identity after backoff.
	// Historical command replay cannot rerun the post-COMMIT broker.
	command := l.command(t, "step", struct {
		Advance int `json:"advance"`
	}{1}, nil)
	l.must(t, "controller", command)
	op, _ := l.s.operation(l.s.db, id)
	attempts := op.Attempts
	l.must(t, "controller", command)
	op, _ = l.s.operation(l.s.db, id)
	if op.Attempts != attempts {
		t.Fatal("step replay dispatched twice")
	}
	l.must(t, "controller", l.command(t, "step", struct {
		Advance int `json:"advance"`
	}{2}, nil))
	l.must(t, "controller", l.command(t, "step", struct {
		Advance int `json:"advance"`
	}{4}, nil))
	l.s.effectBoundary = nil
	op, _ = l.s.operation(l.s.db, id)
	if op.Attempts > 3 || op.State != "blocked" || op.Reserved != 1 || op.Reason == nil || *op.Reason != "ambiguous-effect" {
		t.Fatal("unknown effect reset attempts/reservation", op)
	}
	if len(providerCall(t, providers["alpha"], synthetic.Request{Action: "inventory"}).Snapshot.View.Resources) != 0 {
		t.Fatal("test unexpectedly mutated provider")
	}
	attemptsBeforeRestore := op.Attempts
	backup, e := l.s.BackupAuthority()
	if e != nil {
		t.Fatal(e)
	}
	restored, e := RestoreAuthority(filepath.Join(t.TempDir(), "restored"), backup, l.s.securityDir())
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	restored.providers = map[string]synthetic.Provider{"alpha": providers["alpha"], "beta": providers["beta"]}
	a, e := restored.Activate()
	if e != nil || a.Mode != "active" {
		t.Fatal(a, e)
	}
	op, _ = restored.operation(restored.db, id)
	if op.Reserved != 0 || op.Attempts != attemptsBeforeRestore {
		t.Fatal("fenced absence lost attempts/refund", op)
	}
}
func TestInfrastructureStaleSnapshotRefundAndAdmissionGate(t *testing.T) {
	l, providers := infraLab(t)
	d := infra.Desired{Resources: []infra.Resource{infraResource(l, "alpha", "api")}, Schema: "codevium.resources/v1"}
	p := planInfra(t, l, d, map[string]string{})
	if _, e := l.s.db.Exec("UPDATE objectives SET state='running'"); e != nil {
		t.Fatal(e)
	}
	principal, _ := security.Identity(l.certs["controller"])
	if e := l.s.transaction(func(tx *sql.Tx) error { _, e := l.s.prepareInfrastructure(tx, p, principal, nil); return e }); e == nil {
		t.Fatal("source acceptance bypassed")
	}
	if scalar(t, l.s, "SELECT count(*) FROM operations") != 0 {
		t.Fatal("rejected admission allocated an intent")
	}
	if _, e := l.s.db.Exec("UPDATE objectives SET state='deploying'"); e != nil {
		t.Fatal(e)
	}
	drive(t, l, intent(t, l, p, nil))
	old := providerCall(t, providers["alpha"], synthetic.Request{Action: "inventory"}).Snapshot.View.Resources[0]
	size := int64(2)
	d.Resources[0].Properties[1].Integer = &size
	p = planInfra(t, l, d, map[string]string{})
	id := intent(t, l, p, nil)
	old.Ready = false
	providerCall(t, providers["alpha"], synthetic.Request{Action: "fixture-observation", Resource: &old})
	if e := l.s.driveOperation(context.Background(), id, func() time.Time { return l.now }); e != nil {
		t.Fatal(e)
	}
	op, _ := l.s.operation(l.s.db, id)
	if op.Attempts != 0 || op.Reserved != 0 || op.State != "blocked" {
		t.Fatal("stale unstarted plan was dispatched", op)
	}
	if e := l.s.VerifyAuthority(); e != nil {
		t.Fatal(e)
	}
}

func TestInfrastructureRealCommitFailureBeforeIntentAndReceipt(t *testing.T) {
	for _, point := range []string{"intent", "receipt"} {
		t.Run(point, func(t *testing.T) {
			l, providers := infraLab(t)
			desired := infra.Desired{Resources: []infra.Resource{infraResource(l, "alpha", "api")}, Schema: "codevium.resources/v1"}
			p := planInfra(t, l, desired, map[string]string{})
			principal, _ := security.Identity(l.certs["controller"])
			failCommit := func(tx *sql.Tx) error {
				if _, e := tx.Exec("PRAGMA defer_foreign_keys=ON"); e != nil {
					return e
				}
				_, e := tx.Exec("INSERT INTO changes VALUES('injected-commit-failure','missing-objective','K03 actual COMMIT failure')")
				return e
			}
			if point == "intent" {
				l.s.beforeCommit = failCommit
				e := l.s.transaction(func(tx *sql.Tx) error { _, e := l.s.prepareInfrastructure(tx, p, principal, nil); return e })
				l.s.beforeCommit = nil
				if e == nil || scalar(t, l.s, "SELECT count(*) FROM operations") != 0 {
					t.Fatal("failed intent COMMIT published work", e)
				}
				o, _ := l.s.objectiveState(l.s.db)
				if o.BudgetReserved != 0 || o.BudgetSpent != 0 {
					t.Fatal("failed intent COMMIT charged", o)
				}
			} else {
				id := intent(t, l, p, nil)
				l.s.effectBoundary = func(boundary, operation string) error {
					if boundary == "after-provider" {
						l.s.beforeCommit = failCommit
					}
					return nil
				}
				e := l.s.driveOperation(context.Background(), id, func() time.Time { return l.now })
				l.s.beforeCommit = nil
				l.s.effectBoundary = nil
				if e == nil {
					t.Fatal("receipt COMMIT did not fail")
				}
				op, _ := l.s.operation(l.s.db, id)
				if op.Receipt != nil || op.Reserved != 1 || scalar(t, l.s, "SELECT count(*) FROM bindings") != 0 {
					t.Fatal("failed receipt COMMIT published binding", op)
				}
				if a, e := l.s.Activate(); e != nil || a.Mode != "active" {
					t.Fatal(a, e)
				}
				op, _ = l.s.operation(l.s.db, id)
				if op.State != "reconciled" || op.Reserved != 0 || len(providerCall(t, providers["alpha"], synthetic.Request{Action: "inventory"}).Snapshot.View.Resources) != 1 {
					t.Fatal("receipt recovery lost/duplicated effect", op)
				}
			}
			if e := l.s.VerifyAuthority(); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestInfrastructureControllerStepsComposeFreshFrontiers(t *testing.T) {
	l, providers := infraLab(t)
	a := infraResource(l, "alpha", "base")
	b := infraResource(l, "beta", "api")
	b.DependsOn = []string{"alpha/base"}
	b.Inputs = []infra.Input{{Field: "endpoint", ResourceID: "alpha/base"}}
	desired := infra.Desired{Resources: []infra.Resource{a, b}, Schema: "codevium.resources/v1"}
	intent(t, l, planInfra(t, l, desired, map[string]string{}), nil)
	step := func(advance int) {
		l.must(t, "controller", l.command(t, "step", struct {
			Advance int `json:"advance"`
		}{advance}, nil))
	}
	step(0)
	providerCall(t, providers["beta"], synthetic.Request{Action: "inject", Fault: "fail-next"})
	step(0)
	if len(providerCall(t, providers["alpha"], synthetic.Request{Action: "inventory"}).Snapshot.View.Resources) != 1 {
		t.Fatal("downstream failure rolled back upstream")
	}
	step(0)
	if len(providerCall(t, providers["beta"], synthetic.Request{Action: "inventory"}).Snapshot.View.Resources) != 0 {
		t.Fatal("retry ignored persisted backoff")
	}
	step(1)
	bindings, e := l.s.bindingList(l.s.db)
	if e != nil || len(bindings) != 2 {
		t.Fatal("controller did not stage/replan/retry", bindings, e)
	}
	if bindings[1].Resource.Parameters.Upstream != bindings[0].Resource.Endpoint {
		t.Fatal("controller failed output binding")
	}
	o, _ := l.s.objectiveState(l.s.db)
	if o.BudgetSpent != 2 || o.BudgetReserved != 0 || o.State == "complete" {
		t.Fatal("delivery accounting/acceptance invented", o)
	}
	step(0)
	if scalar(t, l.s, "SELECT count(*) FROM operations") != 3 {
		t.Fatal("converged frontier produced another effect")
	}
}

func TestInfrastructureRepeatedNoEffectDoesNotResetPlanAttempts(t *testing.T) {
	l, providers := infraLab(t)
	desired := infra.Desired{Resources: []infra.Resource{infraResource(l, "alpha", "api")}, Schema: "codevium.resources/v1"}
	intent(t, l, planInfra(t, l, desired, map[string]string{}), nil)
	for _, advance := range []int{0, 1, 2, 4, 4} {
		providerCall(t, providers["alpha"], synthetic.Request{Action: "inject", Fault: "fail-next"})
		l.must(t, "controller", l.command(t, "step", struct {
			Advance int `json:"advance"`
		}{advance}, nil))
	}
	if scalar(t, l.s, "SELECT SUM(attempts) FROM operations") != 3 || scalar(t, l.s, "SELECT count(*) FROM operations") != 3 {
		t.Fatal("new intent identity reset attempts")
	}
	o, _ := l.s.objectiveState(l.s.db)
	if o.BudgetSpent != 0 || o.BudgetReserved != 0 {
		t.Fatal("no-effect attempts charged or leaked reservation", o)
	}
}

func TestInfrastructureMissingInitializationMetadataFailsClosed(t *testing.T) {
	for _, failure := range []string{"missing", "invalid", "permissive"} {
		t.Run(failure, func(t *testing.T) {
			l := authorityLab(t)
			if e := l.s.ConfigureSynthetic([]string{"alpha", "beta"}); e != nil {
				t.Fatal(e)
			}
			marker := filepath.Join(l.s.securityDir(), "infrastructure.initialized")
			var e error
			switch failure {
			case "missing":
				e = os.Remove(marker)
			case "invalid":
				e = os.WriteFile(marker, []byte("corrupt"), 0600)
			case "permissive":
				e = os.Chmod(marker, 0644)
			}
			if e != nil {
				t.Fatal(e)
			}
			generation := scalar(t, l.s, "SELECT generation FROM store_meta")
			if e = l.s.ConnectSynthetic("/not-a-provider-executable", filepath.Join(l.s.root, "providers")); e == nil {
				t.Fatal("missing recovery metadata treated as first startup")
			}
			if _, e = l.s.Activate(); e == nil {
				t.Fatal("unsafe provider metadata activated")
			}
			files, e := os.ReadDir(filepath.Join(l.s.root, "providers"))
			if e != nil || len(files) != 0 || len(l.s.providers) != 0 || scalar(t, l.s, "SELECT generation FROM store_meta") != generation {
				t.Fatal("rejected initialization created providers or mutated authority", e)
			}
		})
	}
}
