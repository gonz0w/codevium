// SPDX-License-Identifier: BSD-3-Clause
package kernelcontracts

import (
	"errors"
	"fmt"
	"reflect"
	"sort"
	"testing"
)

type inputValue struct {
	State string // known, unknown, or secret-reference; never a resolved secret.
	Value string
}

type resourceSpec struct {
	Logical, Owner, Scope, Kind, Immutable string
	Size                                   int
	Input                                  inputValue
	Depends                                []string
}

type observedResource struct {
	Spec  resourceSpec
	Ready bool
}

type replacement struct{ OldID, NewID string }

type world struct {
	Generation, Sequence int
	Resources            map[string]observedResource
	Bindings             map[string]string
	Pending              map[string]replacement
	Log                  []string
}

type capabilities struct {
	Version string
	Actions map[string]bool
}

type step struct {
	Action, Before string
	Spec           resourceSpec
}

type plan struct {
	ObservationGeneration, PolicyVersion int
	CapabilitiesVersion                  string
	Steps                                []step
}

func newWorld() *world {
	return &world{Resources: map[string]observedResource{}, Bindings: map[string]string{}, Pending: map[string]replacement{}}
}

func fullCapabilities() capabilities {
	return capabilities{"synthetic-v1", map[string]bool{"create": true, "update": true, "replace": true, "delete": true, "import": true}}
}

func resource(logical string) resourceSpec {
	return resourceSpec{Logical: logical, Owner: "objective-A", Scope: "test", Kind: "service", Immutable: "region-A", Size: 1, Input: inputValue{"known", "value"}}
}

func ordered(specs map[string]resourceSpec) ([]string, error) {
	active, done := map[string]bool{}, map[string]bool{}
	var result []string
	var visit func(string) error
	visit = func(name string) error {
		if active[name] {
			return errors.New("dependency cycle")
		}
		if done[name] {
			return nil
		}
		spec, exists := specs[name]
		if !exists {
			return errors.New("unknown dependency")
		}
		active[name] = true
		dependencies := append([]string(nil), spec.Depends...)
		sort.Strings(dependencies)
		for _, dependency := range dependencies {
			if err := visit(dependency); err != nil {
				return err
			}
		}
		active[name], done[name] = false, true
		result = append(result, name)
		return nil
	}
	var names []string
	for name := range specs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := visit(name); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func makePlan(w *world, desired []resourceSpec, policy int, caps capabilities) (plan, error) {
	p := plan{ObservationGeneration: w.Generation, PolicyVersion: policy, CapabilitiesVersion: digest("capabilities-v1", caps)}
	specs := map[string]resourceSpec{}
	for _, spec := range desired {
		if spec.Logical == "" || spec.Owner != "objective-A" || spec.Scope != "test" || spec.Kind != "service" || spec.Size < 1 {
			return p, errors.New("invalid typed resource")
		}
		if _, exists := specs[spec.Logical]; exists {
			return p, errors.New("duplicate logical resource")
		}
		if spec.Input.State == "unknown" {
			return p, errors.New("deferred unknown value requires a fresh plan")
		}
		if spec.Input.State != "known" && spec.Input.State != "secret-reference" {
			return p, errors.New("unsupported input state")
		}
		if spec.Input.State == "secret-reference" && spec.Input.Value == "" {
			return p, errors.New("empty secret reference")
		}
		specs[spec.Logical] = spec
	}
	names, err := ordered(specs)
	if err != nil {
		return p, err
	}
	for _, name := range names {
		spec := specs[name]
		id, bound := w.Bindings[name]
		observed := w.Resources[id]
		if bound && observed.Spec.Owner != spec.Owner {
			return p, errors.New("ownership conflict")
		}
		action := ""
		switch {
		case w.Pending[name].NewID != "":
			pending := w.Resources[w.Pending[name].NewID]
			if !reflect.DeepEqual(pending.Spec, spec) {
				return p, errors.New("changed desired state during replacement needs reconciliation")
			}
			action = "replace"
		case !bound:
			for _, existing := range w.Resources {
				if existing.Spec.Logical == name && existing.Spec.Scope == spec.Scope {
					return p, errors.New("unbound resource requires explicit import")
				}
			}
			action = "create"
		case observed.Spec.Immutable != spec.Immutable:
			action = "replace"
		case !reflect.DeepEqual(observed.Spec, spec):
			action = "update"
		}
		if action != "" {
			if !caps.Actions[action] || (action == "replace" && (!caps.Actions["create"] || !caps.Actions["delete"])) {
				return p, errors.New("unsupported provider capability")
			}
			p.Steps = append(p.Steps, step{action, id, spec})
		}
	}
	old := map[string]resourceSpec{}
	for name, id := range w.Bindings {
		if w.Resources[id].Spec.Owner == "objective-A" {
			old[name] = w.Resources[id].Spec
		}
	}
	oldNames, err := ordered(old)
	if err != nil {
		return p, err
	}
	for index := len(oldNames) - 1; index >= 0; index-- {
		name := oldNames[index]
		if _, desired := specs[name]; !desired {
			if !caps.Actions["delete"] || w.Pending[name].NewID != "" {
				return p, errors.New("deletion unsupported or replacement still unresolved")
			}
			p.Steps = append(p.Steps, step{"delete", w.Bindings[name], old[name]})
		}
	}
	return p, nil
}

func (w *world) create(spec resourceSpec) string {
	w.Sequence++
	id := fmt.Sprintf("synthetic-%d", w.Sequence)
	w.Resources[id] = observedResource{spec, true}
	w.Generation++
	w.Log = append(w.Log, "create:"+spec.Logical)
	return id
}

func (w *world) execute(p plan, policy int, caps capabilities, interrupt string) error {
	if p.ObservationGeneration != w.Generation || p.PolicyVersion != policy || p.CapabilitiesVersion != digest("capabilities-v1", caps) {
		return errors.New("stale plan")
	}
	for _, effect := range p.Steps {
		name := effect.Spec.Logical
		switch effect.Action {
		case "create":
			w.Bindings[name] = w.create(effect.Spec)
		case "update":
			w.Resources[effect.Before] = observedResource{effect.Spec, true}
			w.Generation++
			w.Log = append(w.Log, "update:"+name)
		case "replace":
			pending, exists := w.Pending[name]
			if !exists {
				pending = replacement{effect.Before, w.create(effect.Spec)}
				w.Pending[name] = pending
			}
			if interrupt == "after-create" {
				return errors.New("interrupted after replacement creation")
			}
			if !w.Resources[pending.NewID].Ready {
				return errors.New("replacement not ready")
			}
			w.Bindings[name] = pending.NewID
			w.Generation++
			if interrupt == "after-bind" {
				return errors.New("interrupted before old resource retirement")
			}
			delete(w.Resources, pending.OldID)
			delete(w.Pending, name)
			w.Generation++
			w.Log = append(w.Log, "retire:"+name)
		case "delete":
			delete(w.Resources, effect.Before)
			delete(w.Bindings, name)
			w.Generation++
			w.Log = append(w.Log, "delete:"+name)
		default:
			return errors.New("unknown action")
		}
	}
	return nil
}

func (w *world) adopt(name, id string, caps capabilities) error {
	observed, exists := w.Resources[id]
	if !exists || !caps.Actions["import"] || observed.Spec.Owner != "objective-A" || observed.Spec.Scope != "test" || observed.Spec.Logical != name {
		return errors.New("import not authorized or ownership mismatched")
	}
	if _, exists := w.Bindings[name]; exists {
		return errors.New("logical resource already bound")
	}
	w.Bindings[name] = id
	w.Generation++
	return nil
}

func TestNativeInfrastructureLifecycle(t *testing.T) {
	w, caps := newWorld(), fullCapabilities()
	database, api := resource("database"), resource("api")
	api.Depends = []string{"database"}
	p, err := makePlan(w, []resourceSpec{api, database}, 1, caps)
	if err != nil || len(p.Steps) != 2 || p.Steps[0].Spec.Logical != "database" {
		t.Fatal("dependency ordering failed", err)
	}
	if err := w.execute(p, 1, caps, ""); err != nil {
		t.Fatal(err)
	}
	databaseID := w.Bindings["database"]
	drifted := w.Resources[databaseID]
	drifted.Spec.Size = 9
	w.Resources[databaseID] = drifted
	w.Generation++
	p, err = makePlan(w, []resourceSpec{api, database}, 1, caps)
	if err != nil || len(p.Steps) != 1 || p.Steps[0].Action != "update" {
		t.Fatal("drift was not identified", err)
	}
	if err := w.execute(p, 1, caps, ""); err != nil || w.Resources[databaseID].Spec.Size != 1 {
		t.Fatal("drift reconciliation failed", err)
	}
	p, err = makePlan(w, nil, 1, caps)
	if err != nil || p.Steps[0].Spec.Logical != "api" || w.execute(p, 1, caps, "") != nil {
		t.Fatal("reverse dependency retirement failed", err)
	}
	if len(w.Resources) != 0 || len(w.Bindings) != 0 || len(w.Pending) != 0 {
		t.Fatal("owned resources leaked")
	}
}

func TestNativeInfrastructureReplacementRecovery(t *testing.T) {
	for _, point := range []string{"after-create", "after-bind"} {
		t.Run(point, func(t *testing.T) {
			w, caps, spec := newWorld(), fullCapabilities(), resource("api")
			p, _ := makePlan(w, []resourceSpec{spec}, 1, caps)
			if err := w.execute(p, 1, caps, ""); err != nil {
				t.Fatal(err)
			}
			old := w.Bindings[spec.Logical]
			spec.Immutable = "region-B"
			p, _ = makePlan(w, []resourceSpec{spec}, 1, caps)
			if w.execute(p, 1, caps, point) == nil || len(w.Resources) != 2 {
				t.Fatal("interruption did not preserve both resource identities")
			}
			pending := w.Pending[spec.Logical]
			if pending.OldID != old || pending.NewID == old {
				t.Fatal("replacement recovery record lost identity")
			}
			p, err := makePlan(w, []resourceSpec{spec}, 1, caps)
			if err != nil || w.execute(p, 1, caps, "") != nil {
				t.Fatal("replacement did not recover", err)
			}
			if len(w.Resources) != 1 || len(w.Pending) != 0 || w.Bindings[spec.Logical] != pending.NewID || w.Sequence != 2 {
				t.Fatal("replacement recovery leaked or duplicated resources")
			}
		})
	}
}

func TestNativeInfrastructureRejectsStalePlans(t *testing.T) {
	for _, change := range []string{"observation", "policy", "capabilities", "unversioned-capability"} {
		t.Run(change, func(t *testing.T) {
			w, caps, policy := newWorld(), fullCapabilities(), 1
			p, _ := makePlan(w, []resourceSpec{resource("api")}, policy, caps)
			switch change {
			case "observation":
				w.Generation++
			case "policy":
				policy++
			case "capabilities":
				caps.Version = "synthetic-v2"
			case "unversioned-capability":
				delete(caps.Actions, "create")
			}
			if w.execute(p, policy, caps, "") == nil || len(w.Resources) != 0 {
				t.Fatal("stale plan caused a mutation")
			}
		})
	}
}

func TestNativeInfrastructureKeepsOldResourceUntilReplacementReady(t *testing.T) {
	w, caps, spec := newWorld(), fullCapabilities(), resource("api")
	p, _ := makePlan(w, []resourceSpec{spec}, 1, caps)
	if err := w.execute(p, 1, caps, ""); err != nil {
		t.Fatal(err)
	}
	old := w.Bindings[spec.Logical]
	spec.Immutable = "region-B"
	p, _ = makePlan(w, []resourceSpec{spec}, 1, caps)
	if w.execute(p, 1, caps, "after-create") == nil {
		t.Fatal("expected interruption")
	}
	pending := w.Pending[spec.Logical]
	unready := w.Resources[pending.NewID]
	unready.Ready = false
	w.Resources[pending.NewID] = unready
	w.Generation++
	p, err := makePlan(w, []resourceSpec{spec}, 1, caps)
	if err != nil || w.execute(p, 1, caps, "") == nil {
		t.Fatal("unready replacement should wait", err)
	}
	if w.Bindings[spec.Logical] != old || len(w.Resources) != 2 {
		t.Fatal("old resource was retired before replacement readiness")
	}
}

func TestNativeInfrastructureUnknownSecretsAndCapabilities(t *testing.T) {
	w, caps, spec := newWorld(), fullCapabilities(), resource("api")
	spec.Input = inputValue{"unknown", ""}
	if _, err := makePlan(w, []resourceSpec{spec}, 1, caps); err == nil {
		t.Fatal("unknown value reached execution planning")
	}
	spec.Input = inputValue{"secret-reference", "secret/test/database-password@v1"}
	p, err := makePlan(w, []resourceSpec{spec}, 1, caps)
	if err != nil || p.Steps[0].Spec.Input != spec.Input {
		t.Fatal("secret reference was not preserved opaquely", err)
	}
	delete(caps.Actions, "create")
	if _, err := makePlan(w, []resourceSpec{spec}, 1, caps); err == nil {
		t.Fatal("missing adapter capability accepted")
	}
}

func TestNativeInfrastructureImportAndOwnership(t *testing.T) {
	w, caps, spec := newWorld(), fullCapabilities(), resource("api")
	id := w.create(spec)
	if _, err := makePlan(w, []resourceSpec{spec}, 1, caps); err == nil {
		t.Fatal("unbound resource silently adopted or duplicated")
	}
	if err := w.adopt(spec.Logical, id, caps); err != nil {
		t.Fatal(err)
	}
	p, err := makePlan(w, []resourceSpec{spec}, 1, caps)
	if err != nil || len(p.Steps) != 0 {
		t.Fatal("imported resource did not produce no-op", err)
	}
	foreign := w.Resources[id]
	foreign.Spec.Owner = "other-objective"
	w.Resources[id] = foreign
	if _, err := makePlan(w, []resourceSpec{spec}, 1, caps); err == nil {
		t.Fatal("foreign resource mutation planned")
	}
	delete(w.Bindings, spec.Logical)
	if w.adopt(spec.Logical, id, caps) == nil {
		t.Fatal("foreign resource imported")
	}
}

func TestNativeInfrastructureDependencyErrors(t *testing.T) {
	a, b := resource("a"), resource("b")
	a.Depends, b.Depends = []string{"b"}, []string{"a"}
	if _, err := makePlan(newWorld(), []resourceSpec{a, b}, 1, fullCapabilities()); err == nil {
		t.Fatal("dependency cycle accepted")
	}
	a.Depends = []string{"missing"}
	if _, err := makePlan(newWorld(), []resourceSpec{a}, 1, fullCapabilities()); err == nil {
		t.Fatal("unknown dependency accepted")
	}
}
