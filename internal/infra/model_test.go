// SPDX-License-Identifier: BSD-3-Clause
package infra

import (
	"slices"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
)

var owner = strings.Repeat("a", 32)

func spec(adapter, id string) Resource {
	artifact := strings.Repeat("b", 64)
	size := int64(1)
	zone := "zone-a"
	return Resource{adapter, []string{}, []Input{}, Kind, id, owner, []Value{{Name: "artifact", State: "known", String: &artifact, Type: "string"}, {Integer: &size, Name: "size", State: "known", Type: "integer"}, {Name: "zone", State: "known", String: &zone, Type: "string"}}, "fixture"}
}
func fixture() (Desired, []View, Grant) {
	return Desired{[]Resource{spec("alpha", "api")}, "codevium.resources/v1"}, []View{{Capabilities("alpha"), 0, []Observed{}}, {Capabilities("beta"), 0, []Observed{}}}, Grant{slices.Clone(Actions), []string{"alpha", "beta"}, owner, "fixture"}
}
func TestWholeDAGPreflightAndTypedRejections(t *testing.T) {
	for _, name := range []string{"unknown", "secret", "wrong-type", "missing", "duplicate", "cycle", "output", "unknown-property", "foreign", "capability", "grant", "duplicate-adapter"} {
		t.Run(name, func(t *testing.T) {
			d, v, g := fixture()
			a := spec("alpha", "base")
			b := spec("beta", "downstream")
			b.DependsOn = []string{"alpha/base"}
			b.Inputs = []Input{{"endpoint", "alpha/base"}}
			d.Resources = []Resource{a, b}
			switch name {
			case "unknown":
				d.Resources[1].Properties[0].State = "unknown"
			case "secret":
				d.Resources[1].Properties[0].State = "secret-reference"
			case "wrong-type":
				d.Resources[1].Properties[1].Type = "string"
			case "missing":
				d.Resources[1].DependsOn = []string{"alpha/missing"}
			case "duplicate":
				d.Resources = append(d.Resources, d.Resources[1])
			case "cycle":
				d.Resources[0].DependsOn = []string{"beta/downstream"}
			case "output":
				d.Resources[1].Inputs[0].Field = "password"
			case "unknown-property":
				d.Resources[1].Properties[2].Name = "unknown"
			case "foreign":
				d.Resources[1].Owner = strings.Repeat("c", 32)
			case "capability":
				v[1].Capability.Actions = []string{"observe"}
			case "grant":
				g.Actions = []string{"observe"}
			case "duplicate-adapter":
				v[1] = v[0]
			}
			if _, e := Build(d, v, []Binding{}, g, map[string]string{}, 1, 1); e == nil {
				t.Fatal("invalid downstream passed whole-DAG preflight")
			}
		})
	}
}
func TestStagedOutputAndImmutablePlanBindings(t *testing.T) {
	d, v, g := fixture()
	a := spec("alpha", "base")
	b := spec("beta", "downstream")
	b.DependsOn = []string{"alpha/base"}
	b.Inputs = []Input{{"endpoint", "alpha/base"}}
	d.Resources = []Resource{a, b}
	p, e := Build(d, v, []Binding{}, g, map[string]string{}, 1, 1)
	if e != nil || len(p.Effects) != 1 || p.Effects[0].LogicalID != "base" {
		t.Fatal(p, e)
	}
	par, _ := a.Parameters()
	r := Observed{AdapterID: "alpha", DependsOn: []string{}, Endpoint: "synthetic://alpha/" + owner, Generation: 1, ID: owner, LogicalID: "base", Owner: owner, Parameters: par, Ready: true, Scope: "fixture"}
	v[0].Generation = 1
	v[0].Resources = []Observed{r}
	bindings := []Binding{{DependsOn: []string{}, Resource: r, Retiring: []Observed{}}}
	next, e := Build(d, v, bindings, g, map[string]string{}, 1, 1)
	if e != nil || len(next.Effects) != 1 || next.Effects[0].Parameters.Upstream != r.Endpoint {
		t.Fatal(next, e)
	}
	id, _ := next.ID()
	for _, change := range []string{"policy", "trust", "capability", "readiness", "artifact"} {
		t.Run(change, func(t *testing.T) {
			raw, _ := source.Canonical(next)
			var altered Plan
			if e := source.DecodeCanonical(raw, &altered); e != nil {
				t.Fatal(e)
			}
			switch change {
			case "policy":
				altered.PolicyEpoch++
			case "trust":
				altered.TrustEpoch++
			case "capability":
				altered.Observations[0].Capability.Cost++
			case "readiness":
				altered.Observations[0].Resources[0].Ready = false
			case "artifact":
				altered.Effects[0].Parameters.Artifact = strings.Repeat("f", 64)
			}
			newID, _ := altered.ID()
			if newID == id {
				t.Fatal("plan identity omitted precondition")
			}
		})
	}
	v[0].Resources[0].Ready = false
	p, e = Build(d, v, bindings, g, map[string]string{}, 1, 1)
	if e != nil || len(p.Effects) != 0 || p.Wait == "" {
		t.Fatal("unready upstream dispatched", p, e)
	}
}
func TestImportAndReverseDependencyCleanup(t *testing.T) {
	d, v, g := fixture()
	a := d.Resources[0]
	par, _ := a.Parameters()
	r := Observed{AdapterID: "alpha", DependsOn: []string{}, Endpoint: "synthetic://alpha/" + owner, Generation: 1, ID: owner, LogicalID: "api", Owner: owner, Parameters: par, Ready: true, Scope: "fixture"}
	v[0].Generation = 1
	v[0].Resources = []Observed{r}
	if _, e := Build(d, v, []Binding{}, g, map[string]string{}, 1, 1); e == nil {
		t.Fatal("implicit import")
	}
	p, e := Build(d, v, []Binding{}, g, map[string]string{"alpha/api": owner}, 1, 1)
	if e != nil || p.Effects[0].Action != "import" {
		t.Fatal(p, e)
	}
	other := r
	other.AdapterID = "beta"
	other.LogicalID = "web"
	other.ID = strings.Repeat("d", 32)
	other.Endpoint = "synthetic://beta/" + other.ID
	other.DependsOn = []string{"alpha/api"}
	v[1].Resources = []Observed{other}
	v[1].Generation = 1
	bindings := []Binding{{DependsOn: []string{}, Resource: r, Retiring: []Observed{}}, {DependsOn: []string{"alpha/api"}, Resource: other, Retiring: []Observed{}}}
	d.Resources = []Resource{}
	p, e = Build(d, v, bindings, g, map[string]string{}, 1, 1)
	if e != nil || p.Effects[0].LogicalID != "web" || p.Effects[0].Action != "delete" {
		t.Fatal(p, e)
	}
}

func TestBuildOwnsPlanInputs(t *testing.T) {
	mutations := map[string]func(Desired, []View, []Binding, Grant, map[string]string){
		"desired resource": func(d Desired, _ []View, _ []Binding, _ Grant, _ map[string]string) {
			d.Resources[0].LogicalID = "changed"
		},
		"desired dependencies": func(d Desired, _ []View, _ []Binding, _ Grant, _ map[string]string) {
			d.Resources[1].DependsOn[0] = "alpha/changed"
		},
		"desired inputs": func(d Desired, _ []View, _ []Binding, _ Grant, _ map[string]string) {
			d.Resources[1].Inputs[0].Field = "changed"
		},
		"desired property pointer": func(d Desired, _ []View, _ []Binding, _ Grant, _ map[string]string) {
			*d.Resources[0].Properties[0].String = strings.Repeat("c", 64)
		},
		"desired integer pointer": func(d Desired, _ []View, _ []Binding, _ Grant, _ map[string]string) {
			*d.Resources[0].Properties[1].Integer = 2
		},
		"capability actions": func(_ Desired, v []View, _ []Binding, _ Grant, _ map[string]string) {
			v[0].Capability.Actions[0] = "changed"
		},
		"capability fields": func(_ Desired, v []View, _ []Binding, _ Grant, _ map[string]string) {
			v[0].Capability.Fields[0] = "changed"
		},
		"capability mutable": func(_ Desired, v []View, _ []Binding, _ Grant, _ map[string]string) {
			v[0].Capability.Mutable[0] = "changed"
		},
		"observed resource": func(_ Desired, v []View, _ []Binding, _ Grant, _ map[string]string) {
			v[0].Resources[0].Ready = false
		},
		"observed dependencies": func(_ Desired, v []View, _ []Binding, _ Grant, _ map[string]string) {
			v[0].Resources[0].DependsOn[0] = "legacy/changed"
		},
		"binding resource": func(_ Desired, _ []View, b []Binding, _ Grant, _ map[string]string) {
			b[0].Resource.Ready = false
		},
		"grant actions": func(_ Desired, _ []View, _ []Binding, g Grant, _ map[string]string) {
			g.Actions[0] = "changed"
		},
		"grant adapters": func(_ Desired, _ []View, _ []Binding, g Grant, _ map[string]string) {
			g.Adapters[0] = "changed"
		},
		"imports": func(_ Desired, _ []View, _ []Binding, _ Grant, imports map[string]string) {
			imports["alpha/base"] = owner
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			d, views, grant := fixture()
			a, b := spec("alpha", "base"), spec("beta", "downstream")
			b.DependsOn = []string{"alpha/base"}
			b.Inputs = []Input{{Field: "endpoint", ResourceID: "alpha/base"}}
			d.Resources = []Resource{a, b}
			params, _ := a.Parameters()
			live := Observed{AdapterID: "alpha", DependsOn: []string{"legacy/base"}, Endpoint: "synthetic://alpha/" + owner, Generation: 1, ID: owner, LogicalID: "base", Owner: owner, Parameters: params, Ready: true, Scope: "fixture"}
			views[0].Generation = 1
			views[0].Resources = []Observed{live}
			bindings := []Binding{{DependsOn: []string{}, Resource: live, Retiring: []Observed{}}}
			imports := map[string]string{}
			plan, err := Build(d, views, bindings, grant, imports, 1, 1)
			if err != nil || len(plan.Effects) != 1 || plan.Effects[0].LogicalID != "downstream" {
				t.Fatalf("invalid fixture: %v %v", plan, err)
			}
			before, err := source.Canonical(plan)
			if err != nil {
				t.Fatal(err)
			}
			id, _ := plan.ID()
			mutate(d, views, bindings, grant, imports)
			after, err := source.Canonical(plan)
			newID, _ := plan.ID()
			if err != nil || string(before) != string(after) || id != newID {
				t.Fatal("caller mutation changed built plan")
			}
		})
	}
}

func TestBuildOwnsReplacementWaitInputs(t *testing.T) {
	d, views, grant := fixture()
	params, _ := d.Resources[0].Parameters()
	live := Observed{AdapterID: "alpha", DependsOn: []string{"legacy/base"}, Endpoint: "synthetic://alpha/" + owner, Generation: 1, ID: owner, LogicalID: "api", Owner: owner, Parameters: params, Ready: false, Scope: "fixture"}
	views[0].Generation = 1
	views[0].Resources = []Observed{live}
	pending := live
	bindings := []Binding{{DependsOn: []string{}, Pending: &pending, Resource: live, Retiring: []Observed{live}}}
	plan, err := Build(d, views, bindings, grant, map[string]string{}, 1, 1)
	if err != nil || plan.Wait != "replacement-readiness" || len(plan.Effects) != 0 {
		t.Fatalf("invalid wait fixture: %v %v", plan, err)
	}
	before, _ := source.Canonical(plan)
	pending.Ready = true
	pending.DependsOn[0] = "legacy/changed"
	bindings[0].Retiring[0].ID = strings.Repeat("c", 32)
	after, _ := source.Canonical(plan)
	if string(before) != string(after) {
		t.Fatal("caller mutation changed replacement wait plan")
	}
}

func TestBuildSnapshotPreservesCanonicalPlan(t *testing.T) {
	d, views, grant := fixture()
	bindings := []Binding{}
	imports := map[string]string{}
	params, err := d.Resources[0].Parameters()
	if err != nil {
		t.Fatal(err)
	}
	plan, err := Build(d, views, bindings, grant, imports, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	want := Plan{
		Bindings: bindings, Desired: d, Grant: grant, Imports: imports, Observations: views,
		PolicyEpoch: 1, Schema: "codevium.plan/v1", TrustEpoch: 2,
		Effects: []Effect{{Action: "create", AdapterID: "alpha", DependsOn: []string{}, LogicalID: "api", Owner: owner, Parameters: params, Phase: "bind", Scope: "fixture"}},
	}
	if !Same(plan, want) {
		t.Fatal("input ownership changed canonical plan bytes")
	}
}
