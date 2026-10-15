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
