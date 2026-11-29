// SPDX-License-Identifier: BSD-3-Clause
// Package infra defines the bounded native resource and immutable plan contracts.
package infra

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gonz0w/codevium/internal/source"
)

const Kind = "synthetic.service/v1"

var Actions = []string{"create", "delete", "import", "observe", "replace", "update"}

type Value struct {
	Boolean *bool   `json:"boolean"`
	Integer *int64  `json:"integer"`
	Name    string  `json:"name"`
	State   string  `json:"state"`
	String  *string `json:"string"`
	Type    string  `json:"type"`
}
type Input struct {
	Field      string `json:"field"`
	ResourceID string `json:"resource_id"`
}
type Resource struct {
	AdapterID  string   `json:"adapter_id"`
	DependsOn  []string `json:"depends_on"`
	Inputs     []Input  `json:"inputs"`
	Kind       string   `json:"kind"`
	LogicalID  string   `json:"logical_id"`
	Owner      string   `json:"owner"`
	Properties []Value  `json:"properties"`
	Scope      string   `json:"scope"`
}
type Desired struct {
	Resources []Resource `json:"resources"`
	Schema    string     `json:"schema"`
}
type Parameters struct {
	Artifact        string `json:"artifact"`
	SecretReference string `json:"secret_reference"`
	Size            int64  `json:"size"`
	Upstream        string `json:"upstream"`
	Zone            string `json:"zone"`
}
type Observed struct {
	AdapterID  string     `json:"adapter_id"`
	DependsOn  []string   `json:"depends_on"`
	Endpoint   string     `json:"endpoint"`
	Generation int64      `json:"generation"`
	ID         string     `json:"id"`
	LogicalID  string     `json:"logical_id"`
	Owner      string     `json:"owner"`
	Parameters Parameters `json:"parameters"`
	Ready      bool       `json:"ready"`
	Scope      string     `json:"scope"`
}
type Capability struct {
	Actions     []string `json:"actions"`
	AdapterID   string   `json:"adapter_id"`
	Cost        int64    `json:"cost"`
	Fencing     string   `json:"fencing"`
	Fields      []string `json:"fields"`
	Freshness   string   `json:"freshness"`
	Idempotency string   `json:"idempotency"`
	Kind        string   `json:"kind"`
	Mutable     []string `json:"mutable"`
	Schema      string   `json:"schema"`
}

func Capabilities(id string) Capability {
	return Capability{Actions: slices.Clone(Actions), AdapterID: id, Cost: 1, Fencing: "incarnation-and-task-epoch-under-provider-lock", Fields: []string{"artifact", "endpoint", "generation", "owner", "ready", "scope", "size", "zone"}, Freshness: "exact-generation", Idempotency: "durable-token-and-parameter-digest", Kind: Kind, Mutable: []string{"artifact", "secret_reference", "size", "upstream"}, Schema: "codevium.capability/v1"}
}
func Label(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
func Key(adapter, logical string) string { return adapter + "/" + logical }
func (r Resource) Key() string           { return Key(r.AdapterID, r.LogicalID) }
func (r Observed) Key() string           { return Key(r.AdapterID, r.LogicalID) }
func Same(a, b any) bool {
	x, e := source.Canonical(a)
	y, f := source.Canonical(b)
	return e == nil && f == nil && string(x) == string(y)
}
func sortedUnique(s []string) bool {
	return s != nil && slices.IsSorted(s) && len(slices.Compact(slices.Clone(s))) == len(s)
}
func (r Resource) Parameters() (Parameters, error) {
	var p Parameters
	if r.Properties == nil {
		return p, errors.New("missing properties")
	}
	previous := ""
	for _, v := range r.Properties {
		if v.Name <= previous {
			return p, errors.New("unordered properties")
		}
		previous = v.Name
		count := 0
		if v.String != nil {
			count++
		}
		if v.Integer != nil {
			count++
		}
		if v.Boolean != nil {
			count++
		}
		if count != 1 || v.Type == "string" && v.String == nil || v.Type == "integer" && v.Integer == nil || v.Type == "boolean" && v.Boolean == nil || !slices.Contains([]string{"string", "integer", "boolean"}, v.Type) {
			return p, errors.New("invalid typed value")
		}
		if v.State == "unknown" {
			return p, errors.New("unknown-required-value")
		}
		if v.State != "known" && !(v.Name == "secret_reference" && v.State == "secret-reference") {
			return p, errors.New("invalid value state")
		}
		switch v.Name {
		case "artifact":
			if v.String == nil || !source.ValidID(*v.String, 64) || v.State != "known" {
				return p, errors.New("invalid artifact")
			}
			p.Artifact = *v.String
		case "size":
			if v.Integer == nil || *v.Integer < 1 || *v.Integer > 16 || v.State != "known" {
				return p, errors.New("invalid size")
			}
			p.Size = *v.Integer
		case "zone":
			if v.String == nil || !Label(*v.String) || v.State != "known" {
				return p, errors.New("invalid zone")
			}
			p.Zone = *v.String
		case "secret_reference":
			if v.String == nil || v.State != "secret-reference" || !strings.HasPrefix(*v.String, "synthetic-secret/") || !Label(strings.TrimPrefix(*v.String, "synthetic-secret/")) {
				return p, errors.New("invalid opaque reference")
			}
			p.SecretReference = *v.String
		default:
			return p, errors.New("unknown property")
		}
	}
	if p.Artifact == "" || p.Size == 0 || p.Zone == "" {
		return p, errors.New("missing property")
	}
	return p, nil
}
func ValidParameters(p Parameters) bool {
	return source.ValidID(p.Artifact, 64) && p.Size >= 1 && p.Size <= 16 && Label(p.Zone) && (p.Upstream == "" || strings.HasPrefix(p.Upstream, "synthetic://") && len(p.Upstream) <= 256) && (p.SecretReference == "" || strings.HasPrefix(p.SecretReference, "synthetic-secret/") && Label(strings.TrimPrefix(p.SecretReference, "synthetic-secret/")))
}

type Binding struct {
	DependsOn []string   `json:"depends_on"`
	Pending   *Observed  `json:"pending"`
	Resource  Observed   `json:"resource"`
	Retiring  []Observed `json:"retiring"`
}
type View struct {
	Capability Capability `json:"capability"`
	Generation int64      `json:"generation"`
	Resources  []Observed `json:"resources"`
}
type Grant struct {
	Actions  []string `json:"actions"`
	Adapters []string `json:"adapters"`
	Owner    string   `json:"owner"`
	Scope    string   `json:"scope"`
}
type Effect struct {
	Action     string     `json:"action"`
	AdapterID  string     `json:"adapter_id"`
	BeforeID   string     `json:"before_id"`
	DependsOn  []string   `json:"depends_on"`
	Generation int64      `json:"generation"`
	LogicalID  string     `json:"logical_id"`
	Owner      string     `json:"owner"`
	Parameters Parameters `json:"parameters"`
	Phase      string     `json:"phase"`
	Scope      string     `json:"scope"`
}
type Plan struct {
	Bindings     []Binding         `json:"bindings"`
	Desired      Desired           `json:"desired"`
	Effects      []Effect          `json:"effects"`
	Grant        Grant             `json:"grant"`
	Imports      map[string]string `json:"imports"`
	Observations []View            `json:"observations"`
	PolicyEpoch  int64             `json:"policy_epoch"`
	Schema       string            `json:"schema"`
	TrustEpoch   int64             `json:"trust_epoch"`
	Wait         string            `json:"wait"`
}

func (p Plan) ID() (string, error) { return source.ObjectID("plan", p) }
func Order(resources map[string][]string) ([]string, error) {
	active, done := map[string]bool{}, map[string]bool{}
	out := []string{}
	var visit func(string) error
	visit = func(k string) error {
		if active[k] {
			return errors.New("dependency-cycle")
		}
		if done[k] {
			return nil
		}
		deps, ok := resources[k]
		if !ok {
			return errors.New("missing-dependency")
		}
		active[k] = true
		for _, d := range deps {
			if e := visit(d); e != nil {
				return e
			}
		}
		active[k] = false
		done[k] = true
		out = append(out, k)
		return nil
	}
	keys := []string{}
	for k := range resources {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if e := visit(k); e != nil {
			return nil, e
		}
	}
	return out, nil
}

// Build preflights the entire DAG, then binds a single ready frontier effect to
// exact observations. Every following effect requires a fresh immutable plan.
func Build(d Desired, views []View, bindings []Binding, grant Grant, imports map[string]string, policy, trust int64) (result Plan, err error) {
	defer func() {
		if err != nil {
			return
		}
		// The successful plan owns the complete input snapshot. Decoding into a
		// fresh value also detaches nested slices, maps and optional pointers.
		body, encodeErr := source.Canonical(result)
		if encodeErr != nil {
			err = encodeErr
			return
		}
		var snapshot Plan
		err = json.Unmarshal(body, &snapshot)
		if err == nil {
			result = snapshot
		}
	}()
	p := Plan{bindings, d, []Effect{}, grant, imports, views, policy, "codevium.plan/v1", trust, ""}
	if d.Schema != "codevium.resources/v1" || d.Resources == nil || len(d.Resources) > 16 || len(views) != 2 || bindings == nil || imports == nil || policy < 1 || trust < 1 || !source.ValidID(grant.Owner, 32) || !Label(grant.Scope) || !sortedUnique(grant.Actions) || !sortedUnique(grant.Adapters) {
		return p, errors.New("invalid desired envelope")
	}
	caps := map[string]Capability{}
	observed := map[string]Observed{}
	gen := map[string]int64{}
	previous := ""
	ownedCount := 0
	for _, v := range views {
		c := v.Capability
		if !Label(c.AdapterID) || c.AdapterID <= previous || c.Schema != "codevium.capability/v1" || c.Kind != Kind || c.Cost != 1 || !sortedUnique(c.Actions) || !sortedUnique(c.Fields) || !sortedUnique(c.Mutable) || !Same(c.Fields, Capabilities(c.AdapterID).Fields) || !Same(c.Mutable, Capabilities(c.AdapterID).Mutable) || c.Fencing != "incarnation-and-task-epoch-under-provider-lock" || c.Idempotency != "durable-token-and-parameter-digest" || c.Freshness != "exact-generation" || v.Resources == nil || v.Generation < 0 {
			return p, errors.New("invalid capability/observation")
		}
		previous = c.AdapterID
		caps[c.AdapterID] = c
		gen[c.AdapterID] = v.Generation
		ids := map[string]bool{}
		for _, r := range v.Resources {
			if r.AdapterID != c.AdapterID || !source.ValidID(r.ID, 32) || ids[r.ID] || r.Generation < 1 || r.Generation > v.Generation || !ValidParameters(r.Parameters) || r.DependsOn == nil || !Label(r.LogicalID) || !source.ValidID(r.Owner, 32) || !Label(r.Scope) || r.Endpoint != "synthetic://"+c.AdapterID+"/"+r.ID {
				return p, errors.New("invalid resource observation")
			}
			ids[r.ID] = true
			if r.Owner == grant.Owner {
				ownedCount++
			}
			observed[c.AdapterID+"/"+r.ID] = r
		}
	}
	bound := map[string]Binding{}
	previous = ""
	for _, b := range bindings {
		k := b.Resource.Key()
		r := b.Resource
		live, ok := observed[r.AdapterID+"/"+r.ID]
		if k <= previous || b.DependsOn == nil || b.Retiring == nil || !ok || live.Owner != grant.Owner || live.Scope != grant.Scope || r.Owner != grant.Owner || r.Scope != grant.Scope {
			return p, errors.New("foreign-or-missing-binding")
		}
		previous = k
		b.Resource = live
		bound[k] = b
	}
	specs := map[string]Resource{}
	deps := map[string][]string{}
	params := map[string]Parameters{}
	previous = ""
	for _, r := range d.Resources {
		k := r.Key()
		if k <= previous || !Label(r.AdapterID) || !Label(r.LogicalID) || r.Owner != grant.Owner || r.Scope != grant.Scope || r.Kind != Kind || !sortedUnique(r.DependsOn) || r.Inputs == nil || len(r.Inputs) > 1 || !slices.Contains(grant.Adapters, r.AdapterID) {
			return p, errors.New("invalid resource/grant")
		}
		previous = k
		if _, ok := caps[r.AdapterID]; !ok {
			return p, errors.New("unsupported adapter")
		}
		par, e := r.Parameters()
		if e != nil {
			return p, e
		}
		for _, in := range r.Inputs {
			if in.Field != "endpoint" || !slices.Contains(r.DependsOn, in.ResourceID) {
				return p, errors.New("invalid output reference")
			}
		}
		specs[k] = r
		deps[k] = r.DependsOn
		params[k] = par
	}
	for k, id := range imports {
		if _, ok := specs[k]; !ok || !source.ValidID(id, 32) {
			return p, errors.New("invalid import")
		}
	}
	order, e := Order(deps)
	if e != nil {
		return p, e
	}
	allowed := func(adapter, action string) bool {
		return slices.Contains(grant.Actions, action) && slices.Contains(caps[adapter].Actions, action)
	}
	// Preflight downstream capabilities even when their inputs are unresolved.
	for _, k := range order {
		r := specs[k]
		b, exists := bound[k]
		action := "create"
		if exists {
			action = "update"
			if b.Resource.Parameters.Zone != params[k].Zone || b.Pending != nil || len(b.Retiring) > 0 {
				action = "replace"
			}
		} else if imports[k] != "" {
			action = "import"
		}
		required := []string{"observe", action}
		if action == "replace" {
			required = append(required, "create", "delete")
		}
		for _, a := range required {
			if !allowed(r.AdapterID, a) {
				return p, fmt.Errorf("unsupported-or-ungranted-%s", a)
			}
		}
		if !exists {
			for _, live := range observed {
				if live.Key() == k {
					if imports[k] != live.ID {
						return p, errors.New("unbound-resource-requires-import")
					}
					if live.Owner != grant.Owner || live.Scope != grant.Scope {
						return p, errors.New("foreign-import")
					}
				}
			}
		}
	}
	oldDeps := map[string][]string{}
	for k, b := range bound {
		oldDeps[k] = b.DependsOn
		if !slices.Contains(grant.Adapters, b.Resource.AdapterID) || !allowed(b.Resource.AdapterID, "observe") {
			return p, errors.New("ungranted binding")
		}
		if _, ok := specs[k]; !ok || len(b.Retiring) > 0 {
			if !allowed(b.Resource.AdapterID, "delete") {
				return p, errors.New("ungranted retirement")
			}
		}
	}
	oldOrder, e := Order(oldDeps)
	if e != nil {
		return p, e
	}
	effect := func(r Resource, action, before, phase string, par Parameters) {
		if (action == "create" || action == "replace") && ownedCount >= 16 {
			p.Wait = "live-resource-budget"
			return
		}
		p.Effects = append(p.Effects, Effect{action, r.AdapterID, before, r.DependsOn, gen[r.AdapterID], r.LogicalID, r.Owner, par, phase, r.Scope})
	}
	for i := len(oldOrder) - 1; i >= 0; i-- {
		k := oldOrder[i]
		b := bound[k]
		if len(b.Retiring) > 0 {
			if !b.Resource.Ready {
				p.Wait = "replacement-readiness"
				return p, nil
			}
			r := b.Retiring[0]
			referenced := false
			for _, child := range bound {
				if child.Resource.Parameters.Upstream == r.Endpoint || child.Pending != nil && child.Pending.Parameters.Upstream == r.Endpoint {
					referenced = true
				}
			}
			if referenced {
				continue
			}
			live, ok := observed[r.AdapterID+"/"+r.ID]
			if !ok || live.Owner != grant.Owner || live.Scope != grant.Scope {
				return p, errors.New("retirement-observation-required")
			}
			effect(Resource{AdapterID: r.AdapterID, LogicalID: r.LogicalID, Owner: r.Owner, Scope: r.Scope, DependsOn: b.DependsOn}, "delete", r.ID, "retire", live.Parameters)
			return p, nil
		}
	}
	for _, k := range order {
		r := specs[k]
		par := params[k]
		b, exists := bound[k]
		if b.Pending != nil {
			live, ok := observed[r.AdapterID+"/"+b.Pending.ID]
			if !ok || live.Owner != r.Owner || live.Scope != r.Scope {
				return p, errors.New("missing replacement")
			}
			if !live.Ready {
				p.Wait = "replacement-readiness"
				return p, nil
			}
			effect(r, "observe", live.ID, "promote-replacement", live.Parameters)
			return p, nil
		}
		ready := true
		for _, dep := range r.DependsOn {
			bb, ok := bound[dep]
			if !ok || !bb.Resource.Ready || bb.Pending != nil || !Same(bb.Resource.Parameters, params[dep]) && len(specs[dep].Inputs) == 0 {
				ready = false
			}
		}
		if !ready {
			p.Wait = "dependency-readiness"
			continue
		}
		for _, in := range r.Inputs {
			par.Upstream = bound[in.ResourceID].Resource.Endpoint
		}
		if !exists {
			if id := imports[k]; id != "" {
				live, ok := observed[r.AdapterID+"/"+id]
				if !ok || live.Key() != k || live.Owner != r.Owner || live.Scope != r.Scope {
					return p, errors.New("invalid import identity")
				}
				effect(r, "import", id, "bind", live.Parameters)
			} else {
				effect(r, "create", "", "bind", par)
			}
			return p, nil
		}
		if b.Resource.Parameters.Zone != par.Zone {
			effect(r, "replace", b.Resource.ID, "replace", par)
			return p, nil
		}
		if !Same(b.Resource.Parameters, par) || !Same(b.DependsOn, r.DependsOn) {
			effect(r, "update", b.Resource.ID, "bind", par)
			return p, nil
		}
		if !b.Resource.Ready {
			p.Wait = "resource-readiness"
		}
	}
	// Remove dependents before their upstream dependencies. A failed delete keeps
	// its binding, so the next plan cannot skip ahead and delete the upstream.
	for i := len(oldOrder) - 1; i >= 0; i-- {
		k := oldOrder[i]
		b := bound[k]
		if _, ok := specs[k]; ok {
			continue
		}
		if b.Pending != nil {
			return p, errors.New("replacement-debt-before-cleanup")
		}
		r := b.Resource
		effect(Resource{AdapterID: r.AdapterID, LogicalID: r.LogicalID, Owner: r.Owner, Scope: r.Scope, DependsOn: b.DependsOn}, "delete", r.ID, "unbind", r.Parameters)
		return p, nil
	}
	return p, nil
}
