// SPDX-License-Identifier: BSD-3-Clause
package synthetic

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/infra"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

func call(t *testing.T, p Provider, r Request) Response {
	t.Helper()
	reply, e := p.Call(context.Background(), r)
	if e != nil {
		t.Fatal(e)
	}
	return reply
}
func TestDurableDeduplicationFencesAndUnknownResult(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "provider")
	owner := strings.Repeat("a", 32)
	inc := strings.Repeat("b", 64)
	token := strings.Repeat("c", 32)
	p, e := Open(dir, "alpha", owner)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Open(dir, "alpha", owner); e == nil {
		t.Fatal("second writer acquired provider")
	}
	call(t, p, Request{Action: "fence", Incarnation: inc, Serial: 1})
	call(t, p, Request{Action: "epoch", Incarnation: inc, TaskID: owner, Epoch: 1})
	f := infra.Effect{Action: "create", AdapterID: "alpha", DependsOn: []string{}, LogicalID: "api", Owner: owner, Parameters: infra.Parameters{Artifact: strings.Repeat("d", 64), Size: 1, Zone: "zone-a"}, Phase: "bind", Scope: "fixture"}
	req := Request{Action: "apply", Effect: &f, Epoch: 1, Incarnation: inc, OperationID: token, TaskID: owner}
	call(t, p, Request{Action: "inject", Fault: "drop-next"})
	if r := call(t, p, req); r.Status != "unknown" || r.Receipt != nil {
		t.Fatal("receipt not lost")
	}
	if e = p.Close(); e != nil {
		t.Fatal(e)
	}
	p, e = Open(dir, "alpha", owner)
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	observed := call(t, p, Request{Action: "observe", OperationID: token})
	if observed.Receipt == nil || len(observed.Snapshot.View.Resources) != 1 {
		t.Fatal("independent state lost")
	}
	first := observed.Receipt.Resource.ID
	if r := call(t, p, req); r.Status != "ok" || r.Receipt.Resource.ID != first {
		t.Fatal("retry duplicated resource")
	}
	changed := f
	changed.Parameters.Size = 2
	bad := req
	bad.Effect = &changed
	if r := call(t, p, bad); r.Status != "request-reused" {
		t.Fatal(r)
	}
	call(t, p, Request{Action: "epoch", Incarnation: inc, TaskID: owner, Epoch: 2})
	if r := call(t, p, req); r.Status != "stale-worker" {
		t.Fatal("old worker replayed receipt", r)
	}
	next := strings.Repeat("e", 64)
	call(t, p, Request{Action: "fence", Incarnation: next, Serial: 2})
	if r := call(t, p, req); r.Status != "stale-worker" {
		t.Fatal("old incarnation accepted")
	}
	if r := call(t, p, Request{Action: "fence", Incarnation: inc, Serial: 3}); r.Status != "stale-fence" {
		t.Fatal("old incarnation resurrected")
	}
	if r := call(t, p, Request{Action: "inventory"}); len(r.Snapshot.View.Resources) != 1 {
		t.Fatal("fencing erased completed effects")
	}
}
func TestProviderOwnershipGenerationAndCanonicalState(t *testing.T) {
	owner := strings.Repeat("a", 32)
	dir := filepath.Join(t.TempDir(), "provider")
	p, e := Open(dir, "beta", owner)
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	inc := strings.Repeat("e", 64)
	call(t, p, Request{Action: "fence", Incarnation: inc, Serial: 1})
	call(t, p, Request{Action: "epoch", Incarnation: inc, TaskID: owner, Epoch: 1})
	for _, bad := range []string{"owner", "generation", "parameters", "unknown-action", "missing-epoch"} {
		t.Run(bad, func(t *testing.T) {
			f := infra.Effect{Action: "create", AdapterID: "beta", DependsOn: []string{}, LogicalID: "api", Owner: owner, Parameters: infra.Parameters{Artifact: strings.Repeat("d", 64), Size: 1, Zone: "zone-a"}, Phase: "bind", Scope: "fixture"}
			id, _ := source.NewID()
			r := Request{Action: "apply", Effect: &f, Epoch: 1, Incarnation: inc, OperationID: id, TaskID: owner}
			switch bad {
			case "owner":
				f.Owner = strings.Repeat("f", 32)
			case "generation":
				f.Generation = 4
			case "parameters":
				f.Parameters.Size = 17
			case "unknown-action":
				f.Action = "shell"
			case "missing-epoch":
				r.TaskID = strings.Repeat("c", 32)
			}
			if response := call(t, p, r); response.Status == "ok" {
				t.Fatal("invalid effect accepted")
			}
		})
	}
	if n := len(call(t, p, Request{Action: "inventory"}).Snapshot.View.Resources); n != 0 {
		t.Fatal("invalid requests mutated state")
	}
}

func TestPrivateProtocolRejectsNestedAliasesAndUnknownFields(t *testing.T) {
	owner := strings.Repeat("a", 32)
	effect := infra.Effect{Action: "create", AdapterID: "alpha", DependsOn: []string{}, LogicalID: "api", Owner: owner, Parameters: infra.Parameters{Artifact: strings.Repeat("d", 64), Size: 1, Zone: "zone-a"}, Phase: "bind", Scope: "fixture"}
	raw, _ := source.Canonical(Request{Action: "apply", Effect: &effect, Epoch: 1, Incarnation: strings.Repeat("b", 64), OperationID: strings.Repeat("c", 32), TaskID: owner})
	for _, bad := range []string{strings.Replace(string(raw), `"artifact":`, `"Artifact":`, 1), strings.Replace(string(raw), `"zone":`, `"unknown":0,"zone":`, 1), strings.Replace(string(raw), `"action":"apply"`, `"action":"apply","action":"inventory"`, 1)} {
		dir := filepath.Join(t.TempDir(), "provider")
		var out strings.Builder
		if e := Serve(dir, "alpha", owner, strings.NewReader(bad+"\n"), &out); e == nil {
			t.Fatal("malformed private protocol accepted")
		}
		p, e := Open(dir, "alpha", owner)
		if e != nil {
			t.Fatal(e)
		}
		if len(call(t, p, Request{Action: "inventory"}).Snapshot.View.Resources) != 0 {
			t.Fatal("malformed protocol mutated state")
		}
		p.Close()
	}
}

func TestPrivateProtocolCanonicalRoundTrip(t *testing.T) {
	p, e := Open(filepath.Join(t.TempDir(), "provider"), "alpha", strings.Repeat("a", 32))
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	r := call(t, p, Request{Action: "inventory"})
	raw, _ := source.Canonical(r)
	normalized, e := wire.Normalize(raw)
	if e != nil {
		t.Fatal(e)
	}
	var decoded Response
	if e = source.DecodeCanonical(normalized, &decoded); e != nil {
		t.Fatal("provider structs must use lexical tagged field order", e)
	}
}
