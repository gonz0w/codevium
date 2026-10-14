// SPDX-License-Identifier: BSD-3-Clause
package statecontracts

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"
)

// Offers are verified facility facts, not client-supplied location claims.
type facilityOffer struct {
	Platform, Isolation, Trust   string
	SyntheticOnly                bool
	Network, ProviderCredentials bool
}
type executionNeed struct {
	Isolation, Trust             string
	Synthetic                    bool
	Network, ProviderCredentials bool
}

func admitsFacility(offer facilityOffer, need executionNeed) bool {
	return offer.Isolation == need.Isolation && offer.Trust == need.Trust &&
		(!offer.SyntheticOnly || need.Synthetic) && (!need.Network || offer.Network) &&
		(!need.ProviderCredentials || offer.ProviderCredentials)
}
func TestPlacementRequiresVerifiedCapabilities(t *testing.T) {
	simulator := facilityOffer{Platform: "macOS", Isolation: "trusted-fixture-process", Trust: "fixture", SyntheticOnly: true}
	need := executionNeed{Isolation: "trusted-fixture-process", Trust: "fixture", Synthetic: true}
	if !admitsFacility(simulator, need) {
		t.Fatal("bounded simulator rejected")
	}
	for _, boundary := range []string{"untrusted-code", "network", "provider-credentials", "jail", "tenant"} {
		t.Run(boundary, func(t *testing.T) {
			changed := need
			switch boundary {
			case "untrusted-code":
				changed.Synthetic = false
			case "network":
				changed.Network = true
			case "provider-credentials":
				changed.ProviderCredentials = true
			case "jail":
				changed.Isolation = "freebsd-vnet-jail"
			case "tenant":
				changed.Trust = "another-tenant"
			}
			if admitsFacility(simulator, changed) {
				t.Fatal("unqualified facility accepted", boundary)
			}
		})
	}
	// A client being cloud-hosted does not upgrade the verified offer.
	for _, location := range []string{"local", "cloud"} {
		t.Run(location, func(t *testing.T) {
			untrusted := executionNeed{Isolation: "vm", Trust: "untrusted", Synthetic: false}
			if admitsFacility(simulator, untrusted) {
				t.Fatal("client placement granted execution authority")
			}
		})
	}
}

type adapterResource struct {
	Owner, Input, Endpoint string
	Ready                  bool
}
type syntheticAdapter struct {
	Actions                         map[string]bool
	Resources                       map[string]adapterResource
	FailCreate, FailDelete, Unready bool
	Creates                         int
}
type dependencyNode struct{ ID, Adapter, Depends string }
type deliveryRecord struct {
	Bindings map[string]string
	States   map[string]string
	Intents  map[string]string
	Cleanup  map[string]string
	Epoch    int
}
type deliveryFixture struct {
	File     string
	Record   deliveryRecord
	Adapters map[string]*syntheticAdapter
	Grants   map[string]bool
}

func newDelivery(t *testing.T, names []string) (*deliveryFixture, []dependencyNode) {
	t.Helper()
	d := &deliveryFixture{File: t.TempDir() + "/delivery.json", Record: deliveryRecord{map[string]string{}, map[string]string{}, map[string]string{}, map[string]string{}, 1}, Adapters: map[string]*syntheticAdapter{}, Grants: map[string]bool{}}
	for _, name := range names {
		d.Adapters[name] = &syntheticAdapter{Actions: map[string]bool{"create": true, "observe": true, "delete": true}, Resources: map[string]adapterResource{}}
		d.Grants[name] = true
	}
	return d, []dependencyNode{{"upstream", names[0], ""}, {"downstream", names[1], "upstream"}}
}
func (d *deliveryFixture) save() error {
	data, err := json.Marshal(d.Record)
	if err != nil {
		return err
	}
	if err = os.WriteFile(d.File+".new", data, 0o600); err != nil {
		return err
	}
	return os.Rename(d.File+".new", d.File)
}
func (d *deliveryFixture) restart(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile(d.File)
	if err != nil {
		t.Fatal(err)
	}
	var record deliveryRecord
	if err = json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	d.Record = record
	d.Record.Epoch++ // replacement worker; provider state survives separately
}
func (d *deliveryFixture) run(nodes []dependencyNode, epoch int, loseReceipt bool) error {
	if epoch != d.Record.Epoch {
		return errors.New("stale-worker")
	}
	// Preflight the whole plan before any provider mutation.
	seen := map[string]bool{}
	for _, node := range nodes {
		adapter := d.Adapters[node.Adapter]
		if seen[node.ID] || (node.Depends != "" && !seen[node.Depends]) {
			return errors.New("dependency-invalid")
		}
		if adapter == nil || !d.Grants[node.Adapter] {
			return errors.New("adapter-unauthorized")
		}
		for _, action := range []string{"create", "observe", "delete"} {
			if !adapter.Actions[action] {
				return errors.New("unsupported-capability")
			}
		}
		seen[node.ID] = true
	}
	for _, node := range nodes {
		adapter := d.Adapters[node.Adapter]
		if !d.Grants[node.Adapter] || epoch != d.Record.Epoch {
			return errors.New("authority-changed")
		}
		if node.Depends != "" && d.Record.States[node.Depends] != "ready" {
			return errors.New("dependency-unready")
		}
		token := "objective/" + node.ID
		input := "none"
		if node.Depends != "" {
			input = d.Record.Bindings[node.Depends]
		}
		d.Record.Intents[node.ID] = token
		if err := d.save(); err != nil {
			return err
		} // intent precedes external effect
		resource, exists := adapter.Resources[token]
		if exists && (resource.Owner != "objective" || resource.Input != input) {
			return errors.New("ownership-or-input-conflict")
		}
		if !exists {
			if adapter.FailCreate {
				d.Record.States[node.ID] = "failed"
				if err := d.save(); err != nil {
					return err
				}
				return errors.New("downstream-create-failed")
			}
			resource = adapterResource{"objective", input, "synthetic://" + node.ID, !adapter.Unready}
			adapter.Resources[token] = resource
			adapter.Creates++
			if loseReceipt {
				return errors.New("receipt-lost")
			}
		}
		d.Record.Bindings[node.ID] = resource.Endpoint
		d.Record.States[node.ID] = "waiting"
		if resource.Ready {
			d.Record.States[node.ID] = "ready"
			delete(d.Record.Intents, node.ID)
		}
		if err := d.save(); err != nil {
			return err
		}
	}
	return nil
}
func (d *deliveryFixture) retire(nodes []dependencyNode) error {
	for i := len(nodes) - 1; i >= 0; i-- {
		node := nodes[i]
		adapter := d.Adapters[node.Adapter]
		token := "objective/" + node.ID
		resource, exists := adapter.Resources[token]
		if exists {
			if resource.Owner != "objective" || !d.Grants[node.Adapter] || !adapter.Actions["delete"] || adapter.FailDelete {
				d.Record.Cleanup[node.ID] = "blocked-retirement"
				if err := d.save(); err != nil {
					return err
				}
				return errors.New("cleanup-blocked") // retain its dependencies until safe
			}
			delete(adapter.Resources, token)
		}
		delete(d.Record.Bindings, node.ID)
		delete(d.Record.Intents, node.ID)
		delete(d.Record.Cleanup, node.ID)
		d.Record.States[node.ID] = "retired"
		if err := d.save(); err != nil {
			return err
		}
	}
	return nil
}
func TestProviderNeutralDependenciesAndPartialFailure(t *testing.T) {
	for _, names := range [][]string{{"alpha", "beta"}, {"other-one", "other-two"}} {
		t.Run(names[0], func(t *testing.T) {
			d, nodes := newDelivery(t, names)
			upstream, downstream := d.Adapters[names[0]], d.Adapters[names[1]]
			upstream.Resources["foreign"] = adapterResource{Owner: "other-objective"}
			downstream.FailCreate = true
			if d.run(nodes, 1, false) == nil || d.Record.States["upstream"] != "ready" || d.Record.States["downstream"] != "failed" || d.Record.Intents["downstream"] == "" {
				t.Fatal("partial outcome lost")
			}
			d.restart(t)
			if d.run(nodes, 1, false) == nil {
				t.Fatal("stale worker ran")
			}
			downstream.FailCreate = false
			if err := d.run(nodes, 2, true); err == nil {
				t.Fatal("lost receipt not injected")
			}
			d.restart(t)
			if err := d.run(nodes, 3, false); err != nil {
				t.Fatal(err)
			}
			if upstream.Creates != 1 || downstream.Creates != 1 || d.Record.States["downstream"] != "ready" {
				t.Fatal("replacement duplicated effects")
			}
			if downstream.Resources["objective/downstream"].Input != d.Record.Bindings["upstream"] {
				t.Fatal("dependency output lost")
			}
			downstream.FailDelete = true
			if d.retire(nodes) == nil || d.Record.Cleanup["downstream"] == "" || len(upstream.Resources) != 2 {
				t.Fatal("cleanup failure hidden or dependencies retired")
			}
			d.restart(t)
			downstream.FailDelete = false
			if err := d.retire(nodes); err != nil {
				t.Fatal(err)
			}
			if len(downstream.Resources) != 0 || len(upstream.Resources) != 1 || upstream.Resources["foreign"].Owner != "other-objective" || len(d.Record.Intents) != 0 || len(d.Record.Cleanup) != 0 {
				t.Fatal("owned cleanup leaked or mutated foreign state")
			}
		})
	}
}
func TestDependencyPreflightReadinessAndAuthority(t *testing.T) {
	for _, fault := range []string{"unsupported", "unauthorized", "cycle", "unknown-adapter"} {
		t.Run(fault, func(t *testing.T) {
			d, nodes := newDelivery(t, []string{"a", "b"})
			switch fault {
			case "unsupported":
				delete(d.Adapters["b"].Actions, "delete")
			case "unauthorized":
				d.Grants["b"] = false
			case "cycle":
				nodes[0].Depends = "downstream"
			case "unknown-adapter":
				nodes[1].Adapter = "absent"
			}
			if d.run(nodes, 1, false) == nil || d.Adapters["a"].Creates != 0 || len(d.Record.Intents) != 0 {
				t.Fatal("preflight failure caused upstream effects")
			}
		})
	}
	d, nodes := newDelivery(t, []string{"a", "b"})
	d.Adapters["a"].Unready = true
	if d.run(nodes, 1, false) == nil || d.Record.States["upstream"] != "waiting" || d.Adapters["b"].Creates != 0 {
		t.Fatal("unready dependency forwarded")
	}
	state := d.Record
	data, _ := json.Marshal(state)
	var before deliveryRecord
	_ = json.Unmarshal(data, &before)
	d.Grants["a"] = false
	if d.run(nodes, 1, false) == nil || !reflect.DeepEqual(before, d.Record) {
		t.Fatal("revocation mutated delivery state")
	}
}

func TestDependencyReobservesReadinessAndRejectsForeignBinding(t *testing.T) {
	d, nodes := newDelivery(t, []string{"a", "b"})
	if err := d.run(nodes, 1, false); err != nil {
		t.Fatal(err)
	}
	upstream := d.Adapters["a"].Resources["objective/upstream"]
	upstream.Ready = false
	d.Adapters["a"].Resources["objective/upstream"] = upstream
	if d.run(nodes, 1, false) == nil || d.Record.States["upstream"] != "waiting" || d.Adapters["b"].Creates != 1 {
		t.Fatal("old ready checkpoint hid current dependency failure")
	}
	upstream.Ready, upstream.Owner = true, "foreign"
	d.Adapters["a"].Resources["objective/upstream"] = upstream
	if d.run(nodes, 1, false) == nil || d.Adapters["a"].Creates != 1 || d.Adapters["a"].Resources["objective/upstream"].Owner != "foreign" {
		t.Fatal("foreign request binding was adopted or overwritten")
	}
}
