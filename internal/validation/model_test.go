// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

func testManifest(t *testing.T) (Manifest, ed25519.PrivateKey) {
	t.Helper()
	binary, e := filepath.Abs("../../.tools/go/bin/go")
	if e != nil {
		t.Fatal(e)
	}
	tool, e := PinTool(binary)
	if e != nil {
		t.Fatal(e)
	}
	public, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return NewManifest(tool, strings.Repeat("1", 32), strings.Repeat("2", 32), public, []string{strings.Repeat("a", 64), strings.Repeat("b", 64)}), key
}
func TestDSSEAndEveryPredicateBinding(t *testing.T) {
	m, key := testManifest(t)
	tree, _ := Variant(true, true, true, true)
	tid, _ := source.ObjectID("tree", tree)
	c := source.Composition{BaseRevision: strings.Repeat("c", 64), Members: []string{strings.Repeat("d", 64)}, ObjectiveID: m.Scope, TreeID: tid}
	id, _ := source.ObjectID("composition", c)
	artifact := []byte("actual exact artifact bytes")
	p := Expected(m, c, id, source.ID("blob", artifact), Raw(artifact), strings.Repeat("e", 64), 3, 4, 2, 10)
	envelope, e := Sign(p, key)
	if e != nil {
		t.Fatal(e)
	}
	verify := func(e Envelope, a []byte) error {
		_, err := Verify(e, m, c, id, a, p.PolicyID, 3, 4, 2, 11)
		return err
	}
	if e = verify(envelope, artifact); e != nil {
		t.Fatal(e)
	}
	if string(PAE("abc", []byte("xyz"))) != "DSSEv1 3 abc 3 xyz" {
		t.Fatal("DSSE framing")
	}
	var fields map[string]json.RawMessage
	if e = json.Unmarshal(envelope.Payload, &fields); e != nil {
		t.Fatal(e)
	}
	for name := range fields {
		t.Run(name, func(t *testing.T) {
			var values map[string]json.RawMessage
			_ = json.Unmarshal(envelope.Payload, &values)
			values[name] = json.RawMessage(`null`)
			body, _ := source.Canonical(values)
			changed := envelope
			changed.Payload = body
			if verify(changed, artifact) == nil {
				t.Fatal("tampered field verified")
			}
		})
	}
	typ := reflect.TypeOf(p)
	for field := 0; field < typ.NumField(); field++ {
		t.Run("resigned-"+typ.Field(field).Name, func(t *testing.T) {
			b, _ := source.Canonical(p)
			var changed Predicate
			_ = json.Unmarshal(b, &changed)
			value := reflect.ValueOf(&changed).Elem().Field(field)
			switch value.Kind() {
			case reflect.String:
				value.SetString(value.String() + "-changed")
			case reflect.Int64:
				if typ.Field(field).Name == "Issued" {
					value.SetInt(-1)
				} else if typ.Field(field).Name == "Expires" {
					value.SetInt(11)
				} else {
					value.SetInt(value.Int() + 1)
				}
			case reflect.Bool:
				value.SetBool(!value.Bool())
			case reflect.Slice:
				value.Set(reflect.ValueOf([]string{"unregistered"}))
			default:
				t.Fatal("uncovered predicate field")
			}
			signed, _ := Sign(changed, key)
			if verify(signed, artifact) == nil {
				t.Fatal("re-signed incorrect binding accepted")
			}
		})
	}
	for name, change := range map[string]func(*Predicate){
		"issuer": func(v *Predicate) { v.Issuer = strings.Repeat("9", 32) }, "class": func(v *Predicate) { v.Class = "native-provider" }, "scope": func(v *Predicate) { v.Scope = strings.Repeat("9", 32) }, "epoch": func(v *Predicate) { v.IssuerEpoch++ }, "trust": func(v *Predicate) { v.TrustEpoch++ }, "policy": func(v *Predicate) { v.PolicyEpoch++ }, "required": func(v *Predicate) { v.Required = []string{} }, "members": func(v *Predicate) { v.Members = []string{} }, "tool": func(v *Predicate) { v.ToolID = strings.Repeat("f", 64) }, "oracle": func(v *Predicate) { v.OracleID = strings.Repeat("f", 64) }, "future": func(v *Predicate) { v.Issued = 12 }, "expired": func(v *Predicate) { v.Expires = 11 }, "long-ttl": func(v *Predicate) { v.Expires = 71 }, "outcome": func(v *Predicate) { v.Passed = false }, "purpose": func(v *Predicate) { v.Purpose = "candidate-tests" },
	} {
		t.Run("signed-"+name, func(t *testing.T) {
			changed := p
			change(&changed)
			signed, _ := Sign(changed, key)
			if verify(signed, artifact) == nil {
				t.Fatal("signed invalid scope accepted")
			}
		})
	}
	t.Run("signed-omitted-objective-feature", func(t *testing.T) {
		partial, _ := Variant(true, false, true, false)
		partialID, _ := source.ObjectID("tree", partial)
		scope := c
		scope.TreeID = partialID
		compositionID, _ := source.ObjectID("composition", scope)
		proposal := Expected(m, scope, compositionID, p.ArtifactBlob, p.ArtifactSHA256, p.PolicyID, 3, 4, 2, 10)
		signed, _ := Sign(proposal, key)
		if _, err := Verify(signed, m, scope, compositionID, artifact, p.PolicyID, 3, 4, 2, 11); err == nil {
			t.Fatal("signed proof silently discarded required cache feature")
		}
	})
	if verify(envelope, []byte("substituted bytes")) == nil {
		t.Fatal("substituted artifact accepted")
	}
	for _, kind := range []string{"fixture-execution-failed", "fixture-cleanup-debt"} {
		failed := Expected(m, c, id, source.ID("blob", nil), Raw(nil), p.PolicyID, 3, 4, 2, 10)
		failed.Purpose = kind
		failed.Passed = false
		failed.Failures = []string{kind}
		signed, _ := Sign(failed, key)
		if verify(signed, nil) != nil {
			t.Fatal("execution failure cannot be recorded")
		}
	}
}
func TestRealGoHTTPOracleFindsCompositionAndAcceptsFreshRepair(t *testing.T) {
	m, _ := testManifest(t)
	root := t.TempDir()
	cache := filepath.Join(root, "cache")
	if e := os.Mkdir(cache, 0700); e != nil {
		t.Fatal(e)
	}
	seen := map[string]bool{}
	for _, profile := range []struct {
		name                               string
		short, cache, status, repair, pass bool
	}{{"A", true, false, false, false, true}, {"B", false, true, false, false, true}, {"AB", true, true, true, false, false}, {"repair", true, true, true, true, true}} {
		t.Run(profile.name, func(t *testing.T) {
			dir := filepath.Join(root, profile.name)
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			tree, blobs := Variant(profile.short, profile.cache, profile.status, profile.repair)
			artifact, failures, e := Run(context.Background(), m, tree, blobs, dir, cache)
			if e != nil {
				t.Fatal(e)
			}
			if (len(failures) == 0) != profile.pass {
				t.Fatal("unexpected independent oracle outcome", failures)
			}
			if !profile.pass && !reflect.DeepEqual(failures, []string{"SESSION-BOUNDARY", "SESSION-EXPIRED-CACHE-HIT"}) {
				t.Fatal(failures)
			}
			if seen[Raw(artifact)] || len(artifact) < 1000 {
				t.Fatal("not fresh compiled artifact")
			}
			seen[Raw(artifact)] = true
		})
	}
	t.Run("unlisted-never-starts", func(t *testing.T) {
		tree, blobs := Variant(false, false, false, false)
		blob := source.ID("blob", []byte("malicious"))
		blobs[blob] = []byte("malicious")
		tree[0].Blob = &blob
		dir := t.TempDir()
		if _, _, e := Run(context.Background(), m, tree, blobs, dir, cache); e == nil {
			t.Fatal("unlisted source ran")
		}
		entries, _ := os.ReadDir(dir)
		if len(entries) != 0 {
			t.Fatal("unlisted input materialized")
		}
	})
}

func TestSameBaseCompositionWithRealHTTPOracle(t *testing.T) {
	manifest, _ := testManifest(t)
	base, baseBlobs := Variant(false, false, false, false)
	baseID := strings.Repeat("1", 64)
	objective := strings.Repeat("2", 32)
	proposal := func(change string, expiry, cache, status, repair bool) source.CompositionMember {
		t.Helper()
		tree, blobs := Variant(expiry, cache, status, repair)
		for id, data := range blobs {
			baseBlobs[id] = data
		}
		deps, err := source.NewDependencies(base, tree, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		treeID, err := source.ObjectID("tree", tree)
		if err != nil {
			t.Fatal(err)
		}
		revision := source.Revision{ChangeID: strings.Repeat(change, 32), ParentID: &baseID, TreeID: treeID, Dependencies: deps}
		id, err := source.ObjectID("revision", revision)
		if err != nil {
			t.Fatal(err)
		}
		return source.CompositionMember{ID: id, Revision: revision, Tree: tree}
	}
	a := proposal("a", true, false, false, false)
	b := proposal("b", false, true, true, false)
	cache := t.TempDir()
	verify := func(members []source.CompositionMember, want []string) (source.Composition, string) {
		t.Helper()
		composition, tree, err := source.ComposeSameBase(objective, baseID, base, members)
		if err != nil {
			t.Fatal(err)
		}
		if err := tree.ValidateServer(baseBlobs); err != nil {
			t.Fatal(err)
		}
		artifact, failures, err := Run(context.Background(), manifest, tree, baseBlobs, t.TempDir(), cache)
		if err != nil || !slices.Equal(failures, want) || len(artifact) == 0 {
			t.Fatalf("actual build/HTTP result: %v, %v", failures, err)
		}
		return composition, Raw(artifact)
	}
	failed, failingArtifact := verify([]source.CompositionMember{a, b}, []string{"SESSION-BOUNDARY", "SESSION-EXPIRED-CACHE-HIT"})
	repair := proposal("c", true, true, true, true)
	passed, repairedArtifact := verify([]source.CompositionMember{repair}, nil)
	if passed.TreeID == failed.TreeID || repairedArtifact == failingArtifact || passed.BaseRevision != failed.BaseRevision {
		t.Fatal("repair must validate a distinct tree and artifact from the original base")
	}
}
func TestWatchdogAndOutputLimitKillAndWaitOwnedGroup(t *testing.T) {
	for _, mode := range []string{"deadline", "output"} {
		t.Run(mode, func(t *testing.T) {
			timeout := 100 * time.Millisecond
			if mode == "output" {
				timeout = 3 * time.Second
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			out := &boundedOutput{cancel: cancel}
			program := "while :; do :; done"
			if mode == "output" {
				program = "exec /usr/bin/yes 012345678901234567890123456789"
			}
			cmd := groupCommand(ctx, "/bin/sh", "-c", program)
			cmd.Stdout = out
			cmd.Stderr = out
			start := time.Now()
			if e := cmd.Run(); e == nil {
				t.Fatal("watchdog did not stop process")
			}
			if mode == "output" && out.n <= MaxOutput {
				t.Fatal("deadline masked missing output-limit cancellation")
			}
			if e := absent(cmd); e != nil {
				t.Fatal(e)
			}
			if time.Since(start) > 5*time.Second {
				t.Fatal("cleanup bound exceeded")
			}
		})
	}
}
