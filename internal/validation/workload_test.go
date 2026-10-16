// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
)

func TestWorkloadManifestPreservesLegacyAndRejectsTrustExpansion(t *testing.T) {
	legacy, _ := testManifest(t)
	wide := NewWorkloadManifest(legacy.Tool, legacy.Issuer, legacy.Scope, legacy.PublicKey, legacy.CapabilityIDs)
	for _, manifest := range []Manifest{legacy, wide} {
		body, err := source.Canonical(manifest)
		if err != nil {
			t.Fatal(err)
		}
		var decoded Manifest
		if err := source.DecodeCanonical(body, &decoded); err != nil || decoded.Check() != nil {
			t.Fatal("fixed manifest no longer decodes", err)
		}
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(body, &fields)
		_, profile := fields["profile"]
		if profile != (manifest.Profile != "") {
			t.Fatal("legacy encoding changed or new profile omitted")
		}
	}
	if legacy.Oracle != source.ID("oracle", oracle) || wide.Oracle == legacy.Oracle || len(legacy.Trees) != 16 || len(legacy.Required) != 3 || len(wide.Trees) != 11 || len(wide.TargetTrees) != 2 || len(wide.Required) != 8 {
		t.Fatal("profile trust boundaries changed")
	}
	for _, mode := range []string{"unknown", "missing", "schema", "oracle", "requirements", "trees", "targets"} {
		t.Run(mode, func(t *testing.T) {
			body, _ := source.Canonical(wide)
			var changed Manifest
			_ = json.Unmarshal(body, &changed)
			switch mode {
			case "unknown":
				changed.Profile = "agent-selected"
			case "missing":
				changed.Profile = ""
			case "schema":
				changed.Schema = legacy.Schema
			case "oracle":
				changed.Oracle = legacy.Oracle
			case "requirements":
				changed.Required = changed.Required[:3]
			case "trees":
				changed.Trees = append(changed.Trees, legacy.Trees[0])
				slices.Sort(changed.Trees)
			case "targets":
				changed.TargetTrees = slices.Clone(changed.Trees)
			}
			if changed.Check() == nil {
				t.Fatal("changed profile trust admitted")
			}
		})
	}
	wide.Trees[0] = "caller mutation"
	roles := WorkloadRoles()
	roles[0] = "caller mutation"
	fresh := NewWorkloadManifest(legacy.Tool, legacy.Issuer, legacy.Scope, legacy.PublicKey, legacy.CapabilityIDs)
	if fresh.Check() != nil || WorkloadRoles()[0] != "expiration" {
		t.Fatal("caller mutated cached profile data")
	}
}

func TestWorkloadSourceHasEightDistinctEditsAndExactBounds(t *testing.T) {
	base, _ := WorkloadVariant(0, false)
	paths := []string{"expiration.go", "cache.go", "status.go", "feature-3.go", "feature-4.go", "feature-5.go", "feature-6.go", "feature-7.go"}
	for i, path := range paths {
		tree, blobs := WorkloadVariant(1<<i, false)
		if len(tree) != 50 || len(blobs) != 50 || tree.Validate(blobs) != nil || !reflect.DeepEqual(source.Writes(base, tree), []string{path}) {
			t.Fatal("wrong source shape or independent edit", i)
		}
		for _, data := range blobs {
			if len(data) != 65536 {
				t.Fatal("file is not the declared byte size")
			}
		}
	}
	combined, _ := WorkloadVariant(255, false)
	repaired, _ := WorkloadVariant(255, true)
	if !reflect.DeepEqual(source.Writes(combined, repaired), []string{"cache.go"}) {
		t.Fatal("repair changes unrelated source")
	}
}

func TestWorkloadOracleRejectsEachFalseFeatureAndUngovernedTree(t *testing.T) {
	tree, _ := WorkloadVariant(255, true)
	for bad := -1; bad < 5; bad++ {
		t.Run(fmt.Sprint(bad), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/session":
					now, _ := strconv.Atoi(r.URL.Query().Get("now"))
					if now >= 5 {
						http.Error(w, "expired", http.StatusUnauthorized)
					} else {
						fmt.Fprint(w, "valid")
					}
				case "/status":
					fmt.Fprint(w, "<p>expires=5 cache=8 status=true</p><p>&lt;script&gt;&amp;&#34;&#39;</p>")
				default:
					fmt.Fprintf(w, "%t", r.URL.Path != fmt.Sprintf("/feature/%d", bad+3))
				}
			}))
			defer server.Close()
			failures, err := WorkloadOracle(context.Background(), server.URL, tree)
			want := []string{}
			if bad >= 0 {
				want = []string{fmt.Sprintf("WORKLOAD-FEATURE-%d", bad+3)}
			}
			if err != nil || !reflect.DeepEqual(failures, want) {
				t.Fatal("oracle trusted a false feature", failures, err)
			}
		})
	}
	unknown, _ := WorkloadVariant(254, true)
	if _, err := WorkloadOracle(context.Background(), "http://127.0.0.1:1", unknown); err == nil {
		t.Fatal("ungoverned oracle tree admitted")
	}
}

func TestWorkloadUnlistedOrCorruptSourceCannotExecute(t *testing.T) {
	legacy, _ := testManifest(t)
	m := NewWorkloadManifest(legacy.Tool, legacy.Issuer, legacy.Scope, legacy.PublicKey, legacy.CapabilityIDs)
	for _, corrupt := range []bool{false, true} {
		tree, blobs := WorkloadVariant(255, true)
		if corrupt {
			blobs[*tree[0].Blob][0] ^= 1
		} else {
			tree, blobs = WorkloadVariant(254, true)
		}
		dir, cache := t.TempDir(), filepath.Join(t.TempDir(), "cache")
		if err := os.Mkdir(cache, 0700); err != nil {
			t.Fatal(err)
		}
		artifact, _, usage, err := RunMeasured(context.Background(), m, tree, blobs, dir, cache)
		if err == nil || len(artifact) != 0 || usage.Waited {
			t.Fatal("invalid source reached compiler", err)
		}
		entries, err := os.ReadDir(cache)
		if err != nil || len(entries) != 0 {
			t.Fatal("invalid source allocated compiler cache", err)
		}
	}
}
