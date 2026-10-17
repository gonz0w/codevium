// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"crypto/ed25519"
	_ "embed"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/gonz0w/codevium/internal/source"
)

const WorkloadProfile = "eight-builders/v1"

//go:embed workload_oracle.go
var workloadOracleSource []byte

func WorkloadRoles() []string {
	return []string{"expiration", "cache", "status", "feature-3", "feature-4", "feature-5", "feature-6", "feature-7"}
}

// WorkloadVariant has fifty exact 64-KiB files and eight independently editable
// behaviors. Padding is synthetic source pressure, not additional functionality.
func WorkloadVariant(mask uint8, repair bool) (source.Tree, map[string][]byte) {
	base, content := Variant(mask&1 != 0, mask&2 != 0, mask&4 != 0, repair)
	files := map[string][]byte{}
	for _, entry := range base {
		files[entry.Path] = content[*entry.Blob]
	}
	files["main.go"] = []byte(strings.Replace(string(service), "mux := http.NewServeMux()", "mux := http.NewServeMux(); registerWorkload(mux)", 1))
	files["workload.go"] = []byte("package main\nimport (\"fmt\"; \"net/http\")\nfunc registerWorkload(mux *http.ServeMux) {\nvalues := []bool{feature3,feature4,feature5,feature6,feature7}\nfor i, value := range values { mux.HandleFunc(fmt.Sprintf(\"/feature/%d\", i+3),func(w http.ResponseWriter,r *http.Request){fmt.Fprintf(w,\"%t\",value)}) }\n}\n")
	for i := 3; i < 8; i++ {
		files[fmt.Sprintf("feature-%d.go", i)] = fmt.Appendf(nil, "package main\nconst feature%d = %t\n", i, mask&(1<<i) != 0)
	}
	for i := 0; len(files) < source.MaxFiles; i++ {
		name := fmt.Sprintf("padding-%02d.go", i)
		files[name] = fmt.Appendf(nil, "package main\n// fixed synthetic padding %d\n", i)
	}
	tree := source.Tree{}
	blobs := map[string][]byte{}
	for name, data := range files {
		data = append(data, '\n', '/', '/')
		data = append(data, []byte(strings.Repeat("x", source.MaxFileBytes-len(data)))...)
		id := source.ID("blob", data)
		blobs[id] = data
		tree = append(tree, source.Entry{Blob: &id, Kind: "file", Mode: 0644, Path: name})
	}
	slices.SortFunc(tree, func(a, b source.Entry) int { return strings.Compare(a.Path, b.Path) })
	return tree, blobs
}

type workloadInput struct {
	ID     string
	Mask   uint8
	Repair bool
}

var workloadInputs = sync.OnceValue(func() []workloadInput {
	inputs := []workloadInput{}
	add := func(mask uint8, repair bool) {
		tree, _ := WorkloadVariant(mask, repair)
		id, _ := source.ObjectID("tree", tree)
		inputs = append(inputs, workloadInput{id, mask, repair})
	}
	add(0, false)
	for i := 0; i < 8; i++ {
		add(1<<i, false)
	}
	add(255, false)
	add(255, true)
	return inputs
})

func NewWorkloadManifest(tool Tool, issuer, scope string, key ed25519.PublicKey, caps []string) Manifest {
	m := Manifest{CapabilityIDs: caps, Environment: Environment(), Issuer: issuer, PublicKey: key, Scope: scope, Tool: tool}
	m.Profile = WorkloadProfile
	m.Schema = "codevium.validation-fixture/v2"
	m.Oracle = source.ID("oracle", append(slices.Clone(oracle), workloadOracleSource...))
	m.Trees = []string{}
	m.TargetTrees = []string{}
	m.Required = slices.Clone(Required)
	for i := 3; i < 8; i++ {
		m.Required = append(m.Required, fmt.Sprintf("WORKLOAD-FEATURE-%d", i))
	}
	for _, input := range workloadInputs() {
		m.Trees = append(m.Trees, input.ID)
		if input.Mask == 255 {
			m.TargetTrees = append(m.TargetTrees, input.ID)
		}
	}
	slices.Sort(m.Trees)
	slices.Sort(m.TargetTrees)
	slices.Sort(m.Required)
	return m
}
