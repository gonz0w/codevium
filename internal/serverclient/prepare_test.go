// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
)

func smallProject(t *testing.T, dir string) {
	t.Helper()
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "docs"), 0755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"docs/brief.md":      "# Goal\nServe a healthy Go HTTP endpoint.\n",
		"docs/research.md":   "# Research\nHypothesis; not accepted evidence.\n",
		"docs/decision.md":   "# Decision\nUse the project's existing Go contract.\n",
		"docs/acceptance.md": "# Acceptance\nIndependent health and expiry checks are required.\n",
		"main.go":            "package main\nfunc main() {}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

func literalID(kind string, body []byte) string {
	h := sha256.Sum256(append([]byte("codevium/"+kind+"/v1\x00"), body...))
	return hex.EncodeToString(h[:])
}

func TestClientPreparationVersionedProjectDocumentsUseNativeObjects(t *testing.T) {
	base := t.TempDir()
	initial := filepath.Join(base, "initial")
	smallProject(t, initial)
	first, err := PrepareRevision(Preparation{ChangeID: strings.Repeat("a", 32), Intent: "Scope, research and independently test a Go service", SourceDirectory: initial, OutputDirectory: filepath.Join(base, "first")})
	if err != nil {
		t.Fatal(err)
	}
	read := func(dir, name string) []byte {
		t.Helper()
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	manifest := read(first.OutputDirectory, "tree.json")
	revision := read(first.OutputDirectory, "revision.json")
	if first.RevisionID != literalID("revision", revision) || first.Payload.TreeID != literalID("tree", manifest) || first.Payload.ManifestBlob != literalID("blob", manifest) || first.Payload.ParentID != nil {
		t.Fatal("native identity or parent differs from independent byte oracle")
	}
	var tree source.Tree
	if source.DecodeCanonical(manifest, &tree) != nil {
		t.Fatal("noncanonical native tree")
	}
	for _, name := range []string{"docs/brief.md", "docs/research.md", "docs/decision.md", "docs/acceptance.md", "main.go"} {
		found := false
		for _, entry := range tree {
			if entry.Path != name {
				continue
			}
			found = true
			original := read(initial, name)
			if entry.Blob == nil || *entry.Blob != literalID("blob", original) || !bytes.Equal(read(first.OutputDirectory, "blobs/"+*entry.Blob), original) {
				t.Fatal("document bytes changed", name)
			}
		}
		if !found {
			t.Fatal("project record omitted", name)
		}
	}
	next := filepath.Join(base, "next")
	smallProject(t, next)
	if err = os.WriteFile(filepath.Join(next, "docs/decision.md"), []byte("# Revised decision\nRetain the original research and acceptance.\n"), 0644); err != nil {
		t.Fatal(err)
	}
	second, err := PrepareRevision(Preparation{ChangeID: strings.Repeat("a", 32), Intent: "Revise the decision without replacing its history", SourceDirectory: next, OutputDirectory: filepath.Join(base, "second"), ParentDirectory: initial, ParentRevisionFile: filepath.Join(first.OutputDirectory, "revision.json")})
	if err != nil {
		t.Fatal(err)
	}
	if second.Payload.ParentID == nil || *second.Payload.ParentID != first.RevisionID || second.RevisionID == first.RevisionID || !bytes.Equal(revision, read(first.OutputDirectory, "revision.json")) {
		t.Fatal("revision parent/history lost")
	}
	var deps source.Dependencies
	if source.DecodeCanonical(read(second.OutputDirectory, "dependencies.json"), &deps) != nil || len(deps.Writes) != 1 || deps.Writes[0] != "docs/decision.md" || len(deps.Reads) != len(tree)+1 {
		t.Fatal("full prior research/acceptance preimages not bound", deps)
	}
	if info, err := os.Stat(second.OutputDirectory); err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("output not private")
	}
}

func TestClientPreparationRejectsUnverifiedParentAndPreservesExistingOutput(t *testing.T) {
	base := t.TempDir()
	input := filepath.Join(base, "input")
	smallProject(t, input)
	p := Preparation{ChangeID: strings.Repeat("a", 32), Intent: "Initial proposal", SourceDirectory: input, OutputDirectory: filepath.Join(base, "output")}
	first, err := PrepareRevision(p)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(first.OutputDirectory, "revision.json"))
	if _, err = PrepareRevision(p); err == nil {
		t.Fatal("existing preparation adopted or overwritten")
	}
	after, _ := os.ReadFile(filepath.Join(first.OutputDirectory, "revision.json"))
	if !bytes.Equal(before, after) {
		t.Fatal("retained output changed")
	}
	p.OutputDirectory = filepath.Join(base, "new")
	p.ParentDirectory, p.ParentRevisionFile = input, filepath.Join(first.OutputDirectory, "revision.json")
	if err = os.WriteFile(filepath.Join(input, "docs/brief.md"), []byte("modified parent"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = PrepareRevision(p); err == nil {
		t.Fatal("changed parent bytes adopted")
	}
	if _, err = os.Stat(p.OutputDirectory); !os.IsNotExist(err) {
		t.Fatal("failed verification allocated output")
	}
}

func TestClientPreparationRejectsOverlapAndInvalidInputsBeforeAllocation(t *testing.T) {
	base := t.TempDir()
	input := filepath.Join(base, "input")
	smallProject(t, input)
	valid := Preparation{ChangeID: strings.Repeat("a", 32), Intent: "Prepare only", SourceDirectory: input, OutputDirectory: filepath.Join(base, "output")}
	for _, alter := range []func(*Preparation){
		func(p *Preparation) { p.OutputDirectory = filepath.Join(input, "nested") },
		func(p *Preparation) { p.OutputDirectory = base },
		func(p *Preparation) { p.ChangeID = "invalid" },
		func(p *Preparation) { p.Intent = "" },
		func(p *Preparation) { p.ParentDirectory = input },
	} {
		p := valid
		alter(&p)
		if _, err := PrepareRevision(p); err == nil {
			t.Fatal("invalid preparation accepted", p)
		}
	}
	if _, err := os.Stat(filepath.Join(input, "nested")); !os.IsNotExist(err) {
		t.Fatal("nested output mutated source")
	}
}

func TestClientPreparationRejectsReplacedAllocatedDirectory(t *testing.T) {
	base := t.TempDir()
	parent, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	if err = parent.Mkdir("prepared", 0700); err != nil {
		t.Fatal(err)
	}
	allocated, err := parent.Lstat("prepared")
	if err != nil {
		t.Fatal(err)
	}
	if err = parent.Rename("prepared", "retained-original"); err != nil {
		t.Fatal(err)
	}
	if err = parent.Mkdir("prepared", 0700); err != nil {
		t.Fatal(err)
	}
	if root, err := openPreparationRoot(parent, "prepared", allocated); err == nil {
		root.Close()
		t.Fatal("replacement directory adopted")
	}
	for _, name := range []string{"prepared", "retained-original"} {
		entries, err := os.ReadDir(filepath.Join(base, name))
		if err != nil || len(entries) != 0 {
			t.Fatal("replacement/retained directory was written", name, err)
		}
	}
}

func TestClientPreparationRejectsMalformedParentBeforeOutput(t *testing.T) {
	base := t.TempDir()
	input := filepath.Join(base, "source")
	smallProject(t, input)
	first, err := PrepareRevision(Preparation{ChangeID: strings.Repeat("a", 32), Intent: "Initial", SourceDirectory: input, OutputDirectory: filepath.Join(base, "first")})
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(first.OutputDirectory, "revision.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, alter := range map[string]func(*source.Revision){
		"null-reads":     func(r *source.Revision) { r.Dependencies.Reads = nil },
		"null-writes":    func(r *source.Revision) { r.Dependencies.Writes = nil },
		"null-revisions": func(r *source.Revision) { r.Dependencies.Revisions = nil },
		"bad-read":       func(r *source.Revision) { r.Dependencies.Reads[0].Version = "invalid" },
		"duplicate-read": func(r *source.Revision) { r.Dependencies.Reads = append(r.Dependencies.Reads, r.Dependencies.Reads[0]) },
		"bad-causal-id":  func(r *source.Revision) { r.Dependencies.Revisions = []string{"invalid"} },
	} {
		t.Run(name, func(t *testing.T) {
			var previous source.Revision
			if source.DecodeCanonical(body, &previous) != nil {
				t.Fatal("fixture decode")
			}
			alter(&previous)
			bad, _ := source.Canonical(previous)
			path := filepath.Join(base, name+".json")
			if os.WriteFile(path, bad, 0600) != nil {
				t.Fatal("fixture write")
			}
			output := filepath.Join(base, "out-"+name)
			_, err := PrepareRevision(Preparation{ChangeID: strings.Repeat("a", 32), Intent: "Must reject", SourceDirectory: input, OutputDirectory: output, ParentDirectory: input, ParentRevisionFile: path})
			if err == nil {
				t.Fatal("malformed parent adopted")
			}
			if _, err = os.Stat(output); !os.IsNotExist(err) {
				t.Fatal("invalid parent allocated output")
			}
		})
	}
}
