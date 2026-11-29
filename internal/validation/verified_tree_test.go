// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"reflect"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
)

func TestVerifyTreeBindsCompleteCanonicalSnapshot(t *testing.T) {
	blob := source.ID("blob", []byte("accepted guide"))
	original := source.Tree{{Path: "guide", Kind: "file", Mode: 0644, Blob: &blob}}
	id, err := source.ObjectID("tree", original)
	if err != nil {
		t.Fatal(err)
	}
	p := Predicate{TreeID: id}
	if err := p.VerifyTree(original); err != nil {
		t.Fatal(err)
	}
	changed := source.ID("blob", []byte("edited guide"))
	cases := map[string]source.Tree{
		"bytes":   {{Path: "guide", Kind: "file", Mode: 0644, Blob: &changed}},
		"mode":    {{Path: "guide", Kind: "file", Mode: 0755, Blob: &blob}},
		"path":    {{Path: "renamed", Kind: "file", Mode: 0644, Blob: &blob}},
		"extra":   {original[0], {Path: "x", Kind: "directory", Mode: 0755}},
		"missing": {},
		"nil":     nil,
	}
	for name, tree := range cases {
		t.Run(name, func(t *testing.T) {
			if p.VerifyTree(tree) == nil {
				t.Fatal("changed tree accepted")
			}
		})
	}
	if (Predicate{TreeID: strings.Repeat("a", 64)}).VerifyTree(original) == nil || (Predicate{}).VerifyTree(original) == nil {
		t.Fatal("invalid signed tree binding accepted")
	}
	if !reflect.DeepEqual(original, source.Tree{{Path: "guide", Kind: "file", Mode: 0644, Blob: &blob}}) {
		t.Fatal("verification mutated caller tree")
	}
	empty := source.Tree{}
	emptyID, err := source.ObjectID("tree", empty)
	if err != nil {
		t.Fatal(err)
	}
	if err := (Predicate{TreeID: emptyID}).VerifyTree(empty); err != nil {
		t.Fatal("valid empty tree rejected", err)
	}
}
