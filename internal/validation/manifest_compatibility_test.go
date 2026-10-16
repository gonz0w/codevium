// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
)

func TestManifestCanonicalCompatibility(t *testing.T) {
	tool := Tool{Argv: []string{"fixed"}, Binary: "/fixed/go", Files: map[string]string{"fixed": "digest"}, Platform: "fixed/platform", Version: "go1.27.2"}
	key := make(ed25519.PublicKey, 32)
	for i := range key {
		key[i] = byte(i)
	}
	caps := []string{"first", "second"}
	manifests := []Manifest{NewManifest(tool, "issuer", "scope", key, caps), NewWorkloadManifest(tool, "issuer", "scope", key, caps)}
	body, e := source.Canonical(manifests)
	if e != nil {
		t.Fatal(e)
	}

	expected, e := os.ReadFile("testdata/manifest-golden.json")
	if e != nil {
		t.Fatal(e)
	}
	// The repository text fixture has one transport newline; canonical JSON has none.
	expected = bytes.TrimSuffix(expected, []byte("\n"))
	if !bytes.Equal(body, expected) {
		t.Fatal("canonical manifest bytes differ from pinned pre-change source")
	}
	var old []Manifest
	if e = json.Unmarshal(expected, &old); e != nil {
		t.Fatal(e)
	}
	if old[0].ID() != manifests[0].ID() || old[1].ID() != manifests[1].ID() {
		t.Fatal("policy identity changed")
	}
}
