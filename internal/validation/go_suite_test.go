// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
)

func TestGoSuiteEvidence(t *testing.T) {
	key, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pin := strings.Repeat("a", 64)
	s := GoSuite{Docker: pin, Image: pin, Package: "internal/project", Test: pin, Tree: pin}
	newManifest := func(s GoSuite) Manifest {
		m, err := NewGoSuite(s, pin[:32], pin[:32], key)
		if err != nil || m.Check() != nil {
			t.Fatal("invalid manifest", err)
		}
		return m
	}
	m := newManifest(s)
	for _, pkg := range []string{"", "../outside", "testdata", "pkg/_ignore", "/tmp", "pkg//more", "pkg/..."} {
		bad := s
		bad.Package = pkg
		if _, err := NewGoSuite(bad, m.Issuer, m.Scope, key); err == nil {
			t.Fatal(pkg)
		}
	}
	for _, alter := range []func(*Manifest){
		func(m *Manifest) { m.Tool.Argv[0] = "build" },
		func(m *Manifest) { m.Tool.Files["docker"] = "other" },
		func(m *Manifest) { m.Suite.Tree = strings.Repeat("b", 64) },
		func(m *Manifest) { m.Suite.Test = strings.Repeat("b", 64) },
		func(m *Manifest) { m.Suite.Image = strings.Repeat("b", 64) },
		func(m *Manifest) { m.Environment = nil },
		func(m *Manifest) { m.Suite = nil },
	} {
		bad := newManifest(s)
		alter(&bad)
		if bad.Check() == nil {
			t.Fatal("changed contract passed")
		}
	}
	c := source.Composition{Members: []string{pin}, ObjectiveID: m.Scope, TreeID: pin}
	artifact, _ := source.Canonical(SuiteResult{Manifest: m.ID(), Tree: pin, Output: pin})
	verify := func(data []byte, ok bool) {
		t.Helper()
		p := Expected(m, c, pin, source.ID("blob", data), Raw(data), pin, 1, 1, 1, 10)
		env, err := Sign(p, signer)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Verify(env, m, c, pin, data, pin, 1, 1, 1, 11)
		if (err == nil) != ok {
			t.Fatal("unexpected result", err)
		}
	}
	verify(artifact, true)
	verify([]byte("{}"), false)
	c.TreeID = strings.Repeat("b", 64)
	verify(artifact, false)
	c.TreeID = pin
	c.Members = append(c.Members, pin)
	verify(artifact, false)
}
