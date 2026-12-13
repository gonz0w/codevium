// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
)

func TestGeneralGoManifestOwnsMutableInputs(t *testing.T) {
	for _, input := range []string{"tool arguments", "tool files", "public key", "capabilities", "HTTP checks"} {
		t.Run(input, func(t *testing.T) {
			tool := Tool{
				Argv:     []string{"build", "."},
				Binary:   "/go/bin/go",
				Files:    map[string]string{"go": strings.Repeat("a", 64)},
				Platform: "linux/arm64",
				Version:  "go1.27.2",
			}
			key := make(ed25519.PublicKey, ed25519.PublicKeySize)
			caps := []string{"http-oracle", "local-vm"}
			checks := []HTTPCheck{
				{ID: "WARMUP", Method: "GET", Path: "/warmup", Status: 200, Body: "ready\n"},
				{ID: "CHECK", Method: "GET", Path: "/check", Status: 200, Body: "healthy\n"},
			}
			manifest, err := NewGoHTTPManifest(tool, strings.Repeat("1", 32), strings.Repeat("2", 32), key, caps, checks)
			if err != nil || manifest.Check() != nil || manifest.HTTPChecks[0].ID != "WARMUP" {
				t.Fatal("invalid initial manifest or changed check order", err)
			}
			before, err := source.Canonical(manifest)
			if err != nil {
				t.Fatal(err)
			}
			switch input {
			case "tool arguments":
				tool.Argv[0] = "test"
			case "tool files":
				tool.Files["go"] = strings.Repeat("b", 64)
				tool.Files["new"] = strings.Repeat("c", 64)
			case "public key":
				key[0] = 1
			case "capabilities":
				caps[0] = "different"
			case "HTTP checks":
				checks[0].Body = "changed\n"
			}
			after, err := source.Canonical(manifest)
			if err != nil || !bytes.Equal(before, after) || manifest.Check() != nil {
				t.Fatalf("caller changed the governing manifest through %s", input)
			}
		})
	}
}

func TestGeneralGoManifestBindsChecksAndRejectsImplicitExecution(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	bin, e := filepath.Abs("../../.tools/go/bin/go")
	if e != nil {
		t.Fatal(e)
	}
	tool, e := PinTool(bin)
	if e != nil {
		t.Fatal(e)
	}
	objective := strings.Repeat("1", 32)
	p := []HTTPCheck{{Body: "2\n", ID: "BULK", Method: "GET", Path: "/quota?tier=bulk", Status: 200}}
	m, e := NewGoHTTPManifest(tool, strings.Repeat("2", 32), objective, pub, []string{"a", "b"}, p)
	tree := strings.Repeat("3", 64)
	if e != nil || m.Check() != nil || len(m.Trees) != 0 || len(m.TargetTrees) != 0 || !m.AllowsComposition(tree) {
		t.Fatal("manifest needs no preset trees", e)
	}
	for _, path := range []string{"https://elsewhere.test/", "//elsewhere.test/", "/bad#fragment"} {
		changed := p[0]
		changed.Path = path
		if _, e = NewGoHTTPManifest(tool, m.Issuer, objective, pub, m.CapabilityIDs, []HTTPCheck{changed}); e == nil {
			t.Fatal("unsafe oracle target accepted", path)
		}
	}
	artifact := []byte("bound artifact")
	c := source.Composition{BaseRevision: strings.Repeat("4", 64), Members: []string{strings.Repeat("5", 64)}, ObjectiveID: objective, TreeID: tree}
	id, _ := source.ObjectID("composition", c)
	proof := Expected(m, c, id, source.ID("blob", artifact), Raw(artifact), strings.Repeat("6", 64), 1, 1, 1, 100)
	env, e := Sign(proof, key)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Verify(env, m, c, id, artifact, proof.PolicyID, 1, 1, 1, 101); e != nil {
		t.Fatal(e)
	}
	c.TreeID = strings.Repeat("7", 64)
	if _, e = Verify(env, m, c, id, artifact, proof.PolicyID, 1, 1, 1, 101); e == nil {
		t.Fatal("proof accepted a different composed tree")
	}
	if _, _, e = Run(context.Background(), m, nil, nil, "", ""); e == nil || !strings.Contains(e.Error(), "external verifier") {
		t.Fatal("ordinary runner acquired dynamic execution authority", e)
	}
	if _, _, e = RunReviewedGoHTTP(context.Background(), m, tree, nil, nil, "", ""); e == nil || !strings.Contains(e.Error(), "reviewed Go/HTTP tree") {
		t.Fatal("review pin wasn't enforced", e)
	}
}

func TestGoHTTPCompilerHistory(t *testing.T) {
	tool := Tool{Argv: []string{"build", "-mod=vendor", "."}, Binary: "/go/bin/go", Version: "go1.27.2", Platform: "linux/arm64"}
	const issuer = "12222222222222222222222222222222"
	const scope = "22222222222222222222222222222222"
	key := make(ed25519.PublicKey, ed25519.PublicKeySize)
	checks := []HTTPCheck{{ID: "HEALTH", Method: "GET", Path: "/health", Status: 200}}
	caps := []string{"http-oracle", "local-vm"}
	seen := make(map[string]bool)
	for _, v := range []string{"go1.27.2", "go1.27.4", "go1.27.5"} {
		tool.Version = v
		m, err := NewGoHTTPManifest(tool, issuer, scope, key, caps, checks)
		if err != nil || m.Check() != nil || seen[m.ID()] || m.Tool.Version != v {
			t.Fatalf("manifest lost compiler identity for %s", v)
		}
		seen[m.ID()] = true
	}
	tool.Version = "go1.27.3"
	if m, err := NewGoHTTPManifest(tool, issuer, scope, key, caps, checks); err == nil && m.Check() == nil {
		t.Fatal("unrecognized compiler passed manifest verification")
	}
}

func TestGoHTTPManifestBindsOfflineBuildMode(t *testing.T) {
	tool := Tool{Argv: []string{"build", "-mod=vendor", "."}, Binary: "/go/bin/go", Version: "go1.27.2", Platform: "linux/arm64"}
	const issuer = "12222222222222222222222222222222"
	const scope = "22222222222222222222222222222222"
	key := make(ed25519.PublicKey, ed25519.PublicKeySize)
	checks := []HTTPCheck{{ID: "HEALTH", Method: "GET", Path: "/health", Status: 200}}
	caps := []string{"http-oracle", "local-vm"}
	ordinary, err := NewGoHTTPManifest(tool, issuer, scope, key, caps, checks)
	if err != nil || ordinary.Check() != nil || !slices.Contains(ordinary.Environment, "GOPROXY=off") {
		t.Fatal("ordinary manifest changed", err)
	}
	tool.Packages = []string{"./cmd/codevium-client"}
	packaged, err := NewGoHTTPManifest(tool, issuer, scope, key, caps, checks)
	if err != nil || packaged.Check() != nil || !slices.Contains(packaged.Environment, "GOPROXY=file:///module-proxy") ||
		!slices.Contains(packaged.Tool.Argv, "-mod=readonly") || !slices.Contains(tool.Argv, "-mod=vendor") || ordinary.ID() == packaged.ID() {
		t.Fatal("signed manifest differs from effective offline build settings", err)
	}
	packaged.Environment = ordinary.Environment
	if packaged.Check() == nil {
		t.Fatal("manifest with incorrect signed proxy environment accepted")
	}
}

func TestGoHTTPManifestRejectsUnattainableBodies(t *testing.T) {
	tool := Tool{Argv: []string{"build", "."}, Binary: "/go/bin/go", Platform: "linux/arm64", Version: "go1.27.2"}
	key := make(ed25519.PublicKey, ed25519.PublicKeySize)
	issuer, scope := strings.Repeat("1", 32), strings.Repeat("2", 32)
	caps := []string{"http-oracle", "local-vm"}
	for _, response := range []struct {
		name   string
		method string
		status int
	}{
		{"HEAD", http.MethodHead, http.StatusOK},
		{"no-content", http.MethodGet, http.StatusNoContent},
		{"not-modified", http.MethodGet, http.StatusNotModified},
	} {
		t.Run(response.name, func(t *testing.T) {
			check := HTTPCheck{ID: "BODYLESS", Method: response.method, Path: "/check", Status: response.status}
			valid, err := NewGoHTTPManifest(tool, issuer, scope, key, caps, []HTTPCheck{check})
			if err != nil || valid.Check() != nil {
				t.Fatal("empty body expectation rejected", err)
			}
			check.Body = "unattainable"
			if _, err := NewGoHTTPManifest(tool, issuer, scope, key, caps, []HTTPCheck{check}); err == nil {
				t.Fatal("nonempty body expectation accepted for bodyless response")
			}
		})
	}
	checks := []HTTPCheck{
		{ID: "WARMUP", Method: http.MethodGet, Path: "/warmup", Status: http.StatusOK, Body: "ready\n"},
		{ID: "CHECK", Method: http.MethodPost, Path: "/check", Status: http.StatusCreated, Body: "created\n"},
	}
	manifest, err := NewGoHTTPManifest(tool, issuer, scope, key, caps, checks)
	if err != nil || manifest.Check() != nil || !slices.Equal(manifest.HTTPChecks, checks) {
		t.Fatal("ordinary exact-body checks changed", err)
	}
	oracle, err := source.ObjectID("go-http-oracle/v1", checks)
	if err != nil || manifest.Oracle != oracle {
		t.Fatal("ordinary check identity changed", err)
	}
}
