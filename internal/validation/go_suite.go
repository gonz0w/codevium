// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"crypto/ed25519"
	"errors"
	"strings"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/toolchain"
)

const GoTestProfile = "reviewed-go-suite/v1"
const ContractFile = "zz_codevium_contract_test.go"
const ContractTest = "TestCodeviumContract"

// GoSuite pins operator inputs. Image is the local image's content ID without
// its sha256 prefix. Tool.Version identifies the verifier build toolchain.
type GoSuite struct {
	Docker  string `json:"docker"`
	Image   string `json:"image"`
	Package string `json:"package"`
	Test    string `json:"test"`
	Tree    string `json:"tree"`
}

func NewGoSuite(s GoSuite, issuer, scope string, key ed25519.PublicKey) (Manifest, error) {
	for _, pin := range []string{s.Docker, s.Image, s.Test, s.Tree} {
		if !source.ValidID(pin, 64) {
			return Manifest{}, errors.New("missing Go suite digest")
		}
	}
	if !source.ValidPath(s.Package + "/" + ContractFile) {
		return Manifest{}, errors.New("invalid Go package")
	}
	for _, part := range strings.Split(s.Package, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasPrefix(part, "_") || part == "vendor" || part == "testdata" {
			return Manifest{}, errors.New("excluded Go package")
		}
	}
	oracle, err := source.ObjectID("oracle", []string{GoTestProfile, s.Package, ContractFile, ContractTest, s.Test})
	if err != nil {
		return Manifest{}, err
	}
	return Manifest{
		Profile: GoTestProfile, Suite: &s, Schema: "codevium.validation-fixture/v1",
		CapabilityIDs: []string{"go-regression", "offline-container"},
		Issuer:        issuer, Scope: scope, PublicKey: key, Oracle: oracle, Required: []string{ContractTest},
		TargetTrees: []string{s.Tree}, Trees: []string{},
		Environment: []string{"CGO_ENABLED=1", "GOENV=off", "GOMAXPROCS=2", "GOPROXY=off", "GOSUMDB=off", "GOTOOLCHAIN=local", "GOWORK=off"},
		Tool: Tool{Binary: "/usr/local/go/bin/go", Platform: "linux/arm64", Version: toolchain.Current,
			Files: map[string]string{"docker": s.Docker, "image": s.Image}, Packages: []string{s.Package},
			Argv: []string{"test", "-json", "-count=1", "-mod=readonly", "-timeout=45s", "./..."}},
	}, nil
}

type SuiteResult struct {
	Manifest string `json:"manifest"`
	Output   string `json:"output"`
	Tree     string `json:"tree"`
}

func (m Manifest) validSuiteResult(c source.Composition, artifact []byte) bool {
	var r SuiteResult
	return len(c.Members) == 1 && m.AllowsComposition(c.TreeID) && source.DecodeCanonical(artifact, &r) == nil && r.Manifest == m.ID() && r.Tree == c.TreeID && source.ValidID(r.Output, 64)
}
