// SPDX-License-Identifier: BSD-3-Clause
// Package validation owns the governed trusted fixture and independent oracle.
// It grants no authority to execute arbitrary source or operate real providers.
package validation

import (
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/toolchain"
)

//go:embed fixture/service.txt
var service []byte

//go:embed oracle.go
var oracle []byte

const Class = "independent-trusted-fixture"
const PayloadType = "application/vnd.codevium.validation.v1+json"

var Required = []string{"SESSION-BOUNDARY", "SESSION-EXPIRED-CACHE-HIT", "STATUS-ESCAPED-FACTUAL"}

// Variant contains only predetermined constants; no supplied bytes become code.
func Variant(short, cache, status, repair bool) (source.Tree, map[string][]byte) {
	expiry, ttl := 10, 0
	if short {
		expiry = 5
	}
	if cache {
		ttl = 8
	}
	files := map[string][]byte{
		"go.mod":        []byte("module codevium.fixture\n\ngo 1.27.2\n"),
		"main.go":       slices.Clone(service),
		"expiration.go": fmt.Appendf(nil, "package main\nconst expires = %d\n", expiry),
		"cache.go":      fmt.Appendf(nil, "package main\nconst cacheUntil = %d\nconst checkCacheExpiry = %t\n", ttl, repair),
		"status.go":     fmt.Appendf(nil, "package main\nconst statusEnabled = %t\n", status),
	}
	tree := source.Tree{}
	blobs := map[string][]byte{}
	for path, b := range files {
		id := source.ID("blob", b)
		blobs[id] = b
		tree = append(tree, source.Entry{Blob: &id, Kind: "file", Mode: 0644, Path: path})
	}
	slices.SortFunc(tree, func(a, b source.Entry) int {
		if a.Path < b.Path {
			return -1
		}
		if a.Path > b.Path {
			return 1
		}
		return 0
	})
	return tree, blobs
}
func Allowlist() []string {
	ids := []string{}
	for mask := 0; mask < 16; mask++ {
		tree, _ := Variant(mask&1 != 0, mask&2 != 0, mask&4 != 0, mask&8 != 0)
		id, _ := source.ObjectID("tree", tree)
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}
func Raw(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }

type Tool struct {
	Argv     []string          `json:"argv"`
	Packages []string          `json:"packages,omitempty"`
	Binary   string            `json:"binary"`
	Files    map[string]string `json:"files"`
	Platform string            `json:"platform"`
	Version  string            `json:"version"`
}

func PinTool(binary string) (Tool, error) {
	binary, e := filepath.Abs(binary)
	if e != nil {
		return Tool{}, e
	}
	t := Tool{Argv: []string{"build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", "service", "."}, Binary: binary, Files: map[string]string{}, Platform: runtime.GOOS + "/" + runtime.GOARCH, Version: toolchain.Current}
	root := filepath.Dir(filepath.Dir(binary))
	for _, name := range []string{"bin/go", "pkg/tool/" + runtime.GOOS + "_" + runtime.GOARCH + "/asm", "pkg/tool/" + runtime.GOOS + "_" + runtime.GOARCH + "/compile", "pkg/tool/" + runtime.GOOS + "_" + runtime.GOARCH + "/link", "VERSION"} {
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			return t, err
		}
		t.Files[name] = Raw(b)
	}
	version, err := os.ReadFile(filepath.Join(root, "VERSION"))
	if err != nil || strings.SplitN(string(version), "\n", 2)[0] != t.Version {
		return t, errors.New("pinned compiler required: " + toolchain.Current)
	}
	return t, nil
}
func Environment() []string {
	return []string{"CGO_ENABLED=0", "GOENV=off", "GOMAXPROCS=4", "GOPROXY=off", "GOSUMDB=off", "GOTOOLCHAIN=local", "GOWORK=off"}
}

type Manifest struct {
	Suite         *GoSuite    `json:"go_suite,omitempty"`
	CapabilityIDs []string    `json:"capability_ids"`
	Environment   []string    `json:"environment"`
	Issuer        string      `json:"issuer"`
	Oracle        string      `json:"oracle"`
	Profile       string      `json:"profile,omitempty"`
	PublicKey     []byte      `json:"public_key"`
	Required      []string    `json:"required"`
	Schema        string      `json:"schema"`
	Scope         string      `json:"scope"`
	TargetTrees   []string    `json:"target_trees"`
	Tool          Tool        `json:"tool"`
	Trees         []string    `json:"trees"`
	HTTPChecks    []HTTPCheck `json:"http_checks,omitempty"`
}

func NewManifest(tool Tool, issuer, scope string, key ed25519.PublicKey, caps []string) Manifest {
	targets := []string{}
	for _, repair := range []bool{false, true} {
		tree, _ := Variant(true, true, true, repair)
		id, _ := source.ObjectID("tree", tree)
		targets = append(targets, id)
	}
	slices.Sort(targets)
	return Manifest{CapabilityIDs: caps, Environment: Environment(), Issuer: issuer, Oracle: source.ID("oracle", oracle), PublicKey: key, Required: slices.Clone(Required), Schema: "codevium.validation-fixture/v1", Scope: scope, TargetTrees: targets, Tool: tool, Trees: Allowlist()}
}
func (m Manifest) ID() string { id, _ := source.ObjectID("policy", m); return id }
func (m Manifest) Check() error {
	var expected Manifest
	if m.Profile == GoTestProfile {
		if m.Suite == nil {
			return errors.New("missing Go suite")
		}
		var err error
		expected, err = NewGoSuite(*m.Suite, m.Issuer, m.Scope, m.PublicKey)
		if err != nil {
			return err
		}
	} else if m.Profile == WorkloadProfile {
		expected = NewWorkloadManifest(m.Tool, m.Issuer, m.Scope, m.PublicKey, m.CapabilityIDs)
	} else if m.Profile == GoHTTPProfile {
		var err error
		expected, err = NewGoHTTPManifest(m.Tool, m.Issuer, m.Scope, m.PublicKey, m.CapabilityIDs, m.HTTPChecks)
		if err != nil {
			return err
		}
	} else if m.Profile == FirstServiceProfile {
		expected = NewFirstServiceManifest(m.Tool, m.Issuer, m.Scope, m.PublicKey, m.CapabilityIDs)
	} else {
		expected = NewManifest(m.Tool, m.Issuer, m.Scope, m.PublicKey, m.CapabilityIDs)
	}
	if !reflect.DeepEqual(m, expected) || len(m.PublicKey) != ed25519.PublicKeySize || !source.ValidID(m.Issuer, 32) || !source.ValidID(m.Scope, 32) || len(m.CapabilityIDs) != 2 || !slices.IsSorted(m.CapabilityIDs) || m.CapabilityIDs[0] == m.CapabilityIDs[1] || !filepath.IsAbs(m.Tool.Binary) || (m.Tool.Version != toolchain.Current && !toolchain.Historical(m.Tool.Version)) || !toolPlatform(m) {
		return errors.New("invalid governed fixture manifest")
	}
	return nil
}

func toolPlatform(m Manifest) bool {
	return m.Tool.Platform == runtime.GOOS+"/"+runtime.GOARCH ||
		((m.Profile == GoHTTPProfile || m.Profile == GoTestProfile) && m.Tool.Platform == "linux/arm64")
}

type Predicate struct {
	ArtifactBlob   string   `json:"artifact_blob"`
	ArtifactSHA256 string   `json:"artifact_sha256"`
	BaseRevision   string   `json:"base_revision"`
	CapabilityIDs  []string `json:"capability_ids"`
	Class          string   `json:"class"`
	CompositionID  string   `json:"composition_id"`
	EnvironmentID  string   `json:"environment_id"`
	Expires        int64    `json:"expires"`
	Failures       []string `json:"failures"`
	Issued         int64    `json:"issued"`
	Issuer         string   `json:"issuer"`
	IssuerEpoch    int64    `json:"issuer_epoch"`
	ManifestID     string   `json:"manifest_id"`
	Members        []string `json:"members"`
	OracleID       string   `json:"oracle_id"`
	Passed         bool     `json:"passed"`
	PolicyEpoch    int64    `json:"policy_epoch"`
	PolicyID       string   `json:"policy_id"`
	Purpose        string   `json:"purpose"`
	Required       []string `json:"required"`
	Schema         string   `json:"schema"`
	Scope          string   `json:"scope"`
	ToolID         string   `json:"tool_id"`
	TreeID         string   `json:"tree_id"`
	TrustEpoch     int64    `json:"trust_epoch"`
}
type Envelope struct {
	Payload     []byte `json:"payload"`
	PayloadType string `json:"payload_type"`
	Signature   []byte `json:"signature"`
}

func PAE(kind string, b []byte) []byte {
	return append([]byte("DSSEv1 "+strconv.Itoa(len(kind))+" "+kind+" "+strconv.Itoa(len(b))+" "), b...)
}
func Sign(p Predicate, key ed25519.PrivateKey) (Envelope, error) {
	b, e := source.Canonical(p)
	if e != nil {
		return Envelope{}, e
	}
	return Envelope{b, PayloadType, ed25519.Sign(key, PAE(PayloadType, b))}, nil
}
func (e Envelope) Decode(key ed25519.PublicKey) (Predicate, error) {
	var p Predicate
	if e.PayloadType != PayloadType || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, PAE(e.PayloadType, e.Payload), e.Signature) {
		return p, errors.New("evidence signature rejected")
	}
	if err := source.DecodeCanonical(e.Payload, &p); err != nil {
		return p, err
	}
	return p, nil
}

// Expected constructs every acceptance binding from independently loaded state.
func Expected(m Manifest, c source.Composition, compositionID, artifactBlob, artifactSHA, policy string, epoch, trust, issuerEpoch, now int64) Predicate {
	env, _ := source.ObjectID("environment", m.Environment)
	tool, _ := source.ObjectID("tool", m.Tool)
	return Predicate{ArtifactBlob: artifactBlob, ArtifactSHA256: artifactSHA, BaseRevision: c.BaseRevision, CapabilityIDs: slices.Clone(m.CapabilityIDs), Class: Class, CompositionID: compositionID, EnvironmentID: env, Expires: now + 60, Failures: []string{}, Issued: now, Issuer: m.Issuer, IssuerEpoch: issuerEpoch, ManifestID: m.ID(), Members: slices.Clone(c.Members), OracleID: m.Oracle, Passed: true, PolicyEpoch: epoch, PolicyID: policy, Purpose: "governing-acceptance", Required: slices.Clone(m.Required), Schema: "codevium.validation/v1", Scope: m.Scope, ToolID: tool, TreeID: c.TreeID, TrustEpoch: trust}
}
func Verify(e Envelope, m Manifest, c source.Composition, id string, artifact []byte, policy string, epoch, trust, issuerEpoch, now int64) (Predicate, error) {
	p, err := e.Decode(m.PublicKey)
	if err != nil {
		return p, err
	}
	if m.Profile == GoTestProfile && (m.Check() != nil || !p.Passed || !m.validSuiteResult(c, artifact)) {
		return p, errors.New("invalid Go suite evidence")
	}
	want := Expected(m, c, id, source.ID("blob", artifact), Raw(artifact), policy, epoch, trust, issuerEpoch, p.Issued)
	executionFailure := p.Purpose == "fixture-execution-failed" || p.Purpose == "fixture-cleanup-debt"
	if executionFailure {
		want.Purpose = p.Purpose
		if p.Passed || len(artifact) != 0 || len(p.Failures) != 1 || p.Failures[0] != p.Purpose {
			return p, errors.New("invalid execution failure")
		}
	}
	want.Expires = p.Expires
	want.Passed = p.Passed
	want.Failures = p.Failures
	if !reflect.DeepEqual(p, want) || p.Issued < 0 || p.Issued > now || p.Expires <= now || p.Expires <= p.Issued || p.Expires > p.Issued+60 || !m.AllowsComposition(c.TreeID) || c.ObjectiveID != m.Scope || !slices.IsSorted(p.Failures) || p.Failures == nil || len(p.Failures) > len(m.Required) || p.Passed != (len(p.Failures) == 0) {
		return p, errors.New("evidence bindings rejected")
	}
	if executionFailure {
		return p, nil
	}
	for i, f := range p.Failures {
		if !slices.Contains(m.Required, f) || i > 0 && p.Failures[i-1] == f {
			return p, errors.New("invalid failed requirements")
		}
	}
	return p, nil
}
