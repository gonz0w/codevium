// SPDX-License-Identifier: BSD-3-Clause
package statecontracts

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strconv"
	"testing"
)

func identity(value any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(append([]byte("research/v1\x00"), encoded...))
	return hex.EncodeToString(sum[:])
}

func artifactDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

const evidenceType = "application/vnd.codevium.validation.v1+json"

// DSSE 1.0.2 pre-authentication encoding; this fixture does not implement envelopes.
func pae(payloadType string, body []byte) []byte {
	header := "DSSEv1 " + strconv.Itoa(len(payloadType)) + " " + payloadType + " " + strconv.Itoa(len(body)) + " "
	return append([]byte(header), body...)
}

type sourceChange struct {
	ID             string
	Reads, Writes  map[string]string
	CompleteImpact bool
}

func compositionIdentity(view map[string]string, changes []sourceChange) string {
	set := map[string]bool{}
	for _, change := range changes {
		set[identity(change)] = true
	}
	var members []string
	for revision := range set {
		members = append(members, revision)
	}
	sort.Strings(members)
	return identity(struct {
		Tree    string
		Members []string
	}{identity(view), members})
}

func readVersion(view map[string]string, name string) string {
	content, exists := view[name]
	return identity(struct {
		Present bool
		Content string
	}{exists, content})
}

func compose(base map[string]string, changes []sourceChange) (map[string]string, string, error) {
	view := map[string]string{}
	for name, content := range base {
		view[name] = content
	}
	coverage := "focused"
	written := map[string]bool{}
	for _, change := range changes {
		if !change.CompleteImpact {
			coverage = "full"
		}
		for name, expected := range change.Reads {
			if readVersion(view, name) != expected {
				return nil, coverage, errors.New("stale read dependency")
			}
		}
		for name, content := range change.Writes {
			if name == "governing/oracle" || name == "governing/policy" {
				return nil, coverage, errors.New("candidate cannot replace governing policy")
			}
			if written[name] && view[name] != content && change.Reads[name] != readVersion(view, name) {
				return nil, coverage, errors.New("conflicting writers need an explicit dependency")
			}
			view[name] = content
			written[name] = true
		}
	}
	return view, coverage, nil
}

// Fixed oracle logic is outside the candidate source/test namespace.
func sessionOracle(view map[string]string) []string {
	expires, ttl := 10, 0
	if view["session/expiry"] == "short" {
		expires = 5
	}
	if view["session/cache"] == "eight-seconds" {
		ttl = 8
	}
	var failures []string
	for _, now := range []int{0, 4, 6, 9, 11} {
		actual := now < expires
		if now < ttl && view["session/check-cache-hit"] != "enabled" {
			actual = true
		}
		if actual != (now < expires) {
			failures = append(failures, "SESSION-EXPIRED-CACHE-HIT")
		}
	}
	return failures
}

func TestCompositionFindsBehavioralConflictAndRepairs(t *testing.T) {
	base := map[string]string{"session/expiry": "normal", "session/cache": "disabled"}
	a := sourceChange{ID: "expiry-A", Writes: map[string]string{"session/expiry": "short"}, CompleteImpact: false}
	b := sourceChange{ID: "cache-B", Writes: map[string]string{"session/cache": "eight-seconds", "candidate-tests/result": "pass"}, CompleteImpact: false}
	for _, change := range []sourceChange{a, b} {
		view, _, err := compose(base, []sourceChange{change})
		if err != nil || len(sessionOracle(view)) != 0 {
			t.Fatal("fixture must pass independently", err)
		}
	}
	combined, coverage, err := compose(base, []sourceChange{a, b})
	if err != nil || coverage != "full" || len(sessionOracle(combined)) == 0 {
		t.Fatal("clean source composition escaped independent acceptance", err)
	}
	repairTask := struct {
		Composition string
		Failures    []string
	}{compositionIdentity(combined, []sourceChange{a, b}), sessionOracle(combined)}
	if repairTask.Composition == "" || repairTask.Failures[0] != "SESSION-EXPIRED-CACHE-HIT" {
		t.Fatal("repair context missing")
	}
	repair := sourceChange{ID: "repair-C", Writes: map[string]string{"session/check-cache-hit": "enabled"}}
	fixed, _, err := compose(combined, []sourceChange{repair})
	if err != nil || len(sessionOracle(fixed)) != 0 || compositionIdentity(fixed, []sourceChange{a, b, repair}) == repairTask.Composition {
		t.Fatal("repaired composition did not establish new evidence inputs", err)
	}
}

func TestCompositionIdentityBindsMembersBeyondIdenticalSource(t *testing.T) {
	view := map[string]string{"file": "same source"}
	a, b := sourceChange{ID: "change-A"}, sourceChange{ID: "change-B"}
	if compositionIdentity(view, []sourceChange{a}) == compositionIdentity(view, []sourceChange{b}) {
		t.Fatal("different revision membership confused with identical source content")
	}
	if compositionIdentity(view, []sourceChange{a, b}) != compositionIdentity(view, []sourceChange{b, a}) {
		t.Fatal("independent member enumeration changed composition identity")
	}
}

func TestCompositionRejectsStaleDependenciesAndOracleWrites(t *testing.T) {
	base := map[string]string{"contract": "v1"}
	read := sourceChange{ID: "consumer", Reads: map[string]string{"contract": readVersion(base, "contract")}, CompleteImpact: true}
	base["contract"] = "v2"
	if _, _, err := compose(base, []sourceChange{read}); err == nil {
		t.Fatal("stale assumption reused")
	}
	for _, name := range []string{"governing/oracle", "governing/policy"} {
		if _, _, err := compose(base, []sourceChange{{Writes: map[string]string{name: "always pass"}}}); err == nil {
			t.Fatal("candidate changed its acceptance authority")
		}
	}
}

func TestCompositionPreservesAbsenceAndConflictingWriterAssumptions(t *testing.T) {
	base := map[string]string{"file": "v1"}
	consumer := sourceChange{Reads: map[string]string{"feature": readVersion(base, "feature")}}
	base["feature"] = ""
	if _, _, err := compose(base, []sourceChange{consumer}); err == nil {
		t.Fatal("absent path confused with existing empty file")
	}
	a := sourceChange{Writes: map[string]string{"file": "v2"}}
	b := sourceChange{Writes: map[string]string{"file": "v3"}}
	if _, _, err := compose(base, []sourceChange{a, b}); err == nil {
		t.Fatal("conflicting writers silently selected the last value")
	}
	b.Reads = map[string]string{"file": readVersion(map[string]string{"file": "v2"}, "file")}
	view, _, err := compose(base, []sourceChange{a, b})
	if err != nil || view["file"] != "v3" {
		t.Fatal("explicit dependent update failed", err)
	}
}

func TestSharedFileConflictRequiresExplicitRepair(t *testing.T) {
	const file = "session/config"
	base := map[string]string{file: "expiry=10\ncache=0\n"}
	a := sourceChange{ID: "expiry", Reads: map[string]string{file: readVersion(base, file)}, Writes: map[string]string{file: "expiry=5\ncache=0\n"}}
	b := sourceChange{ID: "cache", Reads: map[string]string{file: readVersion(base, file)}, Writes: map[string]string{file: "expiry=10\ncache=8\n"}}
	if _, _, err := compose(base, []sourceChange{a, b}); err == nil {
		t.Fatal("disjoint edits to one stale whole-file version silently composed")
	}
	predecessor, _, err := compose(base, []sourceChange{a})
	if err != nil {
		t.Fatal(err)
	}
	repair := sourceChange{ID: "cache-repair", Reads: map[string]string{file: readVersion(predecessor, file)}, Writes: map[string]string{file: "expiry=5\ncache=8\n"}}
	view, _, err := compose(base, []sourceChange{a, repair})
	if err != nil || view[file] != "expiry=5\ncache=8\n" {
		t.Fatal("explicit repair lost a member's edit", err)
	}
	if compositionIdentity(view, []sourceChange{a, b}) == compositionIdentity(view, []sourceChange{a, repair}) {
		t.Fatal("repair reused the stale composition identity")
	}
}

type bindings struct {
	Source, Composition, Artifact, Policy, Oracle, Tools, Environment, Capabilities, TrustScope string
}

type evidence struct {
	Schema, Issuer, Kind, Outcome string
	Epoch, Issued, Expires        int
	Inputs                        bindings
	Requirements                  []string
}

type trustedIssuer struct {
	Key     ed25519.PublicKey
	Epoch   int
	Revoked bool
	Kinds   map[string]bool
	Scope   string
}

func syntheticKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("public deterministic research fixture: " + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func signed(ev evidence, key ed25519.PrivateKey) ([]byte, []byte) {
	body, _ := json.Marshal(ev)
	return body, ed25519.Sign(key, pae(evidenceType, body))
}

func verifyEvidence(body, signature []byte, issuers map[string]trustedIssuer, expected bindings, artifact []byte, kind string, requirements []string, now int) error {
	var ev evidence
	if err := json.Unmarshal(body, &ev); err != nil {
		return err
	}
	canonical, _ := json.Marshal(ev)
	if string(canonical) != string(body) {
		return errors.New("noncanonical evidence schema")
	}
	issuer, exists := issuers[ev.Issuer]
	if !exists || issuer.Revoked || ev.Epoch != issuer.Epoch || !ed25519.Verify(issuer.Key, pae(evidenceType, body), signature) {
		return errors.New("untrusted signature or issuer epoch")
	}
	if ev.Schema != "evidence/v1" || ev.Outcome != "pass" || ev.Issued > now || now >= ev.Expires ||
		ev.Kind != kind || !issuer.Kinds[kind] || ev.Inputs != expected || expected.Artifact != artifactDigest(artifact) || issuer.Scope != ev.Inputs.TrustScope {
		return errors.New("incompatible evidence inputs or coverage")
	}
	covered := map[string]bool{}
	for _, requirement := range ev.Requirements {
		covered[requirement] = true
	}
	if len(requirements) == 0 {
		return errors.New("no governing acceptance requirements")
	}
	for _, requirement := range requirements {
		if !covered[requirement] {
			return errors.New("missing required acceptance evidence")
		}
	}
	return nil
}

func evidenceFixture() (evidence, ed25519.PrivateKey, map[string]trustedIssuer, []byte) {
	artifact := []byte("synthetic service binary")
	key := syntheticKey("runner-A")
	ev := evidence{"evidence/v1", "runner-A", "simulator", "pass", 1, 10, 20,
		bindings{"source-A", "composition-A", artifactDigest(artifact), "policy-A", "oracle-A", "go1.27.2", "synthetic-local", "adapter-v1", "scope-A"},
		[]string{"session-expiration", "cleanup"}}
	issuers := map[string]trustedIssuer{"runner-A": {key.Public().(ed25519.PublicKey), 1, false, map[string]bool{"simulator": true}, "scope-A"}}
	return ev, key, issuers, artifact
}

func TestEvidencePreAuthenticationEncodingMatchesReferenceVector(t *testing.T) {
	if string(pae("http://example.com/HelloWorld", []byte("hello world"))) != "DSSEv1 29 http://example.com/HelloWorld 11 hello world" {
		t.Fatal("DSSE framing differs from the protocol reference vector")
	}
	ev, key, issuers, artifact := evidenceFixture()
	body, _ := signed(ev, key)
	signature := ed25519.Sign(key, pae("application/other-purpose", body))
	if verifyEvidence(body, signature, issuers, ev.Inputs, artifact, "simulator", ev.Requirements, 15) == nil {
		t.Fatal("signature reused under another payload purpose")
	}
}

func TestEvidenceRejectsEveryChangedInputBinding(t *testing.T) {
	ev, key, issuers, artifact := evidenceFixture()
	body, signature := signed(ev, key)
	if verifyEvidence(body, signature, issuers, ev.Inputs, artifact, "simulator", ev.Requirements, 15) != nil {
		t.Fatal("valid fixture rejected")
	}
	typeOfBindings := reflect.TypeOf(ev.Inputs)
	for field := 0; field < typeOfBindings.NumField(); field++ {
		t.Run(typeOfBindings.Field(field).Name, func(t *testing.T) {
			changed := ev.Inputs
			reflect.ValueOf(&changed).Elem().Field(field).SetString("changed")
			if verifyEvidence(body, signature, issuers, changed, artifact, "simulator", ev.Requirements, 15) == nil {
				t.Fatal("stale input binding accepted")
			}
		})
	}
}

func TestEvidenceRejectsForgeryRevocationAndSubstitution(t *testing.T) {
	for _, fault := range []string{"forged", "tampered", "revoked", "epoch", "artifact", "expired", "future", "missing-requirement", "schema", "failure", "issuer-scope", "unknown-issuer"} {
		t.Run(fault, func(t *testing.T) {
			ev, key, issuers, artifact := evidenceFixture()
			body, signature := signed(ev, key)
			now := 15
			switch fault {
			case "forged":
				_, signature = signed(ev, syntheticKey("imposter"))
			case "tampered":
				ev.Inputs.Source = "substituted"
				body, _ = json.Marshal(ev)
			case "revoked", "epoch":
				issuer := issuers[ev.Issuer]
				issuer.Revoked = fault == "revoked"
				if fault == "epoch" {
					issuer.Epoch++
				}
				issuers[ev.Issuer] = issuer
			case "artifact":
				artifact = []byte("other artifact")
			case "issuer-scope":
				ev.Inputs.TrustScope = "scope-B"
				body, signature = signed(ev, key)
			case "unknown-issuer":
				ev.Issuer = "unknown-runner"
				body, signature = signed(ev, key)
			case "expired":
				now = 20
			case "future":
				now = 9
			case "missing-requirement":
				ev.Requirements = []string{"cleanup"}
				body, signature = signed(ev, key)
			case "schema", "failure":
				if fault == "schema" {
					ev.Schema = "evidence/future"
				} else {
					ev.Outcome = "fail"
				}
				body, signature = signed(ev, key)
			}
			if verifyEvidence(body, signature, issuers, ev.Inputs, artifact, "simulator", []string{"session-expiration", "cleanup"}, now) == nil {
				t.Fatal("invalid evidence accepted")
			}
		})
	}
}

func TestEvidenceClassesDoNotUpgradeByRelabeling(t *testing.T) {
	ev, key, issuers, artifact := evidenceFixture()
	classes := []string{"candidate-test", "independent-contract", "cross-build", "native", "simulator", "provider"}
	sort.Strings(classes)
	for _, kind := range classes {
		if kind == "simulator" {
			continue
		}
		t.Run(kind, func(t *testing.T) {
			body, signature := signed(ev, key)
			if verifyEvidence(body, signature, issuers, ev.Inputs, artifact, kind, ev.Requirements, 15) == nil {
				t.Fatal("simulator evidence upgraded to another class")
			}
			ev.Kind = kind
			body, signature = signed(ev, key)
			if verifyEvidence(body, signature, issuers, ev.Inputs, artifact, kind, ev.Requirements, 15) == nil {
				t.Fatal("issuer self-authorized a different evidence class")
			}
			ev.Kind = "simulator"
		})
	}
}
