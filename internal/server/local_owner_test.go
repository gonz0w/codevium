// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

func TestLocalOwnerIntent(t *testing.T) {
	now := time.Now()
	ca, err := issueLocalCertificate(nil, "root", "", now)
	if err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		reg, _, actor, err := localRegistry(t.TempDir(), "https://127.0.0.1:9443", ca, now, enabled)
		if err != nil {
			t.Fatal(err)
		}
		seed := bytes.Repeat([]byte{17}, ed25519.SeedSize)
		install, err := localWitness(reg, actor, seed)
		if err != nil {
			t.Fatal(err)
		}
		prev := install.Witness
		target := ""
		for _, action := range []string{"create", "grant", "revoke"} {
			name, role := "", "agent-b"
			if action == "create" {
				name, role = "second", ""
			}
			raw, err := ProjectRequest(prev, install.IssuerPublicKey, action, target, name, role, now)
			if !enabled {
				if err == nil || len(reg.Memberships) != 4 {
					t.Fatal("default profile gained authority")
				}
				break
			}
			if err != nil {
				t.Fatal(action, err)
			}
			e, err := verifySecurityEnvelope(prev, install.IssuerPublicKey, 1)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := projectPlan(e, target, raw, now, false)
			if err != nil {
				t.Fatal(err)
			}
			var s securitySnapshot
			if source.DecodeCanonical(plan, &s) != nil {
				t.Fatal("plan")
			}
			result := adminResult{s.OperationID, sha256Hex(plan), s.Epoch, plan, "pending-signature"}
			pending, _ := source.Canonical(result)
			if _, err = SignProjectPlan(prev, make([]byte, 32), target, raw, pending, now); err == nil {
				t.Fatal("wrong seed")
			}
			result.Snapshot = append(bytes.Clone(plan), ' ')
			result.PlannedSnapshotDigest = sha256Hex(result.Snapshot)
			other, _ := source.Canonical(result)
			if _, err = SignProjectPlan(prev, seed, target, raw, other, now); err == nil {
				t.Fatal("changed plan")
			}
			publication, err := SignProjectPlan(prev, seed, target, raw, pending, now.Add(time.Minute))
			if err != nil {
				t.Fatal(action, err)
			}
			var pub struct {
				Witness []byte `json:"witness"`
			}
			if json.Unmarshal(publication, &pub) != nil {
				t.Fatal("publication")
			}
			prev = pub.Witness
			if _, err := verifySecurityEnvelope(prev, install.IssuerPublicKey, s.Epoch); err != nil {
				t.Fatal(err)
			}
			if action == "create" {
				var req adminProjectRequest
				if source.DecodeCanonical(raw, &req) != nil || len(req.Memberships) != 1 || req.Memberships[0].PrincipalID != actor {
					t.Fatal("project not private")
				}
				target = req.ProjectID
			} else {
				var req adminAuthorityRequest
				if source.DecodeCanonical(raw, &req) != nil || len(req.Memberships) != 1 || req.Memberships[0].Revoked != (action == "revoke") {
					t.Fatal("wrong change")
				}
			}
		}
	}
}
