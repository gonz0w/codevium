// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
	"math"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func authorityFixture(t *testing.T) (securityEnvelope, adminAuthorityRequest, []byte, string, time.Time) {
	t.Helper()
	e, _, _, now := handoffPublicFixture(t)
	// Construct a planning/phase state using public certificates. Its altered
	// parent signature is never asserted valid; real entry verifies current().
	target := e.Snapshot.Registry.Projects[0].ID
	e.Snapshot.Registry.Projects[0].Charter.Actions = append(slices.Clone(e.Snapshot.Registry.Projects[0].Charter.Actions), "project:authority")
	slices.Sort(e.Snapshot.Registry.Projects[0].Charter.Actions)
	standing := *e.Snapshot.Registry.Principals[0].ControllerCharter
	standing.ProjectActions = slices.Clone(e.Snapshot.Registry.Projects[0].Charter.Actions)
	e.Snapshot.Registry.Principals[0].ControllerCharter = &standing
	e.Snapshot.Registry.Memberships[0].Actions = append(slices.Clone(e.Snapshot.Registry.Memberships[0].Actions), "project:authority")
	slices.Sort(e.Snapshot.Registry.Memberships[0].Actions)
	quota := int64(1024)
	r := adminAuthorityRequest{Schema: "codevium.admin.project-authority/v1", RequestID: strings.Repeat("a", 32), ExpectedSecurityEpoch: 1, ExpectedProjectVersion: 1, ExpiresUnix: now.Add(30 * time.Second).Unix(), QuotaBytes: &quota, Memberships: []adminAuthorityMembership{{PrincipalID: e.Snapshot.Registry.Principals[1].PrincipalID, ExpectedMembershipEpoch: 1, ExpectedCredentialEpoch: 1, Actions: []string{}}}}
	raw, _ := source.Canonical(r)
	return e, r, raw, target, now
}
func cloneAuthorityState(t *testing.T, e securityEnvelope, r adminAuthorityRequest) (securityEnvelope, adminAuthorityRequest) {
	t.Helper()
	b, _ := source.Canonical(e)
	var copy securityEnvelope
	if decodeSecurityObject(b, &copy) != nil {
		t.Fatal("clone state")
	}
	b, _ = source.Canonical(r)
	var request adminAuthorityRequest
	if decodeSecurityObject(b, &request) != nil {
		t.Fatal("clone request")
	}
	return copy, request
}
func TestProjectAuthorityPlanning(t *testing.T) {
	e, r, raw, target, now := authorityFixture(t)
	before, _ := source.Canonical(e)
	if _, err := decodeAdminAuthority(raw); err != nil {
		t.Fatal(err)
	}
	s, err := planAdminAuthority(e, r, target, e.Snapshot.ControllerID, raw, now)
	if err != nil {
		t.Fatal(err)
	}
	p := s.Registry.Projects[0]
	if p.AuthorityVersion != 2 || p.PolicyEpoch != 2 || p.QuotaBytes != 1024 || s.Registry.Memberships[1].Epoch != 2 || len(s.Registry.Memberships[1].Actions) != 0 || !reflect.DeepEqual(s.Registry.Memberships[2], e.Snapshot.Registry.Memberships[2]) || s.BodyDigest != adminDigest(e.Snapshot.ControllerID, adminAuthorityRoute(target), raw) {
		t.Fatal("authority patch lost causal or unchanged authority")
	}
	after, _ := source.Canonical(e)
	if !bytes.Equal(before, after) {
		t.Fatal("planning mutated parent")
	}
	for _, which := range []string{"no-op", "same-fields", "stale-version", "stale-security", "expired", "missing-project", "wrong-project-grant", "missing-membership-action", "missing-charter-action", "controller-revoked", "missing-recover", "stale-membership", "stale-credential", "missing-principal", "duplicate", "null-actions", "unknown-actions", "null-memberships", "revived-principal", "expired-principal", "quota-ceiling", "deadline-ceiling", "action-ceiling", "unpatched-narrowing", "version-exhaustion", "policy-exhaustion", "membership-exhaustion"} {
		t.Run(which, func(t *testing.T) {
			current, q := cloneAuthorityState(t, e, r)
			project := target
			switch which {
			case "no-op":
				q.QuotaBytes = nil
				q.Memberships = []adminAuthorityMembership{}
			case "same-fields":
				v := current.Snapshot.Registry.Projects[0].QuotaBytes
				q.QuotaBytes = &v
				q.Memberships = []adminAuthorityMembership{}
			case "stale-version":
				q.ExpectedProjectVersion++
			case "stale-security":
				q.ExpectedSecurityEpoch++
			case "expired":
				q.ExpiresUnix = now.Unix()
			case "missing-project":
				project = strings.Repeat("f", 32)
			case "wrong-project-grant":
				current.Snapshot.Registry.Memberships[0].ProjectID = strings.Repeat("f", 32)
			case "missing-membership-action":
				current.Snapshot.Registry.Memberships[0].Actions = []string{"project:discover"}
			case "missing-charter-action":
				current.Snapshot.Registry.Projects[0].Charter.Actions = []string{"project:discover"}
			case "controller-revoked":
				current.Snapshot.Registry.Principals[0].Revoked = true
			case "missing-recover":
				current.Snapshot.Registry.Principals[0].GlobalActions = []string{}
				current.Snapshot.Registry.Principals[0].ControllerCharter.DelegableGlobalActions = []string{}
			case "stale-membership":
				q.Memberships[0].ExpectedMembershipEpoch++
			case "stale-credential":
				q.Memberships[0].ExpectedCredentialEpoch++
			case "missing-principal":
				q.Memberships[0].PrincipalID = strings.Repeat("f", 32)
			case "duplicate":
				q.Memberships = append(q.Memberships, q.Memberships[0])
			case "null-actions":
				q.Memberships[0].Actions = nil
			case "unknown-actions":
				q.Memberships[0].Actions = []string{"unknown"}
			case "null-memberships":
				q.Memberships = nil
			case "revived-principal":
				current.Snapshot.Registry.Principals[1].Revoked = true
			case "expired-principal":
				current.Snapshot.Registry.Principals[1].NotAfter = now.Unix()
			case "quota-ceiling":
				v := current.Snapshot.Registry.Principals[0].ControllerCharter.MaxProjectQuotaBytes + 1
				q.QuotaBytes = &v
			case "deadline-ceiling":
				g := current.Snapshot.Registry.Projects[0].Charter
				g.Deadline = current.Snapshot.Registry.Principals[0].ControllerCharter.Deadline + 1
				q.Charter = &g
			case "action-ceiling":
				current.Snapshot.Registry.Principals[0].ControllerCharter.ProjectActions = []string{"project:authority"}
				q.Memberships[0].Actions = []string{"content:read"}
			case "unpatched-narrowing":
				g := current.Snapshot.Registry.Projects[0].Charter
				g.Actions = []string{"project:authority"}
				q.Charter = &g
			case "version-exhaustion":
				current.Snapshot.Registry.Projects[0].AuthorityVersion = math.MaxInt64
				q.ExpectedProjectVersion = math.MaxInt64
			case "policy-exhaustion":
				current.Snapshot.Registry.Projects[0].PolicyEpoch = math.MaxInt64
			case "membership-exhaustion":
				current.Snapshot.Registry.Memberships[1].Epoch = math.MaxInt64
				q.Memberships[0].ExpectedMembershipEpoch = math.MaxInt64
			}
			b, _ := source.Canonical(q)
			if _, err := planAdminAuthority(current, q, project, current.Snapshot.ControllerID, b, now); err == nil {
				t.Fatal("invalid authority accepted", which)
			}
		})
	}
}
func TestProjectAuthorityEffectiveEpochsAndRetainedHistory(t *testing.T) {
	e, r, _, target, now := authorityFixture(t)
	for _, which := range []string{"unchanged-patch", "membership-only", "membership-only-policy-exhausted", "unchanged-membership-exhausted", "narrow-with-explicit-patches", "revoke-expired", "new-revoked-tombstone"} {
		t.Run(which, func(t *testing.T) {
			current, q := cloneAuthorityState(t, e, r)
			switch which {
			case "unchanged-patch":
				q.Memberships[0].Actions = slices.Clone(current.Snapshot.Registry.Memberships[1].Actions)
			case "membership-only":
				q.QuotaBytes = nil
			case "membership-only-policy-exhausted":
				q.QuotaBytes = nil
				current.Snapshot.Registry.Projects[0].PolicyEpoch = math.MaxInt64
			case "unchanged-membership-exhausted":
				current.Snapshot.Registry.Memberships[1].Epoch = math.MaxInt64
				q.Memberships[0].ExpectedMembershipEpoch = math.MaxInt64
				q.Memberships[0].Actions = slices.Clone(current.Snapshot.Registry.Memberships[1].Actions)
			case "narrow-with-explicit-patches":
				g := current.Snapshot.Registry.Projects[0].Charter
				g.Actions = []string{"project:authority"}
				q.Charter = &g
				q.Memberships = []adminAuthorityMembership{{PrincipalID: current.Snapshot.ControllerID, ExpectedMembershipEpoch: 1, ExpectedCredentialEpoch: 1, Actions: []string{"project:authority"}}, {PrincipalID: current.Snapshot.Registry.Principals[1].PrincipalID, ExpectedMembershipEpoch: 1, ExpectedCredentialEpoch: 1, Actions: []string{}}, {PrincipalID: current.Snapshot.Registry.Principals[2].PrincipalID, ExpectedMembershipEpoch: 1, ExpectedCredentialEpoch: 1, Revoked: true, Actions: []string{}}}
			case "revoke-expired":
				current.Snapshot.Registry.Principals[1].Revoked = true
				q.Memberships[0].Revoked = true
				q.Memberships[0].Actions = []string{"publish-revision"}
				current.Snapshot.Registry.Principals[0].ControllerCharter.ProjectActions = []string{"project:authority"}
			case "new-revoked-tombstone":
				current.Snapshot.Registry.Memberships = append(slices.Clone(current.Snapshot.Registry.Memberships[:1]), current.Snapshot.Registry.Memberships[2:]...)
				q.Memberships[0].ExpectedMembershipEpoch = 0
				q.Memberships[0].Revoked = true
			}
			b, _ := source.Canonical(q)
			s, err := planAdminAuthority(current, q, target, current.Snapshot.ControllerID, b, now)
			if err != nil {
				t.Fatal(which, err)
			}
			if s.Registry.Projects[0].AuthorityVersion != 2 {
				t.Fatal("project version not incremented once")
			}
			if which == "membership-only" && s.Registry.Projects[0].PolicyEpoch != 1 {
				t.Fatal("membership-only change bumped policy")
			}
			if which == "unchanged-patch" && s.Registry.Memberships[1].Epoch != 1 {
				t.Fatal("unchanged membership bumped epoch")
			}
			if which == "new-revoked-tombstone" {
				found := false
				for _, m := range s.Registry.Memberships {
					if m.PrincipalID == q.Memberships[0].PrincipalID {
						found = m.Epoch == 1 && m.Revoked
					}
				}
				if !found {
					t.Fatal("tombstone identity lost")
				}
			}
		})
	}
}

func TestProjectAuthorityScopedAuthorizationAndConnection(t *testing.T) {
	e, _, _, target, now := authorityFixture(t)
	cert, _ := publicCertificate(e.Snapshot.Registry.Principals[0].CertificatePEM)
	for _, which := range []string{"target", "connection-scoped-only", "other-target", "no-membership", "revoked-membership", "charter-denies", "expired-charter", "standing-expired", "global-cannot-authorize", "missing-recover", "expired-after-wait"} {
		t.Run(which, func(t *testing.T) {
			current, _ := cloneAuthorityState(t, e, adminAuthorityRequest{})
			action := "project:authority"
			project := target
			fresh := now
			switch which {
			case "connection-scoped-only":
				action = "server:recover"
				project = ""
			case "other-target":
				project = strings.Repeat("f", 32)
			case "no-membership":
				current.Snapshot.Registry.Memberships = current.Snapshot.Registry.Memberships[1:]
			case "revoked-membership":
				current.Snapshot.Registry.Memberships[0].Revoked = true
			case "charter-denies":
				current.Snapshot.Registry.Projects[0].Charter.Actions = []string{"project:discover"}
			case "expired-charter":
				current.Snapshot.Registry.Projects[0].Charter.Deadline = now.Unix()
			case "standing-expired":
				current.Snapshot.Registry.Principals[0].ControllerCharter.Deadline = now.Unix()
			case "global-cannot-authorize":
				current.Snapshot.Registry.Principals[0].GlobalActions = []string{"server:projects:create", "server:recover"}
				current.Snapshot.Registry.Memberships[0].Actions = []string{"project:discover"}
			case "missing-recover":
				current.Snapshot.Registry.Principals[0].GlobalActions = []string{}
				current.Snapshot.Registry.Principals[0].ControllerCharter.DelegableGlobalActions = []string{}
			case "expired-after-wait":
				fresh = cert.NotAfter
			}
			st := adminState{current: current, action: action, target: project}
			tx := &handoffTx{t: t, steps: []revisionSQL{{kind: "row", fragment: "clock_timestamp()", values: []any{fresh}}}}
			err := (&Admin{}).authorize(context.Background(), tx, &st, []*x509.Certificate{cert})
			allowed := which == "target" || which == "connection-scoped-only"
			if (err == nil) != allowed {
				t.Fatal(which, err)
			}
		})
	}
}
func TestProjectAuthorityCurrentUsageAndStrictBody(t *testing.T) {
	e, r, raw, target, _ := authorityFixture(t)
	op := adminMutation{authority: &r, target: target}
	for _, tc := range []struct {
		name                  string
		limit, used, reserved int64
		allowed               bool
	}{
		{"fits", e.Snapshot.Registry.Projects[0].QuotaBytes, 600, 424, true}, {"spent", e.Snapshot.Registry.Projects[0].QuotaBytes, 1025, 0, false}, {"reserved", e.Snapshot.Registry.Projects[0].QuotaBytes, 600, 425, false}, {"overflow", e.Snapshot.Registry.Projects[0].QuotaBytes, math.MaxInt64, 1, false}, {"wrong-current-limit", 1024, 1, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := &handoffTx{t: t, steps: []revisionSQL{{kind: "row", fragment: "FROM codevium.project_usage WHERE project_id=$1 FOR UPDATE", values: []any{tc.limit, tc.used, tc.reserved}, check: func(args []any) {
				if args[0] != target {
					t.Fatal("usage target changed")
				}
			}}}}
			err := op.checkUsage(context.Background(), tx, e)
			if (err == nil) != tc.allowed {
				t.Fatal(tc.name, err)
			}
		})
	}
	for _, bad := range [][]byte{append(bytes.Clone(raw), '\n'), bytes.Replace(raw, []byte(`"charter":null,`), nil, 1), bytes.Replace(raw, []byte(`"memberships":[`), []byte(`"memberships":null,"unexpected":[`), 1), bytes.Replace(raw, []byte(`"quota_bytes":1024`), []byte(`"quota_bytes":0`), 1), bytes.Replace(raw, []byte(`"schema":`), []byte(`"project_id":"`+target+`","schema":`), 1)} {
		if _, err := decodeAdminAuthority(bad); err == nil {
			t.Fatal("alternate authority body accepted")
		}
	}
	for _, route := range []string{adminAuthorityRoute(target), adminAuthorityRoute(strings.Repeat("f", 32)), adminAuthorityRoute("bad"), adminAuthorityRoute(target) + "/", projectAdminRoute + "/" + target + "/../authority"} {
		project, ok := authorityProject(route)
		want := route == adminAuthorityRoute(target) || route == adminAuthorityRoute(strings.Repeat("f", 32))
		if ok != want || ok && !source.ValidID(project, 32) {
			t.Fatal("authority route widened", route)
		}
	}
}

func TestProjectAuthorityPendingReplayAndUnknownCommit(t *testing.T) {
	e, r, raw, target, now := authorityFixture(t)
	parent, _ := source.Canonical(e)
	planned, err := planAdminAuthority(e, r, target, e.Snapshot.ControllerID, raw, now)
	if err != nil {
		t.Fatal(err)
	}
	plan, _ := source.Canonical(planned)
	cert, _ := publicCertificate(e.Snapshot.Registry.Principals[0].CertificatePEM)
	digest := adminDigest(e.Snapshot.ControllerID, adminAuthorityRoute(target), raw)
	for _, which := range []string{"stage", "stage-commit-unknown", "stage-expired-after-wait", "pending-expired-request", "pending-unknown", "pending-expired-authority", "pending-spent-quota", "completed-replay", "completed-unknown", "wrong-route", "changed-body", "other-pending", "invalid-signature"} {
		t.Run(which, func(t *testing.T) {
			st := adminState{current: e, previous: parent, actor: e.Snapshot.ControllerID, now: now, mode: "active"}
			tx := &handoffTx{t: t}
			a := &Admin{config: AdminConfig{WitnessDirectory: t.TempDir(), IssuerPublicKey: make([]byte, 32), MinimumEpoch: 1}}
			route := adminAuthorityRoute(target)
			storedDigest := digest
			state := "pending"
			var response []byte
			var status *int
			if strings.HasPrefix(which, "completed") {
				state = "complete"
				st.current.Snapshot = planned
				response = adminOutcome(adminMutation{authority: &r}.identity(), plan, "complete")
				v := 200
				status = &v
			}
			if which == "wrong-route" {
				route = adminAuthorityRoute(strings.Repeat("f", 32))
			}
			if which == "changed-body" {
				storedDigest = strings.Repeat("b", 64)
			}
			operation := revisionSQL{kind: "row", fragment: "FROM codevium.security_operations", values: []any{st.actor, "POST", route, storedDigest, raw, r.ExpectedSecurityEpoch, plan, state, response, status}}
			usage := func(used int64) revisionSQL {
				return revisionSQL{kind: "row", fragment: "FROM codevium.project_usage", values: []any{e.Snapshot.Registry.Projects[0].QuotaBytes, used, int64(0)}}
			}
			if strings.HasPrefix(which, "stage") {
				operation.err = pgx.ErrNoRows
				tx.steps = append(tx.steps, operation, usage(100), revisionSQL{kind: "exec", fragment: "INSERT INTO codevium.security_operations", affected: 1, check: func(args []any) {
					if args[2] != adminAuthorityRoute(target) || !bytes.Equal(args[6].([]byte), plan) {
						t.Fatal("lost exact authority identity")
					}
				}}, revisionSQL{kind: "exec", fragment: "UPDATE codevium.server_meta SET mode='recovering'", affected: 1})
				fresh := now
				if which == "stage-expired-after-wait" {
					fresh = time.Unix(r.ExpiresUnix, 0)
				}
				tx.steps = append(tx.steps, revisionSQL{kind: "row", fragment: "clock_timestamp()", values: []any{fresh}})
			} else {
				tx.steps = append(tx.steps, operation)
				if strings.HasPrefix(which, "pending") || which == "invalid-signature" {
					st.mode = "recovering"
					st.pending = &r.RequestID
					st.now = now.Add(31 * time.Second)
					spent := int64(100)
					if which == "pending-spent-quota" {
						spent = 1025
					}
					tx.steps = append(tx.steps, usage(spent))
					if which == "pending-expired-request" || which == "pending-unknown" || which == "pending-expired-authority" {
						fresh := st.now
						if which == "pending-expired-authority" {
							fresh = cert.NotAfter
						}
						tx.steps = append(tx.steps, revisionSQL{kind: "row", fragment: "clock_timestamp()", values: []any{fresh}})
						if which == "pending-expired-request" || which == "pending-unknown" {
							tx.steps = append(tx.steps, usage(100))
						}
					}
				}
				if strings.HasPrefix(which, "completed") {
					tx.steps = append(tx.steps, revisionSQL{kind: "row", fragment: "clock_timestamp()", values: []any{now}})
				}
				if which == "other-pending" {
					st.mode = "recovering"
					other := strings.Repeat("b", 32)
					st.pending = &other
				}
			}
			if which == "invalid-signature" {
				if err := os.Chmod(a.config.WitnessDirectory, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(a.config.WitnessDirectory, "epoch-2.json"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if which == "stage-commit-unknown" || which == "completed-unknown" || which == "pending-unknown" {
				tx.commitErr = errors.New("lost COMMIT")
			}
			body, code, err := a.mutationAuthorized(context.Background(), tx, []*x509.Certificate{cert}, adminMutation{authority: &r, target: target}, raw, st)
			good := which == "stage" || which == "pending-expired-request" || which == "completed-replay"
			if good {
				want := 202
				if which == "completed-replay" {
					want = 200
				}
				if err != nil || code != want || tx.commits != 1 {
					t.Fatal(which, err, code, tx.commits)
				}
				var result adminResult
				if json.Unmarshal(body, &result) != nil || result.OperationID != r.RequestID {
					t.Fatal("lost original receipt")
				}
			} else if err == nil || body != nil {
				t.Fatal("failed/unknown authority acknowledged", which)
			}
			if len(tx.steps) != 0 {
				t.Fatal("unused SQL", which, len(tx.steps))
			}
		})
	}
}

func TestProjectAuthorityAtomicSQLProjectionAndConditions(t *testing.T) {
	e, r, raw, target, now := authorityFixture(t)
	// Charter+quota+membership in one signed successor, without narrowing away
	// unmentioned grants. Reusing a previously retained identical policy is safe.
	g := e.Snapshot.Registry.Projects[0].Charter
	g.Budget--
	r.Charter = &g
	raw, _ = source.Canonical(r)
	snapshot, err := planAdminAuthority(e, r, target, e.Snapshot.ControllerID, raw, now)
	if err != nil {
		t.Fatal(err)
	}
	plan, _ := source.Canonical(snapshot)
	parent, _ := source.Canonical(e)
	next := securityEnvelope{Schema: e.Schema, Signature: e.Signature, Snapshot: snapshot}
	nextBytes, _ := source.Canonical(next)
	projected, _ := expectedAdminProjection(next)
	projection, _ := source.Canonical(projected)
	cert, _ := publicCertificate(e.Snapshot.Registry.Principals[0].CertificatePEM)
	charterBytes, _ := source.Canonical(g)
	for _, which := range []string{"complete", "quota-spent", "quota-condition", "authority-condition", "membership-condition", "key-condition", "projection-corrupt", "post-wait-expired", "anchor-condition", "meta-condition", "receipt-condition", "commit-unknown", "policy-reused", "policy-conflict"} {
		t.Run(which, func(t *testing.T) {
			st := adminState{current: e, previous: parent, actor: e.Snapshot.ControllerID, now: now, nonce: strings.Repeat("b", 32), incarnation: strings.Repeat("c", 64)}
			tx := &handoffTx{t: t}
			used := int64(100)
			if which == "quota-spent" {
				used = 1025
			}
			tx.steps = append(tx.steps, revisionSQL{kind: "row", fragment: "FROM codevium.project_usage", values: []any{e.Snapshot.Registry.Projects[0].QuotaBytes, used, int64(0)}})
			if which != "quota-spent" {
				tx.steps = append(tx.steps, revisionSQL{kind: "exec", fragment: "INSERT INTO codevium.authority_snapshots", affected: 1}, revisionSQL{kind: "exec", fragment: "INSERT INTO codevium.policies", affected: 1})
				if strings.HasPrefix(which, "policy-") {
					tx.steps[len(tx.steps)-1].affected = 0
					retained := charterBytes
					if which == "policy-conflict" {
						retained = []byte("wrong")
					}
					tx.steps = append(tx.steps, revisionSQL{kind: "row", fragment: "SELECT body FROM codevium.policies", values: []any{retained}})
				}
				if which != "policy-conflict" {
					for i, fragment := range []string{"UPDATE codevium.project_usage SET limit_bytes", "UPDATE codevium.project_authority SET version", "UPDATE codevium.memberships m SET epoch", "UPDATE codevium.project_keys k SET"} {
						step := revisionSQL{kind: "exec", fragment: fragment, affected: 1}
						switch i {
						case 0:
							step.check = func(args []any) {
								if args[0] != int64(1024) || args[1] != target || args[2] != e.Snapshot.Registry.Projects[0].QuotaBytes {
									t.Fatal("quota lost expectedlimit/target")
								}
							}
						case 1:
							step.check = func(args []any) {
								if args[0] != int64(2) || args[1] != int64(2) || args[3] != target || args[4] != int64(1) || args[5] != int64(1) {
									t.Fatal("authority lost version/policy fences")
								}
							}
						case 2:
							step.check = func(args []any) {
								if args[0] != int64(2) || args[3] != target || args[5] != int64(1) || args[6] != int64(1) {
									t.Fatal("membership lost epoch fences")
								}
							}
						case 3:
							step.check = func(args []any) {
								if args[1] != target || args[3] != int64(1) {
									t.Fatal("key lost epoch/target fences")
								}
							}
						}
						if which == "quota-condition" && i == 0 || which == "authority-condition" && i == 1 || which == "membership-condition" && i == 2 || which == "key-condition" && i == 3 {
							step.affected = 0
						}
						tx.steps = append(tx.steps, step)
						if step.affected == 0 {
							break
						}
					}
					if !strings.HasSuffix(which, "-condition") || which == "anchor-condition" || which == "meta-condition" || which == "receipt-condition" {
						projectedBytes := projection
						if which == "projection-corrupt" {
							projectedBytes = []byte(`{}`)
						}
						tx.steps = append(tx.steps, revisionSQL{kind: "row", fragment: "jsonb_build_object", values: []any{projectedBytes}})
						if which != "projection-corrupt" {
							fresh := now
							if which == "post-wait-expired" {
								fresh = cert.NotAfter
							}
							tx.steps = append(tx.steps, revisionSQL{kind: "row", fragment: "clock_timestamp()", values: []any{fresh}})
							if which != "post-wait-expired" {
								for i, fragment := range []string{"UPDATE codevium_anchor.runtime", "UPDATE codevium.server_meta", "UPDATE codevium.security_operations"} {
									step := revisionSQL{kind: "exec", fragment: fragment, affected: 1}
									if which == "anchor-condition" && i == 0 || which == "meta-condition" && i == 1 || which == "receipt-condition" && i == 2 {
										step.affected = 0
									}
									tx.steps = append(tx.steps, step)
									if step.affected == 0 {
										break
									}
								}
							}
						}
					}
				}
			}
			if which == "commit-unknown" {
				tx.commitErr = errors.New("lost COMMIT acknowledgement")
			}
			body, code, err := (&Admin{}).activateMutation(context.Background(), tx, &st, []*x509.Certificate{cert}, adminMutation{authority: &r, target: target}, raw, next, nextBytes, plan)
			good := which == "complete" || which == "policy-reused"
			if good {
				if err != nil || code != 200 || tx.commits != 1 {
					t.Fatal(which, err, code, tx.commits)
				}
			} else if err == nil || body != nil {
				t.Fatal("partial/unknown authority acknowledged", which)
			}
			if len(tx.steps) != 0 {
				t.Fatal("unused SQL", which, len(tx.steps))
			}
			if !good && which != "commit-unknown" && tx.commits != 0 {
				t.Fatal("failed condition committed")
			}
			for _, sql := range tx.seen {
				for _, forbidden := range []string{"DELETE ", "UPDATE codevium.policies", "used_bytes=", "reserved_bytes=", "project_queue", "queue_slots", "tasks", "worker_allocations", "SET resource_incarnation"} {
					if strings.Contains(sql, forbidden) {
						t.Fatal("authority rewrote immutable/operational state", sql)
					}
				}
			}
		})
	}
}

func TestProjectAuthoritySignedEntryAndHTTPRejections(t *testing.T) {
	e, raw, pub, now := handoffPublicFixture(t)
	_, request, _, target, _ := authorityFixture(t)
	body, _ := source.Canonical(request)
	projection, _ := expectedAdminProjection(e)
	projected, _ := source.Canonical(projection)
	cert, _ := publicCertificate(e.Snapshot.Registry.Principals[0].CertificatePEM)
	nonce := strings.Repeat("b", 32)
	tx := &handoffTx{t: t, steps: []revisionSQL{
		{kind: "row", fragment: "current_user='codevium_admin_login'", values: []any{true}},
		{kind: "exec", fragment: "SET LOCAL ROLE codevium_admin"},
		{kind: "row", fragment: "codevium_anchor.runtime WHERE singleton FOR UPDATE", values: []any{nonce, int64(1), sha256Hex(raw), true}},
		{kind: "row", fragment: "codevium.server_meta WHERE singleton FOR UPDATE", values: []any{2, nonce, int64(1), sha256Hex(raw), "active", (*string)(nil), strings.Repeat("c", 64), now}},
		{kind: "row", fragment: "FROM codevium.authority_snapshots", values: []any{raw}},
		{kind: "row", fragment: "jsonb_build_object", values: []any{projected}},
		{kind: "row", fragment: "clock_timestamp()", values: []any{now}},
	}}
	a := &Admin{nonce: nonce, config: AdminConfig{IssuerPublicKey: pub, MinimumEpoch: 1}, slots: make(chan struct{}, 2)}
	result, _, err := a.mutation(context.Background(), tx, []*x509.Certificate{cert}, adminMutation{authority: &request, target: target}, body)
	if err == nil || result != nil || tx.commits != 0 || tx.rollbacks != 1 || len(tx.steps) != 0 {
		t.Fatal("signed unscoped controller reached authority persistence", err)
	}
	for _, which := range []string{"invalid-body", "invalid-target", "query", "public-route", "raw-path", "chunked"} {
		t.Run(which, func(t *testing.T) {
			req := httptest.NewRequest("POST", adminAuthorityRoute(target), strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{{}}}
			want := 400
			switch which {
			case "invalid-target":
				req.URL.Path = adminAuthorityRoute("bad")
				want = 404
			case "query":
				req.URL.ForceQuery = true
				want = 404
			case "public-route":
				req.URL.Path = "/v1/projects/" + target + "/authority"
				want = 404
			case "raw-path":
				req.URL.RawPath = req.URL.Path
				want = 404
			case "chunked":
				req.ContentLength = -1
				req.TransferEncoding = []string{"chunked"}
			}
			response := httptest.NewRecorder()
			a.ServeHTTP(response, req)
			if response.Code != want {
				t.Fatal(which, response.Code, response.Body.String())
			}
		})
	}
}

func TestProjectAuthorityMembershipInsertAndUnchangedSQL(t *testing.T) {
	e, r, _, target, now := authorityFixture(t)
	for _, which := range []string{"unchanged", "new-grant", "new-tombstone"} {
		t.Run(which, func(t *testing.T) {
			current, q := cloneAuthorityState(t, e, r)
			if which == "unchanged" {
				q.Memberships[0].Actions = slices.Clone(current.Snapshot.Registry.Memberships[1].Actions)
			} else {
				current.Snapshot.Registry.Memberships = append(slices.Clone(current.Snapshot.Registry.Memberships[:1]), current.Snapshot.Registry.Memberships[2:]...)
				q.Memberships[0].ExpectedMembershipEpoch = 0
				q.Memberships[0].Revoked = which == "new-tombstone"
			}
			raw, _ := source.Canonical(q)
			next, err := planAdminAuthority(current, q, target, current.Snapshot.ControllerID, raw, now)
			if err != nil {
				t.Fatal(err)
			}
			tx := &handoffTx{t: t, steps: []revisionSQL{{kind: "exec", fragment: "UPDATE codevium.project_usage SET limit_bytes", affected: 1}, {kind: "exec", fragment: "UPDATE codevium.project_authority SET version", affected: 1}}}
			if which != "unchanged" {
				tx.steps = append(tx.steps, revisionSQL{kind: "exec", fragment: "INSERT INTO codevium.memberships", affected: 1, check: func(args []any) {
					if args[0] != target || args[1] != (which == "new-tombstone") || args[3] != q.Memberships[0].PrincipalID || args[4] != int64(1) {
						t.Fatal("new membership lost original identity/epoch/revocation")
					}
				}}, revisionSQL{kind: "exec", fragment: "INSERT INTO codevium.project_keys", affected: 1, check: func(args []any) {
					if args[0] != target || args[1] != (which == "new-tombstone") || args[3] != int64(1) {
						t.Fatal("new key projection lost revocation/credential epoch")
					}
				}})
			}
			if err := applyAdminAuthority(context.Background(), tx, q, target, current, securityEnvelope{Snapshot: next}); err != nil || len(tx.steps) != 0 {
				t.Fatal("authority membership installation mismatch", which, err)
			}
		})
	}
}
