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
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func projectAdminFixture(t *testing.T) (securityEnvelope, adminProjectRequest, []byte, time.Time) {
	t.Helper()
	e, _, _, now := handoffPublicFixture(t)
	// Construct an already-authorized planning state; the static parent signature
	// is not asserted valid after this change. Real HTTP always verifies current().
	e.Snapshot.Registry.Principals[0].GlobalActions = []string{"server:projects:create", "server:recover"}
	standing := *e.Snapshot.Registry.Principals[0].ControllerCharter
	standing.MaxTotalProjects = 32
	e.Snapshot.Registry.Principals[0].ControllerCharter = &standing
	r := adminProjectRequest{Schema: "codevium.admin.project-create/v1", RequestID: strings.Repeat("a", 32), ProjectID: strings.Repeat("e", 32), Name: "new project", SourceProfile: source.ServerSourceProfile, ExpectedSecurityEpoch: 1, ExpiresUnix: now.Add(30 * time.Second).Unix(), QuotaBytes: 1, Charter: charter{Actions: []string{"project:discover"}, Budget: 0, Deadline: now.Add(time.Minute).Unix(), Paths: []string{}}, Memberships: []adminProjectMembership{{PrincipalID: e.Snapshot.Registry.Principals[1].PrincipalID, ExpectedCredentialEpoch: 1, Actions: []string{"project:discover"}}}}
	raw, _ := source.Canonical(r)
	return e, r, raw, now
}

func TestProjectAdminPlanAndBounds(t *testing.T) {
	e, r, raw, now := projectAdminFixture(t)
	if _, err := decodeAdminProject(raw); err != nil {
		t.Fatal(err)
	}
	before, _ := source.Canonical(e)
	s, err := planAdminProject(e, r, e.Snapshot.ControllerID, raw, now)
	if err != nil {
		t.Fatal(err)
	}
	if s.Epoch != 2 || s.OperationID != r.RequestID || s.Previous != sha256Hex(before) || s.BodyDigest != adminDigest(e.Snapshot.ControllerID, projectAdminRoute, raw) || len(s.Registry.Projects) != len(e.Snapshot.Registry.Projects)+1 || len(s.Registry.Memberships) != len(e.Snapshot.Registry.Memberships)+1 {
		t.Fatal("project plan lost causal or membership identity")
	}
	after, _ := source.Canonical(e)
	if !bytes.Equal(before, after) {
		t.Fatal("planning changed parent")
	}
	for _, which := range []string{"expired", "stale", "collision", "quota", "count", "deadline", "action", "epoch", "revoked", "missing", "duplicate", "unknown-action", "profile"} {
		t.Run(which, func(t *testing.T) {
			q := r
			q.Memberships = append([]adminProjectMembership(nil), r.Memberships...)
			current := e
			current.Snapshot.Registry.Principals = append([]registryPrincipal(nil), e.Snapshot.Registry.Principals...)
			standing := *current.Snapshot.Registry.Principals[0].ControllerCharter
			current.Snapshot.Registry.Principals[0].ControllerCharter = &standing
			switch which {
			case "expired":
				q.ExpiresUnix = now.Unix()
			case "stale":
				q.ExpectedSecurityEpoch++
			case "collision":
				q.ProjectID = e.Snapshot.Registry.Projects[0].ID
			case "quota":
				q.QuotaBytes = standing.MaxProjectQuotaBytes + 1
			case "count":
				standing.MaxTotalProjects = int64(len(e.Snapshot.Registry.Projects))
			case "deadline":
				q.Charter.Deadline = standing.Deadline + 1
			case "action":
				q.Charter.Actions = []string{"project:authority"}
				standing.ProjectActions = []string{"project:discover"}
			case "epoch":
				q.Memberships[0].ExpectedCredentialEpoch++
			case "revoked":
				current.Snapshot.Registry.Principals[1].Revoked = true
			case "missing":
				q.Memberships[0].PrincipalID = strings.Repeat("f", 32)
			case "duplicate":
				q.Memberships = append(q.Memberships, q.Memberships[0])
			case "unknown-action":
				q.Memberships[0].Actions = []string{"unknown"}
			case "profile":
				q.SourceProfile = "unknown"
			}
			if _, err := planAdminProject(current, q, e.Snapshot.ControllerID, raw, now); err == nil {
				t.Fatal("invalid project accepted", which)
			}
		})
	}
	for _, bad := range [][]byte{append(bytes.Clone(raw), '\n'), bytes.Replace(raw, []byte(`"memberships":[`), []byte(`"unknown":[`), 1), []byte(`{}`), make([]byte, 65537)} {
		if _, err := decodeAdminProject(bad); err == nil {
			t.Fatal("invalid exact project request accepted")
		}
	}
}

// The phase fixtures model an already verified current transaction; altered
// fixture signatures are never accepted or presented as signed witnesses.
func TestProjectAdminCurrentRouteAuthorityAndFreshTime(t *testing.T) {
	e, _, _, now := projectAdminFixture(t)
	cert, _ := publicCertificate(e.Snapshot.Registry.Principals[0].CertificatePEM)
	for _, which := range []string{"create", "manage-only", "recover-only", "missing-recover", "expired", "revoked", "principal-route"} {
		t.Run(which, func(t *testing.T) {
			current := e
			current.Snapshot.Registry.Principals = append([]registryPrincipal(nil), e.Snapshot.Registry.Principals...)
			fresh := now
			action := "server:projects:create"
			switch which {
			case "manage-only":
				current.Snapshot.Registry.Principals[0].GlobalActions = []string{"server:principals:manage", "server:recover"}
			case "recover-only":
				current.Snapshot.Registry.Principals[0].GlobalActions = []string{"server:recover"}
			case "missing-recover":
				current.Snapshot.Registry.Principals[0].GlobalActions = []string{"server:projects:create"}
			case "expired":
				fresh = cert.NotAfter
			case "revoked":
				current.Snapshot.Registry.Principals[0].Revoked = true
			case "principal-route":
				action = "server:principals:manage"
			}
			st := adminState{current: current, action: action}
			tx := &handoffTx{t: t, steps: []revisionSQL{{kind: "row", fragment: "clock_timestamp()", values: []any{fresh}}}}
			err := (&Admin{}).authorize(context.Background(), tx, &st, []*x509.Certificate{cert})
			if (err == nil) != (which == "create") {
				t.Fatal("route-specific current authority mismatch", which, err)
			}
		})
	}
}

func TestProjectAdminPendingExactReplayAndCommitUncertainty(t *testing.T) {
	e, r, raw, now := projectAdminFixture(t)
	parent, _ := source.Canonical(e)
	snapshot, err := planAdminProject(e, r, e.Snapshot.ControllerID, raw, now)
	if err != nil {
		t.Fatal(err)
	}
	plan, _ := source.Canonical(snapshot)
	cert, _ := publicCertificate(e.Snapshot.Registry.Principals[0].CertificatePEM)
	digest := adminDigest(e.Snapshot.ControllerID, projectAdminRoute, raw)
	for _, which := range []string{"stage", "stage-unknown", "stage-stale", "collision", "pending-expired-request", "complete", "complete-unknown", "complete-stale-after-wait", "pending-expired-authority", "changed-body", "wrong-route", "other-pending", "invalid-signature"} {
		t.Run(which, func(t *testing.T) {
			st := adminState{current: e, previous: parent, actor: e.Snapshot.ControllerID, mode: "active", now: now}
			tx := &handoffTx{t: t}
			a := &Admin{config: AdminConfig{WitnessDirectory: t.TempDir(), IssuerPublicKey: make([]byte, 32), MinimumEpoch: 1}}
			state := "pending"
			route := projectAdminRoute
			storedDigest := digest
			var response []byte
			var status *int
			if which == "complete" || which == "complete-unknown" || which == "complete-stale-after-wait" {
				state = "complete"
				st.current.Snapshot.Epoch = 2
				response = adminOutcome(adminMutation{project: &r}.identity(), plan, "complete")
				v := 200
				status = &v
			}
			if which == "wrong-route" {
				route = principalAdminRoute
			}
			if which == "changed-body" {
				storedDigest = strings.Repeat("f", 64)
			}
			row := revisionSQL{kind: "row", fragment: "FROM codevium.security_operations", values: []any{st.actor, "POST", route, storedDigest, raw, r.ExpectedSecurityEpoch, plan, state, response, status}}
			if strings.HasPrefix(which, "stage") || which == "collision" {
				row.err = pgx.ErrNoRows
				tx.steps = append(tx.steps, row)
				if which == "collision" {
					q := e
					q.Snapshot.Registry.Projects = append([]registryProject(nil), e.Snapshot.Registry.Projects...)
					q.Snapshot.Registry.Projects = append(q.Snapshot.Registry.Projects, registryProject{ID: r.ProjectID})
					st.current = q
				} else {
					tx.steps = append(tx.steps, revisionSQL{kind: "exec", fragment: "INSERT INTO codevium.security_operations", affected: 1, check: func(args []any) {
						if args[0] != r.RequestID || args[2] != projectAdminRoute || args[3] != digest || !bytes.Equal(args[6].([]byte), plan) {
							t.Fatal("pending lost exact route/body/plan")
						}
					}}, revisionSQL{kind: "exec", fragment: "UPDATE codevium.server_meta SET mode='recovering'", affected: 1})
					fresh := now
					if which == "stage-stale" {
						fresh = time.Unix(r.Charter.Deadline, 0)
					}
					tx.steps = append(tx.steps, revisionSQL{kind: "row", fragment: "clock_timestamp()", values: []any{fresh}})
				}
			} else {
				tx.steps = append(tx.steps, row)
				if which == "pending-expired-request" || which == "pending-expired-authority" || which == "invalid-signature" {
					st.mode = "recovering"
					st.pending = &r.RequestID
					st.now = time.Unix(r.ExpiresUnix+1, 0)
					// Request expiry alone is ignored for exact recovery; the independently
					// granted project charter remains current for this case.
					st.now = now.Add(31 * time.Second)
				}
				if which == "other-pending" {
					st.mode = "recovering"
					other := strings.Repeat("d", 32)
					st.pending = &other
				}
			}
			if which == "pending-expired-request" || which == "pending-expired-authority" || strings.HasPrefix(which, "complete") {
				fresh := now.Add(31 * time.Second)
				if which == "pending-expired-authority" || which == "complete-stale-after-wait" {
					fresh = cert.NotAfter
				}
				tx.steps = append(tx.steps, revisionSQL{kind: "row", fragment: "clock_timestamp()", values: []any{fresh}})
			}
			if which == "stage-unknown" || which == "complete-unknown" {
				tx.commitErr = errors.New("lost COMMIT acknowledgement")
			}
			if which == "invalid-signature" { /* no successor can be fabricated; inject an invalid retained envelope */
				if err := os.Chmod(a.config.WitnessDirectory, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(a.config.WitnessDirectory, "epoch-2.json"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			body, code, err := a.mutationAuthorized(context.Background(), tx, []*x509.Certificate{cert}, adminMutation{project: &r}, raw, st)
			success := which == "stage" || which == "complete" || which == "pending-expired-request"
			if success {
				want := 202
				if which == "complete" {
					want = 200
				}
				if err != nil || code != want || tx.commits != 1 {
					t.Fatal(which, err, code, tx.commits)
				}
				var result adminResult
				if json.Unmarshal(body, &result) != nil || result.OperationID != r.RequestID {
					t.Fatal("lost original operation")
				}
			} else if err == nil || body != nil {
				t.Fatal("failed/uncertain result acknowledged", which)
			}
			if len(tx.steps) != 0 {
				t.Fatal("unused SQL", which, len(tx.steps))
			}
			if !success && !strings.HasSuffix(which, "unknown") && tx.commits != 0 {
				t.Fatal("rejected transaction committed")
			}
		})
	}
}

func TestProjectAdminAtomicActivationAndProjection(t *testing.T) {
	e, r, raw, now := projectAdminFixture(t)
	parent, _ := source.Canonical(e)
	snapshot, err := planAdminProject(e, r, e.Snapshot.ControllerID, raw, now)
	if err != nil {
		t.Fatal(err)
	}
	plan, _ := source.Canonical(snapshot)
	next := securityEnvelope{Schema: e.Schema, Snapshot: snapshot, Signature: e.Signature}
	nextBytes, _ := source.Canonical(next)
	projected, err := expectedAdminProjection(next)
	if err != nil {
		t.Fatal(err)
	}
	projection, _ := source.Canonical(projected)
	oldProjected, _ := expectedAdminProjection(e)
	if !reflect.DeepEqual(projected["principals"], oldProjected["principals"]) || !reflect.DeepEqual(projected["roots"], oldProjected["roots"]) {
		t.Fatal("create altered principals or roots")
	}
	cert, _ := publicCertificate(e.Snapshot.Registry.Principals[0].CertificatePEM)
	for _, which := range []string{"complete", "project-collision", "membership-stale", "key-stale", "projection-mismatch", "expired-after-wait", "anchor-stale", "meta-stale", "receipt-stale", "commit-unknown"} {
		t.Run(which, func(t *testing.T) {
			st := adminState{current: e, previous: parent, actor: e.Snapshot.ControllerID, now: now, nonce: strings.Repeat("c", 32), incarnation: strings.Repeat("d", 64)}
			tx := &handoffTx{t: t}
			fragments := []string{"INSERT INTO codevium.authority_snapshots", "INSERT INTO codevium.projects", "INSERT INTO codevium.policies", "INSERT INTO codevium.project_authority", "INSERT INTO codevium.project_usage", "INSERT INTO codevium.project_queue", "INSERT INTO codevium.memberships", "INSERT INTO codevium.project_keys"}
			for _, fragment := range fragments {
				step := revisionSQL{kind: "exec", fragment: fragment, affected: 1}
				if fragment == "INSERT INTO codevium.projects" {
					step.check = func(args []any) {
						if args[0] != r.ProjectID || args[1] != r.Name || args[2] != source.ServerSourceProfile {
							t.Fatal("project identity changed")
						}
					}
				}
				if fragment == "INSERT INTO codevium.project_queue" {
					step.check = func(args []any) {
						if len(args) != 1 || args[0] != r.ProjectID {
							t.Fatal("body changed queue limit")
						}
					}
				}
				if fragment == "INSERT INTO codevium.memberships" {
					step.check = func(args []any) {
						if args[0] != r.ProjectID || args[2] != r.Memberships[0].PrincipalID || args[3] != int64(1) {
							t.Fatal("membership epoch changed")
						}
					}
				}
				if which == "project-collision" && fragment == "INSERT INTO codevium.projects" {
					step.err = errors.New("unique violation")
				}
				if which == "membership-stale" && fragment == "INSERT INTO codevium.memberships" || which == "key-stale" && fragment == "INSERT INTO codevium.project_keys" {
					step.affected = 0
				}
				tx.steps = append(tx.steps, step)
				if step.err != nil || step.affected == 0 {
					break
				}
			}
			if which != "project-collision" && which != "membership-stale" && which != "key-stale" {
				projectedBytes := projection
				if which == "projection-mismatch" {
					projectedBytes = []byte(`{}`)
				}
				tx.steps = append(tx.steps, revisionSQL{kind: "row", fragment: "jsonb_build_object", values: []any{projectedBytes}})
				if which != "projection-mismatch" {
					fresh := now
					if which == "expired-after-wait" {
						fresh = time.Unix(r.Charter.Deadline, 0)
					}
					tx.steps = append(tx.steps, revisionSQL{kind: "row", fragment: "clock_timestamp()", values: []any{fresh}})
					if which != "expired-after-wait" {
						for i, fragment := range []string{"UPDATE codevium_anchor.runtime", "UPDATE codevium.server_meta", "UPDATE codevium.security_operations"} {
							step := revisionSQL{kind: "exec", fragment: fragment, affected: 1}
							if which == "anchor-stale" && i == 0 || which == "meta-stale" && i == 1 || which == "receipt-stale" && i == 2 {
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
			if which == "commit-unknown" {
				tx.commitErr = errors.New("lost COMMIT")
			}
			body, code, err := (&Admin{}).activateMutation(context.Background(), tx, &st, []*x509.Certificate{cert}, adminMutation{project: &r}, raw, next, nextBytes, plan)
			if which == "complete" {
				if err != nil || code != 200 || tx.commits != 1 {
					t.Fatal(err, code, tx.commits)
				}
			} else if err == nil || body != nil {
				t.Fatal("partial or uncertain activation acknowledged", which)
			}
			if len(tx.steps) != 0 {
				t.Fatal("unused SQL", which, len(tx.steps))
			}
			if which != "complete" && which != "commit-unknown" && tx.commits != 0 {
				t.Fatal("partial activation committed")
			}
			for _, sql := range tx.seen {
				for _, forbidden := range []string{"DELETE ", "UPDATE codevium.tasks", "UPDATE codevium.queue_slots", "UPDATE codevium.project_usage", "UPDATE codevium.project_queue", "worker_allocations"} {
					if strings.Contains(sql, forbidden) {
						t.Fatal("creation reset existing work", sql)
					}
				}
			}
		})
	}
}

func TestProjectAdminHTTPBoundary(t *testing.T) {
	a := &Admin{slots: make(chan struct{}, 2)}
	for _, which := range []string{"invalid-project", "unknown-field", "query", "public-route", "chunked", "no-tls", "oversized"} {
		t.Run(which, func(t *testing.T) {
			body := "{}"
			if which == "unknown-field" {
				body = `{"schema":"codevium.admin.project-create/v1","registry":{}}`
			}
			req := httptest.NewRequest("POST", projectAdminRoute, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{{}}}
			want := 400
			switch which {
			case "query":
				req.URL.ForceQuery = true
				want = 404
			case "public-route":
				req.URL.Path = "/v1/projects"
				want = 404
			case "chunked":
				req.TransferEncoding = []string{"chunked"}
				req.ContentLength = -1
			case "no-tls":
				req.TLS = nil
				want = 401
			case "oversized":
				req.ContentLength = 65537
			}
			response := httptest.NewRecorder()
			a.ServeHTTP(response, req)
			if response.Code != want {
				t.Fatal(which, response.Code, response.Body.String())
			}
		})
	}
}

func TestProjectAdminPrincipalCompatibility(t *testing.T) {
	e, _, _, now := handoffPublicFixture(t)
	e.Snapshot.Registry.Principals[0].GlobalActions = []string{"server:principals:manage", "server:recover"}
	parent, _ := source.Canonical(e)
	r, raw := handoffRequest(e, now)
	planned, err := planAdminPrincipal(e, r, e.Snapshot.ControllerID, raw, now)
	if err != nil {
		t.Fatal(err)
	}
	plan, _ := source.Canonical(planned)
	op, err := decodeAdminMutation(principalAdminRoute, raw)
	if err != nil || op.project != nil || op.route() != principalAdminRoute || op.action() != "server:principals:manage" {
		t.Fatal("principal dispatch changed", err)
	}
	cert, _ := publicCertificate(e.Snapshot.Registry.Principals[0].CertificatePEM)
	tx := &handoffTx{t: t, steps: []revisionSQL{
		{kind: "row", fragment: "FROM codevium.security_operations", err: pgx.ErrNoRows},
		{kind: "exec", fragment: "INSERT INTO codevium.security_operations", affected: 1, check: func(args []any) {
			if args[2] != principalAdminRoute || args[3] != principalAdminDigest(e.Snapshot.ControllerID, raw) || !bytes.Equal(args[6].([]byte), plan) {
				t.Fatal("principal pending identity changed")
			}
		}},
		{kind: "exec", fragment: "UPDATE codevium.server_meta SET mode='recovering'", affected: 1},
		{kind: "row", fragment: "clock_timestamp()", values: []any{now}},
	}}
	st := adminState{current: e, previous: parent, mode: "active", actor: e.Snapshot.ControllerID, now: now}
	body, code, err := (&Admin{}).principalAuthorized(context.Background(), tx, []*x509.Certificate{cert}, r, raw, st)
	if err != nil || code != 202 || tx.commits != 1 || len(body) == 0 || len(tx.steps) != 0 {
		t.Fatal("principal pending behavior changed", err, code)
	}
	tx = &handoffTx{t: t, steps: []revisionSQL{
		{kind: "exec", fragment: "UPDATE codevium.principals SET", affected: 1, check: func(args []any) {
			if args[2] != int64(2) || args[6] != r.PrincipalID || args[7] != int64(1) {
				t.Fatal("principal update condition changed")
			}
		}},
		{kind: "exec", fragment: "UPDATE codevium.project_keys", affected: 1},
	}}
	if err := op.apply(context.Background(), tx, securityEnvelope{Snapshot: planned}); err != nil || len(tx.steps) != 0 {
		t.Fatal("principal public key projection changed", err)
	}
}

// Connection admission accepts only controllers able to use one implemented
// maintenance route. Each HTTP request still requires its exact route action.
func TestProjectAdminConnectionAuthority(t *testing.T) {
	e, _, _, now := projectAdminFixture(t)
	cert, err := publicCertificate(e.Snapshot.Registry.Principals[0].CertificatePEM)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		actions []string
		allowed bool
	}{
		{"manage-and-recover", []string{"server:principals:manage", "server:recover"}, true},
		{"create-and-recover", []string{"server:projects:create", "server:recover"}, true},
		{"recovery-only", []string{"server:recover"}, false},
		{"missing-recover", []string{"server:projects:create"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := e
			current.Snapshot.Registry.Principals = append([]registryPrincipal(nil), e.Snapshot.Registry.Principals...)
			current.Snapshot.Registry.Principals[0].GlobalActions = tc.actions
			// This is the connection-purpose state used by TLSConfig; it does not verify
			// an altered fixture signature or create a TLS connection.
			st := adminState{current: current, action: "server:recover"}
			tx := &handoffTx{t: t, steps: []revisionSQL{{kind: "row", fragment: "clock_timestamp()", values: []any{now}}}}
			err := (&Admin{}).authorize(context.Background(), tx, &st, []*x509.Certificate{cert})
			if (err == nil) != tc.allowed {
				t.Fatal("connection admission mismatch", tc.name, err)
			}
		})
	}
}
