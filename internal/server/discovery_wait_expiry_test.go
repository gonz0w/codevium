// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"maps"
	"net/http"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
)

const discoveryWaitPrefix = "SELECT p.id,p.name,p.source_profile,policy.id,policy.body FROM codevium.projects "

func requireDiscoveryPage(t *testing.T, r uploadResult, inc, project string, cursor *string) {
	t.Helper()
	page := projectPage{Schema: "codevium.projects/v1", Projects: []projectEntry{}, NextCursor: cursor}
	if project != "" {
		page.Projects = append(page.Projects, projectEntry{
			ID: project, Name: "project-" + project[:1], SourceProfile: source.ServerSourceProfile,
		})
	}
	want, err := source.Canonical(page)
	if err != nil || r.err != nil || r.status != http.StatusOK || r.incarnation != inc || r.replayed != "" || !bytes.Equal(r.body, want) {
		t.Fatal("unexpected discovery page or cursor", r.status, r.err, err)
	}
}

func blockDiscovery(t *testing.T, ctx context.Context, db *pgx.Conn, role string, expiry time.Time, probes []func() uploadResult) {
	t.Helper()
	wait := lookupWait{lock: "LOCK TABLE codevium.projects IN ACCESS EXCLUSIVE MODE", pair: discoveryWaitPrefix}
	wait.denyAfterExpiry(t, ctx, db, role, expiry, probes)
}

// Even a query with no matching rows must recheck the selected client chain.
func emptyDiscoveryExpiry(t *testing.T, ctx context.Context, db *pgx.Conn, base *http.Client, endpoints [2]string, project, inc, role string, expiry time.Time) {
	t.Helper()
	if endpoints[0] == endpoints[1] {
		t.Fatal("expected two APIs")
	}
	before := replayState(t, ctx, db)
	var probes []func() uploadResult
	for _, address := range endpoints {
		client := singleConnection(t, base)
		url := address + "/v1/projects?limit=1"
		requireDiscoveryPage(t, waitRead(client, url), inc, project, nil)
		read := func() uploadResult { return waitRead(client, url+"&after="+project) }
		requireDiscoveryPage(t, read(), inc, "", nil)
		probes = append(probes, read)
	}
	blockDiscovery(t, ctx, db, role, expiry, probes)
	if currentCharterDeadline(t, ctx, db, project) <= databaseClock(t, ctx, db).Unix() {
		t.Fatal("empty page control charter expired")
	}
	if len(before) != 34 || !maps.Equal(before, replayState(t, ctx, db)) {
		t.Fatal("empty discovery changed application state")
	}
	t.Logf("client %s expiry during empty discovery: warm connections 2, empty controls 2, same waiters across DB deadline 2, scope-rejected 403 replies 2, charter live, matched tables %d", role, len(before))
}

// With limit=1, B determines whether the API can advertise a continuation.
// Expiry of either A or B invalidates the entire in-flight response.
func paginatedDiscoveryExpiry(t *testing.T, ctx context.Context, db *pgx.Conn, base *http.Client, endpoints [2]string, a, b, inc, expiring string, expiry time.Time) {
	t.Helper()
	if endpoints[0] == endpoints[1] || a >= b || (expiring != a && expiring != b) {
		t.Fatal("invalid pagination fixture")
	}
	role, survivor, continuation := "returned", b, b
	if expiring == b {
		role, survivor, continuation = "lookahead", a, ""
	}
	before := replayState(t, ctx, db)
	var probes []func() uploadResult
	var clients [2]*http.Client
	for i, address := range endpoints {
		client := singleConnection(t, base)
		clients[i] = client
		url := address + "/v1/projects?limit=1"
		read := func() uploadResult { return waitRead(client, url) }
		requireDiscoveryPage(t, read(), inc, a, &a)
		requireDiscoveryPage(t, waitRead(client, url+"&after="+a), inc, b, nil)
		probes = append(probes, read)
	}
	blockDiscovery(t, ctx, db, role, expiry, probes)
	for i, address := range endpoints {
		url := address + "/v1/projects?limit=1"
		requireDiscoveryPage(t, waitRead(clients[i], url), inc, survivor, nil)
		requireDiscoveryPage(t, waitRead(clients[i], url+"&after="+a), inc, continuation, nil)
	}
	if currentCharterDeadline(t, ctx, db, expiring) != expiry.Unix() ||
		currentCharterDeadline(t, ctx, db, survivor) <= databaseClock(t, ctx, db).Unix() {
		t.Fatal("expected only the selected charter to expire")
	}
	if len(before) != 34 || !maps.Equal(before, replayState(t, ctx, db)) {
		t.Fatal("paginated discovery changed application state")
	}
	t.Logf("%s charter expiry during pagination: warm connections 2, cursor controls 2, same waiters across DB deadline 2, scope-rejected 403 replies 2, survivor pages 2, prior cursor checks 2, matched tables %d", role, len(before))
}
