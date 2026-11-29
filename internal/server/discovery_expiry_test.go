// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
)

// This direct pgx script contains inert policy rows and literal session times.
// It creates no certificates, keys, credentials, connections or listeners.
type discoveryTx struct {
	pgx.Tx
	t                                   *testing.T
	state                               session
	after                               string
	limit                               int
	rows                                *discoveryRows
	now                                 time.Time
	queryErr, clockErr, commitErr       error
	queries, clocks, commits, rollbacks int
}
type discoveryRows struct {
	pgx.Rows
	t                             *testing.T
	values                        [][]any
	index                         int
	closed, exhausted, errChecked bool
	scanErr, iterErr              error
}

const discoveryQuery = `SELECT p.id,p.name,p.source_profile,policy.id,policy.body FROM codevium.projects p JOIN codevium.memberships m ON m.project_id=p.id JOIN codevium.project_authority pa ON pa.project_id=p.id JOIN codevium.policies policy ON policy.project_id=p.id AND policy.id=pa.charter_id WHERE m.principal_id=$1 AND NOT m.revoked AND 'project:discover'=ANY(m.actions) AND p.id>$2 AND (convert_from(policy.body,'UTF8')::jsonb->'actions') ? 'project:discover' AND (convert_from(policy.body,'UTF8')::jsonb->>'deadline')::bigint>$3 ORDER BY p.id LIMIT $4`

func (tx *discoveryTx) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	tx.t.Helper()
	tx.queries++
	if tx.queries != 1 || sql != discoveryQuery || len(args) != 4 || args[0] != tx.state.actor || args[1] != tx.after || args[2] != tx.state.now.Unix() || args[3] != tx.limit+1 {
		tx.t.Fatal("discovery changed actor/membership/sorting/pagination query", sql, args)
	}
	if tx.queryErr != nil {
		return nil, tx.queryErr
	}
	return tx.rows, nil
}
func (tx *discoveryTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	tx.t.Helper()
	tx.clocks++
	if tx.clocks != 1 || sql != "SELECT clock_timestamp()" || len(args) != 0 || !tx.rows.closed || !tx.rows.exhausted || !tx.rows.errChecked {
		tx.t.Fatal("final clock must follow complete row consumption, close and error check")
	}
	return revisionRow{t: tx.t, values: []any{tx.now}, err: tx.clockErr}
}
func (tx *discoveryTx) Commit(context.Context) error   { tx.commits++; return tx.commitErr }
func (tx *discoveryTx) Rollback(context.Context) error { tx.rollbacks++; return nil }
func (r *discoveryRows) Next() bool {
	r.index++
	if r.index >= len(r.values) {
		r.exhausted = true
		return false
	}
	return true
}
func (r *discoveryRows) Scan(dest ...any) error {
	return (revisionRow{t: r.t, values: r.values[r.index], err: r.scanErr}).Scan(dest...)
}
func (r *discoveryRows) Close()     { r.closed = true }
func (r *discoveryRows) Err() error { r.errChecked = true; return r.iterErr }
func discoveryRow(id, name string, deadline int64) []any {
	body := []byte(fmt.Sprintf(`{"actions":["project:discover"],"budget":100,"deadline":%d,"paths":["."]}`, deadline))
	return []any{id, name, source.ServerSourceProfile, source.ID("policy", body), body}
}
func discoveryInput(t *testing.T, values [][]any, limit int) *discoveryTx {
	now := time.Unix(1900000000, 0)
	state := session{actor: strings.Repeat("1", 32), incarnation: strings.Repeat("2", 64), now: now, validUntil: now.Add(1500 * time.Millisecond)}
	return &discoveryTx{t: t, state: state, after: strings.Repeat("9", 32), limit: limit, rows: &discoveryRows{t: t, values: values, index: -1}, now: now}
}
func discoveryDeny(t *testing.T, tx *discoveryTx, category string) {
	t.Helper()
	body, inc, err := newServer(nil, "unused").discoverTransaction(context.Background(), tx, tx.state, tx.after, tx.limit)
	revisionFault(t, err, category)
	if body != nil || inc != "" || tx.commits != 0 || tx.rollbacks != 1 {
		t.Fatal("denied discovery exposed page/cursor or retained transaction")
	}
}
func TestDiscoveryExpiryChainAfterRows(t *testing.T) {
	for _, count := range []int{0, 1, 3} {
		for _, when := range []string{"before", "at", "after", "missing"} {
			t.Run(fmt.Sprintf("rows=%d/%s", count, when), func(t *testing.T) {
				var values [][]any
				for i := range count {
					values = append(values, discoveryRow(strings.Repeat(string(rune('a'+i)), 32), fmt.Sprint("project-", i), 1900000030))
				}
				tx := discoveryInput(t, values, 2)
				tx.now = tx.state.validUntil
				if when == "before" {
					tx.now = tx.now.Add(-time.Nanosecond)
				} else if when == "after" {
					tx.now = tx.now.Add(time.Nanosecond)
				} else if when == "missing" {
					tx.state.validUntil = time.Time{}
					tx.now = tx.state.now
				}
				if when != "before" {
					discoveryDeny(t, tx, "scope-rejected")
				} else {
					body, inc, err := newServer(nil, "unused").discoverTransaction(context.Background(), tx, tx.state, tx.after, tx.limit)
					var page projectPage
					if err != nil || inc != tx.state.incarnation || source.DecodeCanonical(body, &page) != nil || len(page.Projects) != min(count, 2) || tx.commits != 1 || tx.rollbacks != 1 {
						t.Fatal("live discovery denied or page changed", err)
					}
					if (page.NextCursor != nil) != (count > 2) {
						t.Fatal("lookahead cursor changed")
					}
				}
				if tx.clocks != 1 || !tx.rows.closed {
					t.Fatal("discovery did not observe fresh time after rows")
				}
			})
		}
	}
}
func TestDiscoveryExpiryChartersIncludeLookahead(t *testing.T) {
	for _, which := range []string{"page", "lookahead"} {
		for _, offset := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
			t.Run(fmt.Sprint(which, offset), func(t *testing.T) {
				first, second := int64(1900000030), int64(1900000030)
				if which == "page" {
					first = 1900000002
				} else {
					second = 1900000002
				}
				tx := discoveryInput(t, [][]any{discoveryRow(strings.Repeat("a", 32), "first", first), discoveryRow(strings.Repeat("b", 32), "lookahead", second)}, 1)
				tx.state.validUntil = tx.state.now.Add(time.Minute)
				tx.now = time.Unix(1900000002, 0).Add(offset)
				if offset < 0 {
					body, inc, err := newServer(nil, "unused").discoverTransaction(context.Background(), tx, tx.state, tx.after, tx.limit)
					var page projectPage
					if err != nil || inc != tx.state.incarnation || source.DecodeCanonical(body, &page) != nil || len(page.Projects) != 1 || page.Projects[0].Name != "first" || page.NextCursor == nil || *page.NextCursor != strings.Repeat("a", 32) || tx.commits != 1 || tx.rollbacks != 1 {
						t.Fatal("live charter pagination changed", err)
					}
				} else {
					discoveryDeny(t, tx, "scope-rejected")
				}
				if tx.clocks != 1 || !tx.rows.closed {
					t.Fatal("missing final observation")
				}
			})
		}
	}
}
func TestDiscoveryPaginationAndEmptyIdentity(t *testing.T) {
	for _, count := range []int{0, 1, 2, 3} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			var values [][]any
			for i := range count {
				values = append(values, discoveryRow(strings.Repeat(string(rune('a'+i)), 32), fmt.Sprint("project-", i), 1900000030))
			}
			tx := discoveryInput(t, values, 2)
			// Discovery authentication intentionally has no selected project charter.
			if tx.state.grant.Deadline != 0 {
				t.Fatal("fixture added project scope")
			}
			body, inc, err := newServer(nil, "unused").discoverTransaction(context.Background(), tx, tx.state, tx.after, tx.limit)
			var page projectPage
			if err != nil || inc != tx.state.incarnation || source.DecodeCanonical(body, &page) != nil || page.Schema != "codevium.projects/v1" || page.Projects == nil || len(page.Projects) != min(count, 2) {
				t.Fatal("valid bounded discovery changed", err)
			}
			for i, p := range page.Projects {
				if p.ID != strings.Repeat(string(rune('a'+i)), 32) || p.Name != fmt.Sprint("project-", i) || p.SourceProfile != source.ServerSourceProfile {
					t.Fatal("project order or data changed")
				}
			}
			if count > 2 {
				if page.NextCursor == nil || *page.NextCursor != strings.Repeat("b", 32) {
					t.Fatal("cursor must name last returned row")
				}
			} else if page.NextCursor != nil {
				t.Fatal("invented continuation")
			}
			if tx.queries != 1 || tx.clocks != 1 || tx.commits != 1 || tx.rollbacks != 1 || !tx.rows.closed {
				t.Fatal("transaction ordering/finalization changed")
			}
		})
	}
}
func TestDiscoveryFailuresNeverExposePage(t *testing.T) {
	for _, which := range []string{"query", "scan", "iteration", "policy-id", "policy-body", "action", "initial-charter-expiry", "project-id", "profile", "clock", "commit"} {
		t.Run(which, func(t *testing.T) {
			tx := discoveryInput(t, [][]any{discoveryRow(strings.Repeat("a", 32), "private-name", 1900000030)}, 1)
			injected := errors.New("inert scripted failure")
			category := "recovering"
			wantClocks, wantCommits := 0, 0
			switch which {
			case "query":
				tx.queryErr = injected
			case "scan":
				tx.rows.scanErr = injected
			case "iteration":
				tx.rows.iterErr = injected
			case "policy-id":
				tx.rows.values[0][3] = strings.Repeat("0", 64)
			case "policy-body":
				tx.rows.values[0][4] = []byte(`{}`)
				tx.rows.values[0][3] = source.ID("policy", []byte(`{}`))
			case "action":
				body := []byte(`{"actions":["content:read"],"budget":100,"deadline":1900000030,"paths":["."]}`)
				tx.rows.values[0][3] = source.ID("policy", body)
				tx.rows.values[0][4] = body
				category = "scope-rejected"
			case "initial-charter-expiry":
				tx.rows.values[0] = discoveryRow(strings.Repeat("a", 32), "private-name", tx.state.now.Unix())
				category = "scope-rejected"
			case "project-id":
				tx.rows.values[0][0] = "invalid"
			case "profile":
				tx.rows.values[0][2] = "foreign-profile"
			case "clock":
				tx.clockErr = injected
				wantClocks = 1
				category = "unavailable"
			case "commit":
				tx.commitErr = injected
				wantClocks = 1
				wantCommits = 1
				category = "unavailable"
			}
			body, inc, err := newServer(nil, "unused").discoverTransaction(context.Background(), tx, tx.state, tx.after, tx.limit)
			revisionFault(t, err, category)
			if body != nil || inc != "" || tx.commits != wantCommits || tx.clocks != wantClocks || tx.rollbacks != 1 || which != "query" && !tx.rows.closed {
				t.Fatal("failed discovery exposed page/cursor or leaked rows/transaction")
			}
		})
	}
}
func TestDiscoveryInvalidQueryPrecedesAuthentication(t *testing.T) {
	for _, raw := range []string{"%", "limit=0", "limit=33", "limit=x", "limit=1&limit=2", "after=invalid", "foreign=value", "limit=1&after=invalid&extra=1"} {
		t.Run(raw, func(t *testing.T) {
			r := &http.Request{URL: &url.URL{RawQuery: raw}}
			body, inc, err := newServer(nil, "unused").discover(context.Background(), nil, r)
			revisionFault(t, err, "invalid-envelope")
			if body != nil || inc != "" {
				t.Fatal("invalid parser exposed discovery")
			}
		})
	}
}
