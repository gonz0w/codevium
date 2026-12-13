// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

// Exercise the existing authenticated PostgreSQL transaction through its pgx
// boundary. These checks create no credentials, listeners, DB or native fixture.
func contentExpiryInput() (publicationFixture, upload, string, []byte) {
	f := publicationInput()
	f.state.actions = []string{"content:write"}
	f.state.grant.Actions = []string{"content:write"}
	body := []byte{0, 255, 's', 'o', 'u', 'r', 'c', 'e'}
	u := upload{RequestID: f.c.RequestID, ExpiresUnix: 1900000000, Incarnation: f.state.incarnation, Length: int64(len(body))}
	return f, u, revisionOracleID("blob", body), body
}

func contentExpirySteps(f publicationFixture, u upload, id string, body []byte, existing bool) []revisionSQL {
	out := []revisionSQL{
		{kind: "exec", fragment: "INSERT INTO codevium.requests", affected: 1},
		{kind: "row", fragment: "SELECT clock_timestamp()", values: []any{f.now}},
		{kind: "row", fragment: "FROM codevium.project_usage", values: []any{int64(1024), int64(0), int64(0)}},
		{kind: "row", fragment: "FROM codevium.blobs", err: pgx.ErrNoRows},
	}
	if existing {
		out[3].err = nil
		out[3].values = []any{int64(len(body)), true}
	} else {
		out = append(out,
			revisionSQL{kind: "exec", fragment: "INSERT INTO codevium.blobs", affected: 1, check: func(args []any) {
				if args[1] != id || !bytes.Equal(args[2].([]byte), body) || args[3] != u.Length {
					panic("changed binary content or length")
				}
			}},
			revisionSQL{kind: "exec", fragment: "UPDATE codevium.project_usage", affected: 1, check: func(args []any) {
				if args[1] != u.Length {
					panic("incorrect new content quota charge")
				}
			}})
	}
	return append(out, revisionSQL{kind: "exec", fragment: "UPDATE codevium.requests", affected: 1, check: func(args []any) {
		if len(args) != 6 || args[1] != f.state.actor || args[2] != u.RequestID || args[4] != u.ExpiresUnix || args[5] != earlier(time.Unix(f.state.grant.Deadline, 0), f.state.validUntil) {
			panic("missing original request/current charter receipt binding")
		}
	}})
}

func assertContentExpiryPredicate(t *testing.T, tx *revisionTx) {
	t.Helper()
	var guard string
	for _, sql := range tx.seen {
		if strings.Contains(sql, "UPDATE codevium.requests") {
			guard = sql
		}
	}
	for _, clause := range []string{"to_timestamp($5::double precision)>clock_timestamp()",
		"to_timestamp($5::double precision)<=clock_timestamp()+interval '60 seconds'",
		"$6::timestamptz>clock_timestamp()"} {
		if !strings.Contains(guard, clause) {
			t.Fatal("receipt completion lost database-time request/charter condition", clause)
		}
	}
}

func TestContentExpiryGuardKeepsAtomicNewAndEqualPublication(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprint("existing=", existing), func(t *testing.T) {
			f, u, id, data := contentExpiryInput()
			tx := f.tx(t, contentExpirySteps(f, u, id, data, existing))
			body, inc, replayed, err := newServer(nil, "unused").publicationTransaction(context.Background(), tx, f.state, f.project, id, u, data)
			if err != nil || replayed || inc != f.state.incarnation || tx.commits != 1 || tx.rollbacks != 1 {
				t.Fatal("valid publication changed", err)
			}
			var response wire.Response
			if source.DecodeCanonical(body, &response) != nil || response.RequestID != u.RequestID || response.Category != "ok" ||
				string(response.Data) != fmt.Sprintf(`{"id":%q,"byte_length":%d}`, id, len(data)) {
				t.Fatal("publication response lost exact binary identity/length")
			}
			assertContentExpiryPredicate(t, tx)
			tx.done() // Existing equal content has no insert or quota update.
		})
	}
}

func TestContentExpiryFailureAfterWritesRollsBackWithoutAcknowledgement(t *testing.T) {
	for _, which := range []string{"expired-after-quota-wait", "completion-error", "commit-unknown"} {
		t.Run(which, func(t *testing.T) {
			f, u, id, data := contentExpiryInput()
			steps := contentExpirySteps(f, u, id, data, false)
			category := "expired-authority"
			injected := errors.New("bounded injected SQL failure")
			if which == "expired-after-quota-wait" {
				steps[len(steps)-1].affected = 0
			} else if which == "completion-error" {
				steps[len(steps)-1].err = injected
			} else {
				category = "unresolved-request"
			}
			tx := f.tx(t, steps)
			if which == "commit-unknown" {
				tx.commitErr = injected
			}
			body, inc, replayed, err := newServer(nil, "unused").publicationTransaction(context.Background(), tx, f.state, f.project, id, u, data)
			if which == "completion-error" {
				if !errors.Is(err, injected) {
					t.Fatal("SQL failure replaced", err)
				}
			} else {
				revisionFault(t, err, category)
			}
			if body != nil || inc != "" || replayed || tx.rollbacks != 1 || tx.commits != map[bool]int{false: 0, true: 1}[which == "commit-unknown"] {
				t.Fatal("late failure acknowledged success or skipped rollback")
			}
			assertContentExpiryPredicate(t, tx)
			tx.done()
		})
	}
}

func TestContentExpiryInitialStaleRequestStillPrecedesQuota(t *testing.T) {
	for _, which := range []string{"expired", "too-far", "incarnation"} {
		t.Run(which, func(t *testing.T) {
			f, u, id, data := contentExpiryInput()
			category := "expired-request"
			switch which {
			case "expired":
				u.ExpiresUnix = f.now.Unix()
			case "too-far":
				u.ExpiresUnix = f.now.Unix() + 61
			case "incarnation":
				u.Incarnation = strings.Repeat("0", 64)
				category = "stale-incarnation"
			}
			steps := contentExpirySteps(f, u, id, data, false)[:2]
			tx := f.tx(t, steps)
			body, _, _, err := newServer(nil, "unused").publicationTransaction(context.Background(), tx, f.state, f.project, id, u, data)
			revisionFault(t, err, category)
			if body != nil || tx.commits != 0 || tx.rollbacks != 1 {
				t.Fatal("stale publication committed")
			}
			tx.done()
		})
	}
}

func historicalContentResponse(f publicationFixture, u upload, id string) []byte {
	data := []byte(fmt.Sprintf(`{"id":%q,"byte_length":%d}`, id, u.Length))
	body, _ := source.Canonical(wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: u.RequestID, Incarnation: strings.Repeat("0", 64), Data: data})
	return body
}

func TestContentExpiryReplayKeepsHistoricalResponseOnlyUnderCurrentCharter(t *testing.T) {
	for _, which := range []string{"before", "at", "after", "clock-error", "changed-digest", "corrupt-result"} {
		t.Run(which, func(t *testing.T) {
			f, u, id, data := contentExpiryInput()
			u.ExpiresUnix = 1
			u.Incarnation = strings.Repeat("0", 64)
			response := historicalContentResponse(f, u, id)
			if which == "corrupt-result" {
				response = bytes.Replace(response, []byte(id), []byte("invalid"), 1)
			}
			digest := uploadDigest(f.project, id, f.state.actor, u)
			if which == "changed-digest" {
				digest = "different"
			}
			steps := []revisionSQL{{kind: "exec", fragment: "INSERT INTO codevium.requests", affected: 0},
				{kind: "row", fragment: "FROM codevium.requests", values: []any{"content:write", digest, response, 200}}}
			now := time.Unix(f.state.grant.Deadline, 0)
			if which == "before" {
				now = now.Add(-time.Nanosecond)
			} else if which == "after" {
				now = now.Add(time.Second)
			}
			if which != "changed-digest" && which != "corrupt-result" {
				clock := revisionSQL{kind: "row", fragment: "SELECT clock_timestamp()", values: []any{now}}
				if which == "clock-error" {
					clock.err = context.DeadlineExceeded
				}
				steps = append(steps, clock)
			}
			tx := f.tx(t, steps)
			body, inc, replayed, err := newServer(nil, "unused").publicationTransaction(context.Background(), tx, f.state, f.project, id, u, data)
			if which == "before" {
				if err != nil || !replayed || inc != f.state.incarnation || !bytes.Equal(body, response) {
					t.Fatal("authorized historical replay changed", err)
				}
			} else {
				category := "scope-rejected"
				if which == "clock-error" {
					category = "unavailable"
				} else if which == "changed-digest" {
					category = "body-conflict"
				} else if which == "corrupt-result" {
					category = "recovering"
				}
				revisionFault(t, err, category)
				if body != nil || inc != "" || replayed {
					t.Fatal("denied replay exposed historical response")
				}
			}
			if tx.commits != 0 || tx.rollbacks != 1 {
				t.Fatal("replay mutated or leaked transaction")
			}
			tx.done() // No new expiry/incarnation, quota or content lookup.
		})
	}
}

func TestContentExpiryReceiptQueryGuardsCommittedAndUnknownResults(t *testing.T) {
	for _, committed := range []bool{false, true} {
		for _, which := range []string{"before", "at", "after", "clock-error", "commit-error", "corrupt-result"} {
			if !committed && which == "corrupt-result" {
				continue // No committed response exists to corrupt.
			}
			t.Run(fmt.Sprintf("committed=%t/%s", committed, which), func(t *testing.T) {
				f, u, id, _ := contentExpiryInput()
				response := historicalContentResponse(f, u, id)
				if which == "corrupt-result" {
					response = bytes.Replace(response, []byte(id), []byte("invalid"), 1)
				}
				lookup := revisionSQL{kind: "row", fragment: "FROM codevium.requests", err: pgx.ErrNoRows, check: func(args []any) {
					if args[1] != f.state.actor || args[2] != u.RequestID {
						panic("receipt escaped originating principal/key")
					}
				}}
				if committed {
					lookup.err = nil
					lookup.values = []any{"content:write", response, 200}
				}
				now := time.Unix(f.state.grant.Deadline, 0)
				if which == "before" || which == "commit-error" {
					now = now.Add(-time.Nanosecond)
				} else if which == "after" {
					now = now.Add(time.Second)
				}
				clock := revisionSQL{kind: "row", fragment: "SELECT clock_timestamp()", values: []any{now}}
				if which == "clock-error" {
					clock.err = context.DeadlineExceeded
				}
				steps := []revisionSQL{lookup}
				if which != "corrupt-result" {
					steps = append(steps, clock)
				}
				tx := f.tx(t, steps)
				if which == "commit-error" {
					tx.commitErr = context.DeadlineExceeded
				}
				body, inc, err := newServer(nil, "unused").receiptTransaction(context.Background(), tx, f.state, f.project, u.RequestID)
				if which == "before" {
					var result receiptQuery
					if err != nil || inc != f.state.incarnation || source.DecodeCanonical(body, &result) != nil || result.RequestID != u.RequestID {
						t.Fatal("authorized receipt query failed", err)
					}
					if committed {
						if result.State != "committed" || !bytes.Equal(result.Response, response) || result.Status == nil || *result.Status != 200 {
							t.Fatal("committed response/status changed")
						}
					} else if result.State != "unknown" || string(result.Response) != "null" || result.Status != nil {
						t.Fatal("unknown receipt became invented success/rollback")
					}
				} else {
					category := "scope-rejected"
					if which == "clock-error" || which == "commit-error" {
						category = "unavailable"
					} else if which == "corrupt-result" {
						category = "recovering"
					}
					revisionFault(t, err, category)
					if body != nil || inc != "" {
						t.Fatal("denied query exposed response")
					}
				}
				wantCommits := 0
				if which == "before" || which == "commit-error" {
					wantCommits = 1
				}
				if tx.commits != wantCommits || tx.rollbacks != 1 {
					t.Fatal("receipt query transaction not retired")
				}
				tx.done()
			})
		}
	}
}
