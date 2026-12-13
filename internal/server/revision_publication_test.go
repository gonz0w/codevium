// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// This scripted pgx boundary verifies the real transaction's SQL scope, ordering,
// arguments and finalization. It cannot establish PostgreSQL/RLS/COMMIT behavior.
// There are no certificates, connections, listeners, workers or external fixtures.
type revisionSQL struct {
	kind, fragment string
	values         []any
	rows           [][]any
	affected       int64
	err            error
	check          func([]any)
	makeValues     func() []any
}
type revisionTx struct {
	pgx.Tx
	t                  *testing.T
	steps              []revisionSQL
	seen               []string
	project            string
	commitErr          error
	commits, rollbacks int
}

func (tx *revisionTx) take(kind, sql string, args []any) revisionSQL {
	tx.t.Helper()
	if len(tx.steps) == 0 {
		tx.t.Fatalf("unexpected %s: %s", kind, sql)
	}
	next := tx.steps[0]
	tx.steps = tx.steps[1:]
	tx.seen = append(tx.seen, sql)
	if next.kind != kind || !strings.Contains(sql, next.fragment) {
		tx.t.Fatalf("got %s %s; expected %s %s", kind, sql, next.kind, next.fragment)
	}
	if sql != `SELECT slot FROM codevium.queue_slots WHERE project_id IS NULL ORDER BY slot LIMIT 1 FOR UPDATE SKIP LOCKED` && (!strings.Contains(sql, "clock_timestamp()") || strings.Contains(sql, "UPDATE codevium.requests")) {
		if len(args) == 0 || args[0] != tx.project {
			tx.t.Fatal("missing certificate-selected project predicate", sql, args)
		}
	}
	if next.check != nil {
		next.check(args)
	}
	return next
}
func (tx *revisionTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	s := tx.take("exec", sql, args)
	return pgconn.NewCommandTag(fmt.Sprintf("UPDATE %d", s.affected)), s.err
}
func (tx *revisionTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	s := tx.take("row", sql, args)
	if s.makeValues != nil {
		s.values = s.makeValues()
	}
	return revisionRow{tx.t, s.values, s.err}
}
func (tx *revisionTx) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	s := tx.take("rows", sql, args)
	if s.err != nil {
		return nil, s.err
	}
	return &revisionRows{t: tx.t, rows: s.rows, index: -1}, nil
}
func (tx *revisionTx) Commit(context.Context) error {
	tx.commits++
	tx.seen = append(tx.seen, "COMMIT")
	return tx.commitErr
}
func (tx *revisionTx) Rollback(context.Context) error {
	tx.rollbacks++
	tx.seen = append(tx.seen, "ROLLBACK")
	return nil
}
func (tx *revisionTx) done() {
	tx.t.Helper()
	if len(tx.steps) != 0 {
		tx.t.Fatal("unconsumed SQL", tx.steps[0].fragment)
	}
}

type revisionRow struct {
	t      *testing.T
	values []any
	err    error
}

func (r revisionRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) != len(r.values) {
		r.t.Fatalf("scan arity %d != %d", len(dest), len(r.values))
	}
	for i, v := range r.values {
		out := reflect.ValueOf(dest[i]).Elem()
		if v == nil {
			out.SetZero()
		} else {
			value := reflect.ValueOf(v)
			if !value.Type().AssignableTo(out.Type()) {
				r.t.Fatalf("scan type %v != %v", value.Type(), out.Type())
			}
			out.Set(value)
		}
	}
	return nil
}

type revisionRows struct {
	pgx.Rows
	t     *testing.T
	rows  [][]any
	index int
}

func (r *revisionRows) Next() bool { r.index++; return r.index < len(r.rows) }
func (r *revisionRows) Scan(dest ...any) error {
	return (revisionRow{r.t, r.rows[r.index], nil}).Scan(dest...)
}
func (r *revisionRows) Close()     {}
func (r *revisionRows) Err() error { return nil }

type publicationFixture struct {
	revisionFixture
	project            string
	state              session
	now                time.Time
	policyID           string
	policy, revision   []byte
	revisionID, treeID string
}

func publicationInput() publicationFixture {
	f := publicationFixture{revisionFixture: newRevisionFixture(1, []byte("source\n")), project: strings.Repeat("f", 32), now: time.Unix(1899999990, 0)}
	f.c.TaskID = nil
	f.c.WorkerEpoch = 0
	f.state = session{actor: strings.Repeat("1", 32), incarnation: *f.c.Incarnation, class: "controller", now: f.now, validUntil: f.now.Add(2 * time.Minute), actions: []string{"publish-revision"},
		grant: charter{Actions: []string{"publish-revision"}, Budget: 100, Deadline: 1900000050, Paths: []string{"."}}}
	f.policy = []byte(`{"actions":["publish-revision"],"budget":100,"deadline":1900000050,"paths":["."]}`)
	f.policyID = revisionOracleID("policy", f.policy)
	f.treeID = revisionOracleID("tree", f.manifest)
	f.revision = []byte(fmt.Sprintf(`{"change_id":%q,"dependencies":%s,"parent_id":null,"tree_id":%q}`, strings.Repeat("e", 32), f.dependencies, f.treeID))
	f.revisionID = revisionOracleID("revision", f.revision)
	return f
}
func blobSQL(id string, body []byte) []revisionSQL {
	return []revisionSQL{{kind: "row", fragment: "SELECT byte_length FROM codevium.blobs", values: []any{len(body)}, check: func(args []any) {
		if args[1] != id {
			panic("wrong independently computed blob lookup")
		}
	}},
		{kind: "row", fragment: "SELECT body FROM codevium.blobs", values: []any{body}, check: func(args []any) {
			if args[1] != id || args[2] != len(body) {
				panic("wrong bounded body lookup")
			}
		}}}
}
func (f publicationFixture) prefix() []revisionSQL {
	out := []revisionSQL{{kind: "exec", fragment: "INSERT INTO codevium.requests", affected: 1},
		{kind: "row", fragment: "SELECT clock_timestamp()", values: []any{f.now}},
		{kind: "row", fragment: "FROM codevium.objectives o", values: []any{int64(1), "running", f.now.Add(time.Minute), f.policyID, (*string)(nil)}},
		{kind: "row", fragment: "FROM codevium.policies", values: []any{f.policy}}}
	out = append(out, blobSQL(revisionOracleID("blob", f.manifest), f.manifest)...)
	out = append(out, blobSQL(revisionOracleID("blob", f.dependencies), f.dependencies)...)
	return append(out, blobSQL(revisionOracleID("blob", []byte("source\n")), []byte("source\n"))...)
}
func (f publicationFixture) suffix() []revisionSQL {
	blob := revisionOracleID("blob", []byte("source\n"))
	return []revisionSQL{
		{kind: "row", fragment: "FROM codevium.project_usage", values: []any{1}},
		{kind: "exec", fragment: "INSERT INTO codevium.changes", affected: 1},
		{kind: "row", fragment: "FROM codevium.changes", values: []any{*f.c.ObjectiveID, "bounded source change"}},
		{kind: "exec", fragment: "INSERT INTO codevium.trees", affected: 1},
		{kind: "exec", fragment: "INSERT INTO codevium.tree_entries", affected: 1},
		{kind: "row", fragment: "FROM codevium.trees", values: []any{true}},
		{kind: "rows", fragment: "FROM codevium.tree_entries", rows: [][]any{{"file0000.go", "file", 420, &blob}}},
		{kind: "exec", fragment: "INSERT INTO codevium.revisions", affected: 1, check: func(args []any) {
			if args[1] != f.revisionID || args[3] != f.treeID || !bytes.Equal(args[5].([]byte), f.revision) {
				panic("revision differed from independent literal-byte oracle")
			}
		}},
		{kind: "row", fragment: "FROM codevium.revisions", values: []any{true}},
		{kind: "rows", fragment: "FROM codevium.revision_dependencies", rows: [][]any{}},
		{kind: "exec", fragment: "UPDATE codevium.project_usage", affected: 1, check: func(args []any) {
			if args[1] != int64(len(f.manifest)+len(f.revision)) {
				panic("incorrect new metadata charge")
			}
		}},
		{kind: "exec", fragment: "UPDATE codevium.requests", affected: 1, check: func(args []any) {
			if args[1] != f.state.actor || args[2] != f.c.RequestID || args[4] != f.c.ExpiresUnix {
				panic("receipt actor/key/deadline scope")
			}
		}},
	}
}
func (f publicationFixture) tx(t *testing.T, steps []revisionSQL) *revisionTx {
	return &revisionTx{t: t, project: f.project, steps: steps}
}
func revisionFault(t *testing.T, err error, category string) {
	t.Helper()
	var f *wire.Fault
	if !errors.As(err, &f) || f.Category != category {
		t.Fatalf("got %v, expected classified %s", err, category)
	}
}

func TestRevisionTransactionCanonicalAtomicReceiptAndNoPromotion(t *testing.T) {
	f := publicationInput()
	tx := f.tx(t, append(f.prefix(), f.suffix()...))
	s := newServer(nil, "unused")
	body, inc, replay, err := s.revisionTransaction(context.Background(), tx, f.state, f.project, f.c)
	if err != nil || replay || inc != f.state.incarnation || !validRevisionReceipt(body, 200, f.c.RequestID) {
		t.Fatal("publication failed", err)
	}
	var response wire.Response
	_ = source.DecodeCanonical(body, &response)
	expected := fmt.Sprintf(`{"change_id":%q,"revision_id":%q,"tree_id":%q}`, strings.Repeat("e", 32), f.revisionID, f.treeID)
	if string(response.Data) != expected || response.Versions.Objective != 1 || response.Versions.Task != 0 {
		t.Fatal("literal independent publication oracle differs")
	}
	if tx.commits != 1 || tx.rollbacks != 1 || s.reserved != 0 {
		t.Fatal("transaction/admission lifetime", tx.commits, tx.rollbacks, s.reserved)
	}
	for _, sql := range tx.seen {
		if strings.Contains(sql, "UPDATE codevium.objectives") || strings.Contains(sql, "INSERT INTO codevium.acceptances") || strings.Contains(sql, "UPDATE codevium.tasks") || strings.Contains(sql, "change_heads") {
			t.Fatal("publication changed acceptance/work or invented source-head semantics", sql)
		}
	}
	tx.done()
}

func TestRevisionTransactionReplayPrecedesExpiryIncarnationTaskAndAllocation(t *testing.T) {
	f := publicationInput()
	f.c.ExpiresUnix = 1
	old := strings.Repeat("0", 64)
	f.c.Incarnation = &old
	task := strings.Repeat("2", 32)
	f.c.TaskID = &task
	f.c.ExpectedVersion = 999
	data := []byte(fmt.Sprintf(`{"change_id":%q,"revision_id":%q,"tree_id":%q}`, strings.Repeat("e", 32), f.revisionID, f.treeID))
	body, _ := source.Canonical(wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: f.c.RequestID, Incarnation: old, Data: data})
	tx := f.tx(t, []revisionSQL{{kind: "exec", fragment: "INSERT INTO codevium.requests", affected: 0},
		{kind: "row", fragment: "FROM codevium.requests", values: []any{"publish-revision", revisionRequestDigest(f.project, f.state.actor, f.c), body, 200}},
		{kind: "row", fragment: "SELECT clock_timestamp()", values: []any{f.now}}})
	s := newServer(nil, "unused")
	if !s.reserve(source.MaxSourceBytes) {
		t.Fatal("fixture slot")
	}
	got, inc, replayed, err := s.revisionTransaction(context.Background(), tx, f.state, f.project, f.c)
	if err != nil || !replayed || !bytes.Equal(got, body) || inc != f.state.incarnation || tx.commits != 0 || tx.rollbacks != 1 {
		t.Fatal("historical receipt could not resolve", err)
	}
	if s.reserved != 8*source.MaxSourceBytes {
		t.Fatal("replay touched another request's reservation")
	}
	tx.done()
}

func TestRevisionReplayRechecksCharterExpiryAfterReceiptWait(t *testing.T) {
	for _, which := range []string{"before-deadline", "at-deadline", "after-deadline", "clock-unavailable"} {
		t.Run(which, func(t *testing.T) {
			f := publicationInput()
			// These historical mutation preconditions must never prevent replay.
			f.c.ExpiresUnix = 1
			old := strings.Repeat("0", 64)
			f.c.Incarnation = &old
			task := strings.Repeat("2", 32)
			f.c.TaskID = &task
			f.c.ExpectedVersion = 999
			data := []byte(fmt.Sprintf(`{"change_id":%q,"revision_id":%q,"tree_id":%q}`, strings.Repeat("e", 32), f.revisionID, f.treeID))
			body, _ := source.Canonical(wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: f.c.RequestID, Incarnation: old, Data: data})
			now := time.Unix(f.state.grant.Deadline, 0)
			clock := revisionSQL{kind: "row", fragment: "SELECT clock_timestamp()"}
			switch which {
			case "before-deadline":
				now = now.Add(-time.Nanosecond)
			case "after-deadline":
				now = now.Add(time.Second)
			case "clock-unavailable":
				clock.err = context.DeadlineExceeded
			}
			clock.values = []any{now}
			tx := f.tx(t, []revisionSQL{
				{kind: "exec", fragment: "INSERT INTO codevium.requests", affected: 0},
				{kind: "row", fragment: "FROM codevium.requests", values: []any{"publish-revision", revisionRequestDigest(f.project, f.state.actor, f.c), body, 200}},
				clock,
			})
			s := newServer(nil, "unused")
			got, inc, replayed, err := s.revisionTransaction(context.Background(), tx, f.state, f.project, f.c)
			if which == "before-deadline" {
				if err != nil || !replayed || !bytes.Equal(got, body) || inc != f.state.incarnation {
					t.Fatal("current authority could not resolve historical receipt", err)
				}
			} else {
				category := "scope-rejected"
				if which == "clock-unavailable" {
					category = "unavailable"
				}
				revisionFault(t, err, category)
				if got != nil || inc != "" || replayed {
					t.Fatal("expired or unobserved authority exposed receipt")
				}
			}
			if tx.commits != 0 || tx.rollbacks != 1 || s.reserved != 0 {
				t.Fatal("replay changed writes or leaked admission")
			}
			tx.done() // No task/objective/content query or new-mutation expiry check.
		})
	}
}

func TestRevisionTransactionChangedReplayAndCurrentAuthorityDeny(t *testing.T) {
	for _, which := range []string{"changed-body", "current-action"} {
		t.Run(which, func(t *testing.T) {
			f := publicationInput()
			s := newServer(nil, "unused")
			var steps []revisionSQL
			category := "scope-rejected"
			if which == "changed-body" {
				category = "body-conflict"
				steps = []revisionSQL{{kind: "exec", fragment: "INSERT INTO codevium.requests", affected: 0}, {kind: "row", fragment: "FROM codevium.requests", values: []any{"publish-revision", "different", []byte("unused"), 200}}}
			} else {
				f.state.actions = []string{}
			}
			tx := f.tx(t, steps)
			_, _, _, err := s.revisionTransaction(context.Background(), tx, f.state, f.project, f.c)
			revisionFault(t, err, category)
			if tx.commits != 0 || tx.rollbacks != 1 || s.reserved != 0 {
				t.Fatal("denial committed/leaked")
			}
			tx.done()
		})
	}
}

func TestRevisionTransactionFailuresRollbackReservationAndAllWrites(t *testing.T) {
	for _, which := range []string{"foreign-manifest", "content-hash", "accepted-base", "change-conflict", "entry-corruption", "revision-corruption", "quota", "expired-after-wait", "commit-unknown"} {
		t.Run(which, func(t *testing.T) {
			f := publicationInput()
			steps := append(f.prefix(), f.suffix()...)
			category := "recovering"
			commitErr := error(nil)
			switch which {
			case "foreign-manifest":
				steps = steps[:5]
				steps[4].values = nil
				steps[4].err = pgx.ErrNoRows
				category = "scope-rejected"
			case "content-hash":
				steps = steps[:10]
				steps[9].values = []any{[]byte("changed")}
			case "accepted-base":
				foreign := strings.Repeat("2", 64)
				steps = steps[:3]
				steps[2].values[4] = &foreign
				category = "stale-base"
			case "change-conflict":
				steps = steps[:13]
				steps[12].values = []any{strings.Repeat("2", 32), "foreign intent"}
				category = "change-conflict"
			case "entry-corruption":
				steps = steps[:17]
				steps[16].rows = [][]any{}
			case "revision-corruption":
				steps = steps[:19]
				steps[18].values = []any{false}
			case "quota":
				steps = steps[:21]
				steps[20].affected = 0
				category = "project-quota"
			case "expired-after-wait":
				steps[21].affected = 0
				category = "expired-authority"
			case "commit-unknown":
				commitErr = errors.New("lost COMMIT transport acknowledgement")
				category = "unresolved-request"
			}
			tx := f.tx(t, steps)
			tx.commitErr = commitErr
			s := newServer(nil, "unused")
			body, _, _, err := s.revisionTransaction(context.Background(), tx, f.state, f.project, f.c)
			revisionFault(t, err, category)
			if body != nil || tx.rollbacks != 1 || s.reserved != 0 || tx.commits != map[bool]int{false: 0, true: 1}[which == "commit-unknown"] {
				t.Fatal("failure acknowledged or skipped cleanup")
			}
			tx.done()
		})
	}
}

func TestRevisionRequestDigestBindsFullNormalizedCommandRouteAndActor(t *testing.T) {
	f := publicationInput()
	a := revisionRequestDigest(f.project, f.state.actor, f.c)
	for _, change := range []func(*publicationFixture){func(v *publicationFixture) { v.project = strings.Repeat("2", 32) }, func(v *publicationFixture) { v.state.actor = strings.Repeat("2", 32) }, func(v *publicationFixture) { v.c.ExpectedVersion++ }, func(v *publicationFixture) { v.c.ExpiresUnix++ }, func(v *publicationFixture) {
		v.c.Payload = bytes.Replace(v.c.Payload, []byte("bounded source change"), []byte("different intent"), 1)
	}} {
		v := f
		change(&v)
		if revisionRequestDigest(v.project, v.state.actor, v.c) == a {
			t.Fatal("semantic body/actor/route change retained receipt digest")
		}
	}
}

func taskPublicationSQL(f publicationFixture, paths string, budget int) ([]revisionSQL, string) {
	body := []byte(fmt.Sprintf(`{"candidate":null,"context":{},"grant":{"actions":["publish-revision"],"budget":%d,"deadline":1900000040,"paths":%s},"reads":[],"role":"source","schema":"codevium.checkpoint/v1"}`, budget, paths))
	id := revisionOracleID("blob", body)
	owner := f.state.actor
	lease := f.now.Add(25 * time.Second)
	steps := []revisionSQL{{kind: "row", fragment: "FROM codevium.tasks", values: []any{(*string)(nil), "agent", "owned", &owner, int64(1), int64(1), &lease, (*string)(nil), &id, false}, check: func(args []any) {
		if args[1] != *f.c.ObjectiveID || args[2] != *f.c.TaskID {
			panic("task/objective reference scope")
		}
	}}}
	return append(steps, blobSQL(id, body)...), id
}

func TestRevisionTransactionOwnedTaskAndCancelledLineage(t *testing.T) {
	for _, which := range []string{"owned", "wrong-owner", "wrong-epoch", "expired-owner", "stale-version", "stale-task-base", "cancelled-leaf", "cancelled-parent", "lineage-cycle", "expanded-grant", "task-path", "unused-overbroad-leaf"} {
		t.Run(which, func(t *testing.T) {
			f := publicationInput()
			task := strings.Repeat("c", 32)
			f.c.TaskID = &task
			f.c.WorkerEpoch = 1
			f.state.class = "agent"
			paths, budget := "[\".\"]", 100
			if which == "task-path" {
				paths = "[\"src\"]"
			}
			if which == "unused-overbroad-leaf" {
				// Actual proposal path is allowed by both grants. The UNUSED
				// additional delegation path is what invalidates this checkpoint.
				paths = "[\"file0000.go\",\"other\"]"
				f.state.grant.Paths = []string{"file0000.go"}
			}
			if which == "expanded-grant" {
				budget = 101
			}
			taskSteps, _ := taskPublicationSQL(f, paths, budget)
			category := "stale-owner"
			switch which {
			case "wrong-owner":
				owner := strings.Repeat("2", 32)
				taskSteps[0].values[3] = &owner
			case "wrong-epoch":
				taskSteps[0].values[4] = int64(2)
			case "expired-owner":
				past := f.now.Add(-time.Second)
				taskSteps[0].values[6] = &past
			case "stale-version":
				taskSteps[0].values[5] = int64(2)
				category = "stale-version"
			case "stale-task-base":
				base := strings.Repeat("2", 64)
				taskSteps[0].values[7] = &base
				category = "stale-base"
			case "cancelled-leaf":
				taskSteps = taskSteps[:1]
				taskSteps[0].values[9] = true
				category = "scope-rejected"
			case "cancelled-parent":
				parent := strings.Repeat("2", 32)
				taskSteps[0].values[0] = &parent
				taskSteps = append(taskSteps, revisionSQL{kind: "row", fragment: "FROM codevium.tasks", values: []any{(*string)(nil), "agent", "cancelled", (*string)(nil), int64(0), int64(1), (*time.Time)(nil), (*string)(nil), (*string)(nil), true}})
				category = "scope-rejected"
			case "lineage-cycle":
				taskSteps[0].values[0] = &task
				category = "recovering"
			case "expanded-grant":
				category = "recovering"
			case "task-path":
				category = "scope-rejected"
			case "unused-overbroad-leaf":
				category = "scope-rejected"
			}
			prefix := f.prefix()
			steps := append(append([]revisionSQL{}, prefix[:4]...), taskSteps...)
			if which == "owned" {
				steps = append(steps, prefix[4:]...)
				steps = append(steps, f.suffix()...)
			}
			if which == "task-path" {
				steps = append(steps, prefix[4:8]...)
			} // Denied before current content loading/writes.
			tx := f.tx(t, steps)
			s := newServer(nil, "unused")
			body, _, _, err := s.revisionTransaction(context.Background(), tx, f.state, f.project, f.c)
			if which == "owned" {
				if err != nil || tx.commits != 1 || !validRevisionReceipt(body, 200, f.c.RequestID) {
					t.Fatal("owned task failed", err)
				}
			} else {
				revisionFault(t, err, category)
				if body != nil || tx.commits != 0 {
					t.Fatal("stale/denied task acknowledged")
				}
			}
			if tx.rollbacks != 1 || s.reserved != 0 {
				t.Fatal("task denial leaked transaction/admission")
			}
			tx.done()
		})
	}
}

func TestRevisionTransactionExpiredBodyAndCorruptReuseNeverSucceed(t *testing.T) {
	f := publicationInput()
	f.c.ExpiresUnix = f.now.Unix()
	tx := f.tx(t, f.prefix()[:2])
	s := newServer(nil, "unused")
	_, _, _, err := s.revisionTransaction(context.Background(), tx, f.state, f.project, f.c)
	revisionFault(t, err, "expired-request")
	tx.done()
	for _, which := range []string{"tree-body", "extra-dependency", "malformed-receipt"} {
		t.Run(which, func(t *testing.T) {
			f := publicationInput()
			steps := append(f.prefix(), f.suffix()...)
			switch which {
			case "tree-body":
				steps = steps[:16]
				steps[15].values = []any{false}
			case "extra-dependency":
				steps = steps[:20]
				steps[19].rows = [][]any{{strings.Repeat("2", 64)}}
			case "malformed-receipt":
				steps = []revisionSQL{{kind: "exec", fragment: "INSERT INTO codevium.requests", affected: 0}, {kind: "row", fragment: "FROM codevium.requests", values: []any{"publish-revision", revisionRequestDigest(f.project, f.state.actor, f.c), []byte(`{}`), 200}}}
			}
			tx := f.tx(t, steps)
			s := newServer(nil, "unused")
			_, _, _, err := s.revisionTransaction(context.Background(), tx, f.state, f.project, f.c)
			revisionFault(t, err, "recovering")
			if tx.commits != 0 || tx.rollbacks != 1 || s.reserved != 0 {
				t.Fatal("corrupt stored state acknowledged/leaked")
			}
			tx.done()
		})
	}
}

func TestRevisionTransactionEqualImmutableObjectsDoNotChargeTwice(t *testing.T) {
	f := publicationInput()
	steps := f.prefix()
	suffix := f.suffix()
	suffix[1].affected = 0
	suffix[3].affected = 0
	suffix[7].affected = 0
	for i, step := range suffix {
		if i != 4 && i != 10 {
			steps = append(steps, step)
		}
	}
	tx := f.tx(t, steps)
	s := newServer(nil, "unused")
	_, _, _, err := s.revisionTransaction(context.Background(), tx, f.state, f.project, f.c)
	if err != nil || tx.commits != 1 || s.reserved != 0 {
		t.Fatal("equal stored source rejected/charged", err)
	}
	tx.done()
}

func TestRevisionBlobBoundCheckedBeforeDriverAllocation(t *testing.T) {
	f := publicationInput()
	blob := strings.Repeat("2", 64)
	tx := f.tx(t, []revisionSQL{{kind: "row", fragment: "SELECT byte_length FROM codevium.blobs", values: []any{source.ServerMaxFileBytes + 1}}})
	if _, err := revisionBlob(context.Background(), tx, f.project, blob, source.ServerMaxFileBytes); err == nil {
		t.Fatal("oversize blob body was admitted")
	}
	tx.done() // Any body query would be an unexpected pgx call.
}

func TestRevisionCommandEquivalentPayloadOrderAndStrictUnknownField(t *testing.T) {
	f := publicationInput()
	first, _, err := revisionCommand(f.c)
	if err != nil {
		t.Fatal(err)
	}
	f.c.Payload = []byte(fmt.Sprintf(`{"tree_id":%q,"parent_id":null,"manifest_blob":%q,"intent":"bounded source change","dependencies_blob":%q,"change_id":%q}`, f.treeID, revisionOracleID("blob", f.manifest), revisionOracleID("blob", f.dependencies), strings.Repeat("e", 32)))
	second, _, err := revisionCommand(f.c)
	if err != nil || revisionRequestDigest(f.project, f.state.actor, first) != revisionRequestDigest(f.project, f.state.actor, second) {
		t.Fatal("equivalent object order changed request identity", err)
	}
	f.c.Payload = append([]byte(`{"unexpected":0,`), f.c.Payload[1:]...)
	if _, _, err = revisionCommand(f.c); err == nil {
		t.Fatal("unknown publication payload accepted")
	}
}

func TestRevisionPublicationStagesTwoMaximumTreesWithoutRetainingCallerBodies(t *testing.T) {
	// The fake driver generates a body only when its bounded SELECT is scanned;
	// fixture scripts retain no 64 MiB parent/proposal input map. Each stage contains
	//32 DISTINCT1MiB blobs, not repeated references to one small backing slice.
	f := publicationInput()
	makeTree := func(seed byte) (source.Tree, []byte, []revisionSQL) {
		var tree source.Tree
		var entries []string
		var steps []revisionSQL
		for i := range 32 {
			value := seed + byte(i)
			id := revisionOracleID("blob", bytes.Repeat([]byte{value}, 1<<20))
			p := fmt.Sprintf("file%04d.go", i)
			tree = append(tree, source.Entry{Blob: &id, Kind: "file", Mode: 420, Path: p})
			entries = append(entries, fmt.Sprintf(`{"blob":%q,"kind":"file","mode":420,"path":%q}`, id, p))
			steps = append(steps, revisionSQL{kind: "row", fragment: "SELECT byte_length FROM codevium.blobs", values: []any{1 << 20}},
				revisionSQL{kind: "row", fragment: "SELECT body FROM codevium.blobs", makeValues: func() []any { return []any{bytes.Repeat([]byte{value}, 1<<20)} }})
		}
		return tree, []byte("[" + strings.Join(entries, ",") + "]"), steps
	}
	parent, parentManifest, parentSteps := makeTree(0)
	current, currentManifest, currentSteps := makeTree(64)
	makeDeps := func(previous source.Tree) []byte {
		reads, writes := []string{}, []string{}
		for i, e := range current {
			preimage := fmt.Sprintf(`{"blob":null,"exists":false,"kind":null,"members":[],"mode":null,"path":%q}`, e.Path)
			if previous != nil {
				preimage = fmt.Sprintf(`{"blob":%q,"exists":true,"kind":"file","members":[],"mode":420,"path":%q}`, *previous[i].Blob, e.Path)
			}
			reads = append(reads, fmt.Sprintf(`{"path":%q,"version":%q}`, e.Path, revisionOracleID("read", []byte(preimage))))
			writes = append(writes, fmt.Sprintf("%q", e.Path))
		}
		return []byte(`{"reads":[` + strings.Join(reads, ",") + `],"revisions":[],"writes":[` + strings.Join(writes, ",") + `]}`)
	}
	parentBody := []byte(fmt.Sprintf(`{"change_id":%q,"dependencies":%s,"parent_id":null,"tree_id":%q}`, strings.Repeat("3", 32), makeDeps(nil), revisionOracleID("tree", parentManifest)))
	parentID := revisionOracleID("revision", parentBody)
	f.c.BaseRevision = &parentID
	f.manifest = currentManifest
	f.dependencies = makeDeps(parent)
	f.bind()
	prepared, err := prepareRevisionMetadata(f.c, f.manifest, f.dependencies, parentBody, parentManifest)
	if err != nil {
		t.Fatal("full admitted metadata profile rejected", err)
	}
	tx := f.tx(t, append(parentSteps, currentSteps...))
	s := newServer(nil, "unused")
	if !s.reserve(source.MaxSourceBytes) {
		t.Fatal("fixture full aggregate slot")
	}
	defer s.unreserve(source.MaxSourceBytes)
	if err = verifyRevisionTree(context.Background(), tx, f.project, parent); err != nil {
		t.Fatal("32 MiB parent stage rejected", err)
	}
	// Parent content map has been explicitly cleared by the real helper's defer.
	if len(tx.steps) != 64 {
		t.Fatal("parent stage crossed into proposal content")
	}
	if err = verifyRevisionTree(context.Background(), tx, f.project, prepared.tree); err != nil {
		t.Fatal("32 MiB proposal stage rejected", err)
	}
	tx.done()
	if s.reserved != 256<<20 {
		t.Fatal("two staged trees required more than one admitted aggregate slot")
	}
}

func TestRevisionTreeRejectsThirtyThirdDistinctBodyBeforeLoading(t *testing.T) {
	f := publicationInput()
	var tree source.Tree
	var steps []revisionSQL
	for i := range 33 {
		value := byte(i)
		id := revisionOracleID("blob", bytes.Repeat([]byte{value}, 1<<20))
		tree = append(tree, source.Entry{Blob: &id, Kind: "file", Mode: 420, Path: fmt.Sprintf("file%04d.go", i)})
		steps = append(steps, revisionSQL{kind: "row", fragment: "SELECT byte_length FROM codevium.blobs", values: []any{1 << 20}})
		if i < 32 {
			steps = append(steps, revisionSQL{kind: "row", fragment: "SELECT body FROM codevium.blobs", makeValues: func() []any { return []any{bytes.Repeat([]byte{value}, 1<<20)} }})
		}
	}
	tx := f.tx(t, steps)
	err := verifyRevisionTree(context.Background(), tx, f.project, tree)
	revisionFault(t, err, "content-limit")
	tx.done()
	if !strings.Contains(tx.seen[len(tx.seen)-1], "SELECT byte_length") {
		t.Fatal("over-budget body query occurred")
	}
}

func TestRevisionTransactionParentAndCausalReferencesStayInProjectObjective(t *testing.T) {
	for _, which := range []string{"valid-parent-and-causal", "foreign-parent", "corrupt-parent", "foreign-tree", "corrupt-parent-content", "foreign-causal", "corrupt-causal"} {
		t.Run(which, func(t *testing.T) {
			f := publicationInput()
			oldContent := []byte("old source\n")
			oldBlob := revisionOracleID("blob", oldContent)
			oldManifest := []byte(fmt.Sprintf(`[{"blob":%q,"kind":"file","mode":420,"path":"file0000.go"}]`, oldBlob))
			oldTree := revisionOracleID("tree", oldManifest)
			oldChange := strings.Repeat("3", 32)
			oldBody := []byte(fmt.Sprintf(`{"change_id":%q,"dependencies":%s,"parent_id":null,"tree_id":%q}`, oldChange, f.dependencies, oldTree))
			parentID := revisionOracleID("revision", oldBody)
			f.c.BaseRevision = &parentID
			preimage := fmt.Sprintf(`{"blob":%q,"exists":true,"kind":"file","members":[],"mode":420,"path":"file0000.go"}`, oldBlob)
			f.dependencies = []byte(fmt.Sprintf(`{"reads":[{"path":"file0000.go","version":%q}],"revisions":[%q],"writes":["file0000.go"]}`, revisionOracleID("read", []byte(preimage)), parentID))
			f.bind()
			f.revision = []byte(fmt.Sprintf(`{"change_id":%q,"dependencies":%s,"parent_id":%q,"tree_id":%q}`, strings.Repeat("e", 32), f.dependencies, parentID, f.treeID))
			f.revisionID = revisionOracleID("revision", f.revision)
			prefix := f.prefix()
			prefix[2].values[4] = &parentID
			checkReference := func(args []any) {
				if args[1] != *f.c.ObjectiveID || args[2] != parentID {
					t.Fatal("foreign objective/reference scope")
				}
			}
			parent := revisionSQL{kind: "row", fragment: "c.project_id=$1 AND c.objective_id=$2 AND r.id=$3", values: []any{oldBody, oldChange, oldTree, (*string)(nil)}, check: checkReference}
			parentSteps := []revisionSQL{parent, {kind: "row", fragment: "FROM codevium.trees", values: []any{oldManifest}}}
			parentSteps = append(parentSteps, blobSQL(oldBlob, oldContent)...)
			steps := append(append([]revisionSQL{}, prefix[:8]...), parentSteps...)
			category := "recovering"
			switch which {
			case "foreign-parent":
				steps = steps[:9]
				steps[8].values = nil
				steps[8].err = pgx.ErrNoRows
				category = "scope-rejected"
			case "corrupt-parent":
				steps = steps[:9]
				steps[8].values = append([]any(nil), steps[8].values...)
				steps[8].values[0] = []byte(`{}`)
			case "foreign-tree":
				steps = steps[:10]
				steps[9].values = nil
				steps[9].err = pgx.ErrNoRows
				category = "scope-rejected"
			case "corrupt-parent-content":
				steps[11].values = []any{[]byte("mismatch")}
			default:
				steps = append(steps, prefix[8:]...)
				causal := parent
				if which == "foreign-causal" {
					causal.values = nil
					causal.err = pgx.ErrNoRows
					category = "scope-rejected"
				}
				if which == "corrupt-causal" {
					causal.values = append([]any(nil), causal.values...)
					causal.values[0] = []byte(`{}`)
				}
				steps = append(steps, causal)
				if which == "valid-parent-and-causal" {
					suffix := f.suffix()
					suffix[9].rows = [][]any{{parentID}}
					for i, step := range suffix {
						steps = append(steps, step)
						if i == 7 {
							steps = append(steps, revisionSQL{kind: "exec", fragment: "INSERT INTO codevium.revision_dependencies", affected: 1, check: func(args []any) {
								if args[1] != f.revisionID || args[2] != parentID {
									t.Fatal("incorrect durable dependency edge")
								}
							}})
						}
					}
				}
			}
			tx := f.tx(t, steps)
			s := newServer(nil, "unused")
			body, _, _, err := s.revisionTransaction(context.Background(), tx, f.state, f.project, f.c)
			if which == "valid-parent-and-causal" {
				if err != nil || tx.commits != 1 || !validRevisionReceipt(body, 200, f.c.RequestID) {
					t.Fatal("valid accepted-parent/durable causal reference rejected", err)
				}
			} else {
				revisionFault(t, err, category)
				if body != nil || tx.commits != 0 {
					t.Fatal("invalid reference acknowledged")
				}
			}
			if tx.rollbacks != 1 || s.reserved != 0 {
				t.Fatal("reference failure leaked transaction/allocation")
			}
			tx.done()
		})
	}
}
