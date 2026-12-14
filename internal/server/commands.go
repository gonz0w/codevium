// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

// readCommand bounds metadata independently of binary transfers. It deliberately
// does not add heartbeat to the historical SQLite command/action namespace.
func readCommand(r *http.Request) (wire.Command, error) {
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" {
		return wire.Command{}, fault(400, "invalid-envelope")
	}
	if r.ContentLength > wire.MaxCommand {
		return wire.Command{}, fault(413, "limit-exceeded")
	}
	body, e := io.ReadAll(io.LimitReader(r.Body, wire.MaxCommand+1))
	if e != nil {
		return wire.Command{}, fault(400, "invalid-body")
	}
	return wire.Parse(body)
}

// parseCommand is the default server's first-work boundary. Pilot governance,
// multi-task creation and internal worker operations have separate authority.
func parseCommand(r *http.Request) (wire.Command, error) {
	c, err := readCommand(r)
	if err != nil {
		return c, err
	}
	switch c.Action {
	case "heartbeat", "claim", "checkpoint":
	case "create-objective":
		p, err := parseCreateWorkflow(c)
		if err != nil || c.BaseRevision != nil || p.SecondTask != nil {
			return c, fault(400, "invalid-envelope")
		}
	case "publish-revision":
		if c.TaskID == nil || c.WorkerEpoch < 1 || c.ExpectedVersion < 1 {
			return c, fault(400, "invalid-envelope")
		}
	case "inspect":
		p, err := workflowInspection(c)
		if err != nil || (p.Kind != "task" && p.Kind != "revision" && p.Kind != "task-summary" && p.Kind != "history" && p.Kind != "delivery-status") {
			return c, fault(400, "invalid-envelope")
		}
	default:
		return c, fault(405, "unsupported-action")
	}
	return workflowEnvelope(c)
}

// Runners claim worker tasks through private dispatch. Their pre-existing
// heartbeat access remains subject to the task-specific authority checks.
func firstWorkPrincipal(action, class string) bool {
	switch action {
	case "create-objective":
		return class == "controller"
	case "claim", "checkpoint", "publish-revision":
		return class == "agent"
	case "inspect":
		return class == "controller" || class == "agent"
	case "heartbeat":
		return class == "agent" || class == "runner"
	default:
		return false
	}
}

func commandDigest(project, actor string, c wire.Command) string {
	body, _ := source.Canonical(struct {
		Method    string       `json:"method"`
		Route     string       `json:"route"`
		Principal string       `json:"principal"`
		Command   wire.Command `json:"command"`
	}{http.MethodPost, "/v1/projects/" + project + "/commands", actor, c})
	return source.ID("request", body)
}
func (s *Server) command(ctx context.Context, r *http.Request, project string) ([]byte, string, bool, error) {
	c, err := parseCommand(r)
	if err != nil {
		return nil, "", false, err
	}
	return s.dispatchWorkflow(ctx, r, project, c, firstWorkHTTP)
}

type heartbeatResult struct {
	TaskID         string `json:"task_id"`
	OwnerEpoch     int64  `json:"owner_epoch"`
	LeaseUntilUnix int64  `json:"lease_until_unix"`
}

func validCommandReceipt(action string, body []byte, status int, key string) bool {
	switch action {
	case "create-objective", "claim", "checkpoint", "compose", "publish-evidence", workerEnqueueAction:
		return validWorkflowReceipt(action, body, status, key)
	case workerArtifactAction:
		return validWorkerArtifactReceipt(body, status, key)
	case workerExecuteAction:
		return validWorkerResultReceipt(body, status, key)
	case "content:write":
		return validUploadReceipt(body, status, key)
	case "publish-revision":
		return validRevisionReceipt(body, status, key)
	case "heartbeat":
		// Each action has a distinct canonical result. In particular, a valid
		// upload result is not a generic command receipt envelope.
	default:
		return false
	}
	var response wire.Response
	var data heartbeatResult
	return status == 200 && source.DecodeCanonical(body, &response) == nil && response.Schema == "codevium.responses/v1" && response.RequestID == key && response.Category == "ok" &&
		source.ValidID(response.Incarnation, 64) && source.DecodeCanonical(response.Data, &data) == nil && source.ValidID(data.TaskID, 32) && data.OwnerEpoch > 0 && data.LeaseUntilUnix > 0 && response.Versions.Task > 0
}

// The production caller supplies only current heartbeat authentication. Scripted
// transaction checks do not establish native PostgreSQL or TLS qualification.
func (s *Server) heartbeatTransaction(ctx context.Context, tx pgx.Tx, state session, project string, c wire.Command) ([]byte, string, bool, error) {
	defer rollback(tx)
	digest := commandDigest(project, state.actor, c)
	tag, e := tx.Exec(ctx, `INSERT INTO codevium.requests(project_id,principal_id,action,request_id,body_digest) VALUES($1,$2,'heartbeat',$3,$4) ON CONFLICT DO NOTHING`, project, state.actor, c.RequestID, digest)
	if e != nil {
		return nil, "", false, e
	}
	if tag.RowsAffected() == 0 {
		var action, stored string
		var response []byte
		var status int
		e = tx.QueryRow(ctx, `SELECT action,body_digest,response,status FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3`, project, state.actor, c.RequestID).Scan(&action, &stored, &response, &status)
		if e != nil {
			return nil, "", false, fault(503, "recovering")
		}
		if action != "heartbeat" || stored != digest {
			return nil, "", false, fault(409, "body-conflict")
		}
		if !validCommandReceipt(action, response, status, c.RequestID) {
			return nil, "", false, fault(503, "recovering")
		}
		if e = currentReceiptCharter(ctx, tx, state); e != nil {
			return nil, "", false, e
		}
		return response, state.incarnation, true, nil
	}
	var now time.Time
	if e = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); e != nil {
		return nil, "", false, e
	}
	if state.validUntil.IsZero() || !state.validUntil.After(now) || now.Unix() >= state.grant.Deadline {
		return nil, "", false, fault(403, "scope-rejected")
	}
	if c.ExpiresUnix <= now.Unix() || c.ExpiresUnix > now.Unix()+60 {
		return nil, "", false, fault(409, "expired-request")
	}
	if *c.Incarnation != state.incarnation {
		return nil, "", false, fault(409, "stale-incarnation")
	}
	// Lock the objective before the task, in the admitted authority/object/task
	// order. A future cancellation cannot race a renewal past this shared lock.
	var objective string
	var deadline time.Time
	e = tx.QueryRow(ctx, `SELECT o.id,o.deadline FROM codevium.objectives o JOIN codevium.tasks t ON t.project_id=o.project_id AND t.objective_id=o.id WHERE t.project_id=$1 AND t.id=$2 FOR SHARE OF o`, project, *c.TaskID).Scan(&objective, &deadline)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, "", false, fault(409, "stale-owner")
	}
	if e != nil {
		return nil, "", false, e
	}
	// Acquire the task lock in a separate statement before reading mutation time.
	// Volatile predicates in UPDATE can be evaluated before waiting for an
	// unchanged locked row; they are not proof that the deadline was checked
	// after that wait. Preserve objective-before-task ordering.
	var locked string
	var taskVersion int64
	var taskBase *string
	e = tx.QueryRow(ctx, `SELECT id,version,source_revision FROM codevium.tasks WHERE project_id=$1 AND id=$2 FOR UPDATE`, project, *c.TaskID).Scan(&locked, &taskVersion, &taskBase)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, "", false, fault(409, "stale-owner")
	}
	if e != nil {
		return nil, "", false, e
	}
	if e = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); e != nil {
		return nil, "", false, e
	}
	if state.validUntil.IsZero() || !state.validUntil.After(now) || now.Unix() >= state.grant.Deadline {
		return nil, "", false, fault(403, "scope-rejected")
	}
	if c.ExpiresUnix <= now.Unix() || c.ExpiresUnix > now.Unix()+60 {
		return nil, "", false, fault(409, "expired-request")
	}
	// Renewal uses the immutable objective/checkpoint authority too. Public
	// heartbeat has no causal fields, so read those from the locked task only;
	// ownership still comes exclusively from the authenticated actor/request.
	if state.class != "agent" && state.class != "runner" {
		return nil, "", false, fault(403, "scope-rejected")
	}
	o, err := readWorkflowObjective(ctx, tx, state, project, objective, "heartbeat")
	if err != nil {
		return nil, "", false, err
	}
	authority := c
	authority.ObjectiveID, authority.ExpectedVersion, authority.BaseRevision = &objective, taskVersion, taskBase
	until := earlier(earlier(deadline, time.Unix(state.grant.Deadline, 0)), state.validUntil)
	until = earlier(until, time.Unix(o.grant.Deadline, 0))
	var paths []string
	if state.class == "runner" {
		paths, until, err = workerHeartbeatAuthority(ctx, tx, state, project, authority, o, until, now)
	} else {
		paths, _, until, err = revisionTaskAuthority(ctx, tx, project, authority, state.actor, o.grant, until, now)
	}
	if err != nil {
		return nil, "", false, err
	}
	for _, path := range paths {
		if !revisionPathAllowed(state.grant.Paths, path) {
			return nil, "", false, fault(403, "scope-rejected")
		}
	}
	deadline = until
	var lease time.Time
	var version int64
	// This transaction already owns the task row, so deadline predicates cannot
	// precede a task-row wait. Neither causal version nor checkpoint changes;
	// an exact receipt replay never reaches this new-mutation path.
	e = tx.QueryRow(ctx, `UPDATE codevium.tasks SET lease_until=LEAST(clock_timestamp()+interval '30 seconds',$5,to_timestamp($6::bigint::double precision)) WHERE project_id=$1 AND id=$2 AND owner=$3 AND owner_epoch=$4 AND state='owned' AND NOT cancelled AND lease_until>clock_timestamp() AND $5>clock_timestamp() AND to_timestamp($6::bigint::double precision)>clock_timestamp() AND $7::bigint>extract(epoch FROM clock_timestamp()) RETURNING lease_until,version`, project, *c.TaskID, state.actor, c.WorkerEpoch, deadline, state.grant.Deadline, c.ExpiresUnix).Scan(&lease, &version)
	if errors.Is(e, pgx.ErrNoRows) {
		if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			return nil, "", false, err
		}
		if state.validUntil.IsZero() || !state.validUntil.After(now) || now.Unix() >= state.grant.Deadline {
			return nil, "", false, fault(403, "scope-rejected")
		}
		if c.ExpiresUnix <= now.Unix() {
			return nil, "", false, fault(409, "expired-request")
		}
		return nil, "", false, fault(409, "stale-owner")
	}
	if e != nil {
		return nil, "", false, e
	}
	reply, e := wire.Reply(c, state.incarnation, wire.Versions{Task: version}, heartbeatResult{*c.TaskID, c.WorkerEpoch, lease.Unix()})
	if e != nil {
		return nil, "", false, e
	}
	response, e := source.Canonical(reply)
	if e != nil {
		return nil, "", false, e
	}
	// Renewal can wait on checkpoint/receipt work too. Its acknowledgment must
	// precede both the exact authority bound and the lease actually issued.
	tag, e = tx.Exec(ctx, `UPDATE codevium.requests SET response=$4,status=200 WHERE project_id=$1 AND principal_id=$2 AND request_id=$3 AND to_timestamp($5::double precision)>clock_timestamp() AND to_timestamp($5::double precision)<=clock_timestamp()+interval '60 seconds' AND $6::timestamptz>clock_timestamp()`, project, state.actor, c.RequestID, response, c.ExpiresUnix, earlier(deadline, lease))
	if e != nil {
		return nil, "", false, e
	}
	if tag.RowsAffected() != 1 {
		return nil, "", false, fault(409, "expired-authority")
	}
	if e = tx.Commit(ctx); e != nil {
		return nil, "", false, fault(503, "unresolved-request")
	}
	return response, state.incarnation, false, nil
}
