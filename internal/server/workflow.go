// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type initialWorkflowTask struct {
	ID         string             `json:"id"`
	Checkpoint revisionCheckpoint `json:"checkpoint"`
}
type createWorkflowPayload struct {
	Budget      int64                `json:"budget"`
	Deadline    int64                `json:"deadline"`
	InitialTask initialWorkflowTask  `json:"initial_task"`
	SecondTask  *initialWorkflowTask `json:"second_task,omitempty"`
}
type createdWorkflow struct {
	ObjectiveID  string               `json:"objective_id"`
	TaskID       string               `json:"task_id"`
	CheckpointID string               `json:"checkpoint_id"`
	SecondTask   *createdWorkflowTask `json:"second_task,omitempty"`
}
type createdWorkflowTask struct {
	TaskID       string `json:"task_id"`
	CheckpointID string `json:"checkpoint_id"`
}
type workflowTask struct {
	ObjectiveID    string             `json:"objective_id"`
	TaskID         string             `json:"task_id"`
	State          string             `json:"state"`
	Owner          *string            `json:"owner"`
	OwnerEpoch     int64              `json:"owner_epoch"`
	Version        int64              `json:"version"`
	LeaseUntilUnix int64              `json:"lease_until_unix"`
	SourceRevision *string            `json:"source_revision"`
	CheckpointID   string             `json:"checkpoint_id"`
	Checkpoint     revisionCheckpoint `json:"checkpoint"`
	Attempts       int                `json:"attempts"`
	Cancelled      bool               `json:"cancelled"`
	lease          *time.Time
	kind           string
}
type workflowObjective struct {
	version  int64
	state    string
	deadline time.Time
	accepted *string
	grant    charter
}

// Compare normalized typed bytes with normalized input at every nesting level.
// This retains arbitrary context JSON while rejecting nested case aliases,
// omitted explicit nulls and fields defaulted silently by encoding/json.
func parseCreateWorkflow(c wire.Command) (createWorkflowPayload, error) {
	var p createWorkflowPayload
	original, inputErr := wire.Normalize(c.Payload)
	if inputErr != nil || json.Unmarshal(original, &p) != nil {
		return p, fault(400, "invalid-envelope")
	}
	encoded, err := source.Canonical(p)
	if err != nil {
		return p, fault(400, "invalid-envelope")
	}
	typed, err := wire.Normalize(encoded)
	if err != nil || inputErr != nil || !bytes.Equal(typed, original) {
		return p, fault(400, "invalid-envelope")
	}
	return p, nil
}

func validInitialTask(t initialWorkflowTask) bool {
	return source.ValidID(t.ID, 32) && validWorkflowCheckpoint(t.Checkpoint) && t.Checkpoint.Candidate == nil && len(t.Checkpoint.Reads) == 0
}

func validWorkflowCheckpoint(cp revisionCheckpoint) bool {
	if cp.Schema != "codevium.checkpoint/v1" || len(cp.Role) < 1 || len(cp.Role) > 128 || strings.ContainsRune(cp.Role, 0) ||
		!validRevisionGrant(cp.Grant) || cp.Grant.Budget < 1 || len(cp.Grant.Actions) == 0 || len(cp.Grant.Paths) == 0 ||
		len(cp.Context) == 0 || bytes.Equal(bytes.TrimSpace(cp.Context), []byte("null")) || cp.Reads == nil ||
		(cp.Candidate != nil && !source.ValidID(*cp.Candidate, 64)) {
		return false
	}
	if _, err := wire.Normalize(cp.Context); err != nil {
		return false
	}
	for _, read := range cp.Reads {
		if !source.ValidPath(read.Path) || !source.ValidID(read.Version, 64) {
			return false
		}
	}
	return true
}

// The staged recovery fixture and both local modes share this HTTP allowlist.
// workflowEnvelope also validates internal worker commands. Validating such
// a command must never expose it over the pilot or first-work HTTP routes.
func parseWorkflowCommand(r *http.Request) (wire.Command, error) {
	c, err := readCommand(r)
	if err != nil {
		return c, err
	}
	switch c.Action {
	case "create-objective", "claim", "checkpoint", "publish-revision", "inspect", "heartbeat", "compose", "publish-evidence":
		return workflowEnvelope(c)
	default:
		return c, fault(405, "unsupported-action")
	}
}

func workflowEnvelope(c wire.Command) (wire.Command, error) {
	b, err := source.Canonical(c)
	if err != nil {
		return c, fault(400, "invalid-envelope")
	}
	c, err = wire.Parse(b)
	if err != nil {
		return c, err
	}
	if c.Incarnation == nil {
		return c, fault(400, "invalid-envelope")
	}
	switch c.Action {
	case "compose", "publish-evidence":
		return c, parseGoverning(c)
	case workerEnqueueAction:
		_, err = parseWorkerEnqueue(c)
		return c, err
	case "heartbeat":
		if c.TaskID == nil || c.WorkerEpoch < 1 || c.ExpectedVersion != 0 || c.ObjectiveID != nil || c.BaseRevision != nil {
			return c, fault(400, "invalid-envelope")
		}
		if _, e := wire.Payload[struct{}](c); e != nil {
			return c, e
		}
	case "create-objective":
		p, e := parseCreateWorkflow(c)
		if e != nil || c.ObjectiveID == nil || c.TaskID != nil || c.ExpectedVersion != 0 || c.WorkerEpoch != 0 ||
			p.Budget < 1 || p.Deadline < 1 || !validInitialTask(p.InitialTask) || (p.SecondTask != nil && (!validInitialTask(*p.SecondTask) || p.SecondTask.ID == p.InitialTask.ID)) {
			return c, fault(400, "invalid-envelope")
		}
	case "claim", "checkpoint":
		if c.ObjectiveID == nil || c.TaskID == nil || c.ExpectedVersion < 1 || c.WorkerEpoch < 0 {
			return c, fault(400, "invalid-envelope")
		}
		if c.Action == "claim" {
			if _, e := wire.Payload[struct{}](c); e != nil {
				return c, e
			}
		} else {
			if c.WorkerEpoch < 1 || checkpointContext(c) == nil {
				return c, fault(400, "invalid-envelope")
			}
		}
	case "inspect":
		p, e := workflowInspection(c)
		if e != nil || c.ObjectiveID == nil || c.TaskID != nil || c.BaseRevision != nil || c.ExpectedVersion != 0 || c.WorkerEpoch != 0 ||
			p.Offset != 0 || p.ID == nil || !validInspectionID(p.Kind, *p.ID, *c.ObjectiveID) {
			return c, fault(400, "invalid-envelope")
		}
	case "publish-revision":
		c, _, err = revisionCommand(c)
		return c, err
	default:
		return c, fault(405, "unsupported-action")
	}
	return c, nil
}

// This wider entry point stays confined to the pilot handlers and staged fixture.
func (s *Server) workflow(ctx context.Context, r *http.Request, project string) ([]byte, string, bool, error) {
	c, err := parseWorkflowCommand(r)
	if err != nil {
		return nil, "", false, err
	}
	return s.dispatchWorkflow(ctx, r, project, c, pilotHTTP)
}

type workflowOrigin uint8

const (
	firstWorkHTTP workflowOrigin = iota
	pilotHTTP
	internalWorker
)

// Only a transaction known to have aborted can be retried. Every attempt
// reauthenticates. An ambiguous COMMIT must be resolved by its receipt.
func (s *Server) dispatchWorkflow(ctx context.Context, r *http.Request, project string, c wire.Command, origin workflowOrigin) (result []byte, incarnation string, replay bool, err error) {
	if c.Action == "publish-revision" {
		defer func() {
			if label := publicationFailure(err); label != "" {
				log.Print("publication failure: ", label)
			}
		}()
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, "", false, fault(401, "identity-rejected")
	}
	for attempt := 0; attempt < 3; attempt++ {
		body, inc, replayed, e := s.workflowCommand(ctx, r.TLS.PeerCertificates, project, c, origin)
		var pg *pgconn.PgError
		if errors.As(e, &pg) && (pg.Code == "40001" || pg.Code == "40P01") && ctx.Err() == nil {
			continue
		}
		return body, inc, replayed, e
	}
	return nil, "", false, fault(503, "unavailable")
}

// Report the final dispatch once, after transaction cleanup. Never format
// raw database errors, request values or unrecognized fault categories.
func publicationFailure(err error) string {
	var f *wire.Fault
	switch {
	case err == nil:
		return ""
	case errors.As(err, &f):
		switch f.Category {
		case "unresolved-request":
			return "commit-unknown"
		case "scope-rejected", "identity-rejected", "invalid-envelope", "body-conflict", "change-conflict",
			"expired-authority", "expired-request", "stale-base", "stale-incarnation", "stale-owner", "stale-version",
			"content-limit", "project-quota", "content-unavailable", "lineage-unavailable", "recovering", "unavailable", "overloaded":
			return f.Category
		}
		return "other-fault"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "internal"
	}
}

func (s *Server) workflowCommand(ctx context.Context, certs []*x509.Certificate, project string, c wire.Command, origin workflowOrigin) ([]byte, string, bool, error) {
	c, err := workflowEnvelope(c)
	if err != nil {
		return nil, "", false, err
	}
	tx, state, err := s.authenticate(ctx, certs, project, c.Action)
	if err != nil {
		return nil, "", false, err
	}
	if origin == firstWorkHTTP && !firstWorkPrincipal(c.Action, state.class) {
		rollback(tx)
		return nil, "", false, fault(403, "scope-rejected")
	}
	return s.workflowTransaction(ctx, tx, state, project, c)
}

// tx/state are supplied only by current project/action authentication in the
// application. Tests use the same transaction code through pgx's boundary.
func (s *Server) workflowTransaction(ctx context.Context, tx pgx.Tx, state session, project string, c wire.Command) ([]byte, string, bool, error) {
	return s.workflowTransactionAtTurn(ctx, tx, state, project, c, nil)
}

// Only the internal ready-task selector supplies an ordering ticket. Reserve
// the same request identity before taking any objective, task or queue locks.
func (s *Server) workflowTransactionAtTurn(ctx context.Context, tx pgx.Tx, state session, project string, c wire.Command, turn *queueTurn) ([]byte, string, bool, error) {
	if c.Action == "heartbeat" {
		return s.heartbeatTransaction(ctx, tx, state, project, c)
	}
	if c.Action == "publish-revision" {
		return s.revisionTransaction(ctx, tx, state, project, c)
	}
	defer rollback(tx)
	if !source.ValidID(project, 32) || !source.ValidID(state.actor, 32) || !slices.Contains(state.actions, c.Action) {
		return nil, "", false, fault(403, "scope-rejected")
	}
	if c.Action == "inspect" {
		body, err := s.inspectWorkflow(ctx, tx, state, project, c)
		return body, state.incarnation, false, err
	}
	if ((c.Action == "create-objective" || c.Action == workerEnqueueAction || c.Action == "compose") && state.class != "controller") ||
		(c.Action == "publish-evidence" && state.class != "verifier") ||
		((c.Action == "claim" || c.Action == "checkpoint") && state.class != "agent" && state.class != "runner") {
		return nil, "", false, fault(403, "scope-rejected")
	}
	tag, err := tx.Exec(ctx, `INSERT INTO codevium.requests(project_id,principal_id,action,request_id,body_digest) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, project, state.actor, c.Action, c.RequestID, commandDigest(project, state.actor, c))
	if err != nil {
		return nil, "", false, err
	}
	if tag.RowsAffected() == 0 {
		var action, digest string
		var body []byte
		var status int
		if err = tx.QueryRow(ctx, `SELECT action,body_digest,response,status FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3`, project, state.actor, c.RequestID).Scan(&action, &digest, &body, &status); err != nil {
			return nil, "", false, fault(503, "recovering")
		}
		if action != c.Action || digest != commandDigest(project, state.actor, c) {
			return nil, "", false, fault(409, "body-conflict")
		}
		if !validWorkflowReceipt(action, body, status, c.RequestID) {
			return nil, "", false, fault(503, "recovering")
		}
		if c.Action == workerEnqueueAction {
			err = currentWorkerAuthority(ctx, tx, state)
		} else {
			err = currentReceiptCharter(ctx, tx, state)
		}
		if err != nil {
			return nil, "", false, err
		}
		return body, state.incarnation, true, nil
	}
	if turn != nil {
		if err := turn.lock(ctx, tx, c); err != nil {
			return nil, "", false, err
		}
	}
	now, err := workflowTime(ctx, tx, state, c)
	if err != nil {
		return nil, "", false, err
	}
	var data any
	var versions wire.Versions
	var until time.Time
	switch c.Action {
	case "compose", "publish-evidence":
		releaseSource, ok := s.reserveRevision(ctx)
		if !ok {
			return nil, "", false, fault(503, "content-unavailable")
		}
		defer releaseSource()
		var version int64
		if c.Action == "compose" {
			data, version, until, err = governingCompose(ctx, tx, state, project, c)
		} else {
			data, version, until, err = governingEvidence(ctx, tx, state, project, c)
		}
		versions = wire.Versions{Objective: version, Task: 1}
	case workerEnqueueAction:
		if !s.reserve(2 << 20) {
			return nil, "", false, fault(503, "content-unavailable")
		}
		defer s.unreserve(2 << 20)
		var task workflowTask
		var version int64
		task, version, until, err = enqueueWorker(ctx, tx, state, project, c)
		data, versions = task, wire.Versions{Objective: version, Task: 1}
	case "create-objective":
		if c.BaseRevision != nil {
			releaseSource, ok := s.reserveRevision(ctx)
			if !ok {
				return nil, "", false, fault(503, "content-unavailable")
			}
			defer releaseSource()
		}
		data, until, err = createWorkflow(ctx, tx, state, project, c, now)
		versions = wire.Versions{Objective: 1, Task: 1}
	case "claim", "checkpoint":
		var task workflowTask
		var objective workflowObjective
		task, objective, until, err = mutateWorkflowTask(ctx, tx, state, project, c, now)
		data, versions = task, wire.Versions{Objective: objective.version, Task: task.Version}
		if c.Action == "checkpoint" {
			if _, compact := checkpointSummary(c); compact {
				data = summarizeTask(task)
			}
		}
	default:
		return nil, "", false, fault(405, "unsupported-action")
	}
	if err != nil {
		return nil, "", false, err
	}
	response, err := wire.Reply(c, state.incarnation, versions, data)
	if err != nil {
		return nil, "", false, err
	}
	body, err := source.Canonical(response)
	if err != nil || len(body) > wire.MaxResponse {
		return nil, "", false, fault(413, "limit-exceeded")
	}
	tag, err = tx.Exec(ctx, `UPDATE codevium.requests SET response=$4,status=200 WHERE project_id=$1 AND principal_id=$2 AND request_id=$3 AND to_timestamp($5::double precision)>clock_timestamp() AND to_timestamp($5::double precision)<=clock_timestamp()+interval '60 seconds' AND $6::timestamptz>clock_timestamp()`, project, state.actor, c.RequestID, body, c.ExpiresUnix, earlier(until, state.validUntil))
	if err != nil {
		return nil, "", false, err
	}
	if tag.RowsAffected() != 1 {
		return nil, "", false, fault(409, "expired-authority")
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, "", false, fault(503, "unresolved-request")
	}
	return body, state.incarnation, false, nil
}

func workflowTime(ctx context.Context, tx pgx.Tx, state session, c wire.Command) (time.Time, error) {
	var now time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return now, fault(503, "unavailable")
	}
	if state.validUntil.IsZero() || !state.validUntil.After(now) || now.Unix() >= state.grant.Deadline {
		return now, fault(403, "scope-rejected")
	}
	if c.ExpiresUnix <= now.Unix() || c.ExpiresUnix > now.Unix()+60 {
		return now, fault(409, "expired-request")
	}
	if c.Incarnation == nil || *c.Incarnation != state.incarnation {
		return now, fault(409, "stale-incarnation")
	}
	return now, nil
}
func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
func validWorkflowReceipt(action string, body []byte, status int, key string) bool {
	var response wire.Response
	if status != 200 || source.DecodeCanonical(body, &response) != nil || response.Schema != "codevium.responses/v1" || response.RequestID != key || response.Category != "ok" || !source.ValidID(response.Incarnation, 64) || response.Versions.Objective < 1 || response.Versions.Task < 1 {
		return false
	}
	if action == "create-objective" {
		var data createdWorkflow
		return source.DecodeCanonical(response.Data, &data) == nil && source.ValidID(data.ObjectiveID, 32) && source.ValidID(data.TaskID, 32) && source.ValidID(data.CheckpointID, 64) &&
			(data.SecondTask == nil || (data.SecondTask.TaskID != data.TaskID && source.ValidID(data.SecondTask.TaskID, 32) && source.ValidID(data.SecondTask.CheckpointID, 64))) && response.Versions.Objective == 1 && response.Versions.Task == 1
	}
	if action == "compose" || action == "publish-evidence" {
		var data governingResult
		if source.DecodeCanonical(response.Data, &data) != nil || response.Versions.Task != 1 {
			return false
		}
		if action == "compose" && (data.Conflict == "overlapping-writes" || data.Conflict == "changed-read") {
			return source.ValidID(data.Repair, 32) && data.Composition == "" && data.Evidence == "" && data.Revision == ""
		}
		if data.Conflict != "" || !source.ValidID(data.Composition, 64) {
			return false
		}
		if action == "compose" {
			return data.Evidence == "" && data.Repair == "" && data.Revision == ""
		}
		return source.ValidID(data.Evidence, 64) && (data.Repair == "" || source.ValidID(data.Repair, 32)) && (data.Revision == "" || source.ValidID(data.Revision, 64)) && (data.Repair == "" || data.Revision == "")
	}
	if action != "claim" && action != "checkpoint" && action != workerEnqueueAction {
		return false
	}
	if action == "checkpoint" && validCheckpointSummary(response) {
		return true
	}
	var task workflowTask
	if source.DecodeCanonical(response.Data, &task) != nil || !validWorkflowTask(task) || task.Version != response.Versions.Task {
		return false
	}
	if action == workerEnqueueAction {
		return task.State == "ready" && task.SourceRevision != nil && (task.Checkpoint.Role == "build" || task.Checkpoint.Role == "validate")
	}
	return task.State == "owned" && task.Owner != nil && task.OwnerEpoch > 0 && task.LeaseUntilUnix > 0
}
