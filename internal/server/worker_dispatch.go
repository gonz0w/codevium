// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/x509"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/gonz0w/codevium/internal/worker"
	"github.com/jackc/pgx/v5"
	"time"
)

func loadWorkerSource(ctx context.Context, tx pgx.Tx, project string, tree source.Tree, maximum int64) (map[string][]byte, error) {
	if maximum < 1 || maximum > 1<<20 || len(tree) > source.ServerMaxEntries {
		return nil, fault(413, "limit-exceeded")
	}
	blobs := map[string][]byte{}
	var total int64
	module := false
	for _, entry := range tree {
		if entry.Blob == nil {
			continue
		}
		body, exists := blobs[*entry.Blob]
		if !exists {
			var err error
			body, err = revisionBlob(ctx, tx, project, *entry.Blob, min(source.ServerMaxFileBytes, int(maximum-total)))
			if err != nil {
				return nil, err
			}
			blobs[*entry.Blob] = body
		}
		total += int64(len(body))
		if total > maximum {
			return nil, fault(413, "limit-exceeded")
		}
		if entry.Path == "go.mod" && entry.Kind == "file" && len(body) > 0 {
			module = true
		}
	}
	if !module || tree.ValidateServer(blobs) != nil {
		return nil, fault(400, "unsupported-source")
	}
	return blobs, nil
}

type preparedWorkerDispatch struct {
	Job   worker.Job
	Tree  source.Tree
	Blobs map[string][]byte
}

// Named preparation calls the actual original claim transaction once. No
// automatic retry, replacement identity, scheduler or native effect is supplied.
// Profile is protected caller admission data, never an agent request payload.
func (s *Server) prepareWorkerDispatch(ctx context.Context, certs []*x509.Certificate, project, jobID string, claim wire.Command, p worker.Profile) (preparedWorkerDispatch, error) {
	var zero preparedWorkerDispatch
	if !s.worker {
		return zero, worker.ErrUnavailable
	}
	if claim.Action != "claim" || !source.ValidID(jobID, 32) || p.Check() != nil {
		return zero, fault(400, "invalid-envelope")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	body, _, replayed, err := s.workflowCommand(ctx, certs, project, claim, internalWorker)
	if err != nil {
		return zero, err
	}
	task, err := workerDispatchClaim(body, claim, replayed)
	if err != nil {
		return zero, err
	}
	return s.prepareClaimedWorker(ctx, certs, project, jobID, task, p)
}

// Both directed claims and fair selection must pass the same current
// authority, revision, source and profile checks before any native work.
func (s *Server) prepareClaimedWorker(ctx context.Context, certs []*x509.Certificate, project, jobID string, task workflowTask, p worker.Profile) (preparedWorkerDispatch, error) {
	var zero preparedWorkerDispatch
	if !s.worker {
		return zero, worker.ErrUnavailable
	}
	if !s.reserve(2 << 20) {
		return zero, fault(503, "content-unavailable")
	}
	defer s.unreserve(2 << 20)
	tx, state, err := s.authenticate(ctx, certs, project, workerExecuteAction)
	if err != nil {
		return zero, err
	}
	return prepareWorkerDispatchTransaction(ctx, tx, state, project, task, jobID, p)
}

func workerDispatchClaim(body []byte, claim wire.Command, replayed bool) (workflowTask, error) {
	var task workflowTask
	var reply wire.Response
	// A replay resolves durable ownership, but never authorizes a second dispatch.
	if replayed || claim.Action != "claim" || !validWorkflowReceipt("claim", body, 200, claim.RequestID) || source.DecodeCanonical(body, &reply) != nil || source.DecodeCanonical(reply.Data, &task) != nil || task.SourceRevision == nil || task.Owner == nil || claim.ObjectiveID == nil || claim.TaskID == nil || task.ObjectiveID != *claim.ObjectiveID || task.TaskID != *claim.TaskID || !sameRevision(task.SourceRevision, claim.BaseRevision) || task.Version != claim.ExpectedVersion+1 || task.OwnerEpoch != claim.WorkerEpoch+1 || (task.Checkpoint.Role != "build" && task.Checkpoint.Role != "validate") {
		return workflowTask{}, worker.ErrUnknown
	}
	return task, nil
}

func prepareWorkerDispatchTransaction(ctx context.Context, tx pgx.Tx, state session, project string, task workflowTask, jobID string, p worker.Profile) (preparedWorkerDispatch, error) {
	defer rollback(tx)
	var zero preparedWorkerDispatch
	if !source.ValidID(project, 32) || !validWorkflowTask(task) || task.Owner == nil || task.SourceRevision == nil || task.State != "owned" || state.actor != *task.Owner || !source.ValidID(jobID, 32) || p.Check() != nil {
		return zero, fault(403, "scope-rejected")
	}
	o, err := readWorkflowObjective(ctx, tx, state, project, task.ObjectiveID, workerExecuteAction)
	if err != nil {
		return zero, err
	}
	current, err := loadWorkflowTask(ctx, tx, state, project, task.ObjectiveID, task.TaskID, workerExecuteAction, o, false)
	if err != nil {
		return zero, err
	}
	if current.Version != task.Version || current.OwnerEpoch != task.OwnerEpoch || current.Owner == nil || *current.Owner != state.actor || !sameRevision(current.SourceRevision, task.SourceRevision) {
		return zero, fault(409, "stale-owner")
	}
	task = current
	policy, _ := source.ObjectID("policy", o.grant)
	j := worker.Job{Schema: worker.JobSchema, ID: jobID, ProjectID: project, ObjectiveID: task.ObjectiveID, TaskID: task.TaskID, OwnerID: state.actor, Epoch: task.OwnerEpoch, LeaseUntilUnix: task.LeaseUntilUnix, PolicyID: policy, ProfileID: p.ID(), RevisionID: *task.SourceRevision, OracleID: source.ID("oracle", []byte(worker.OracleIDText))}
	_, revision, err := revisionRecord(ctx, tx, j.ProjectID, j.ObjectiveID, j.RevisionID)
	if err != nil {
		return zero, err
	}
	j.TreeID = revision.TreeID
	until, err := workerJobAuthority(ctx, tx, state, j, p, workerExecuteAction, false)
	if err != nil {
		return zero, err
	}
	_, tree, err := storedRevisionTree(ctx, tx, j.ProjectID, j.TreeID)
	if err != nil {
		return zero, err
	}
	for _, entry := range tree {
		if !revisionPathAllowed(task.Checkpoint.Grant.Paths, entry.Path) || !revisionPathAllowed(state.grant.Paths, entry.Path) || !revisionPathAllowed(o.grant.Paths, entry.Path) {
			return zero, fault(403, "scope-rejected")
		}
	}
	blobs, err := loadWorkerSource(ctx, tx, j.ProjectID, tree, p.Limits.SourceBytes)
	if err != nil {
		return zero, err
	}
	if err = workerAllocationTime(ctx, tx, until); err != nil {
		return zero, err
	}
	return preparedWorkerDispatch{Job: j, Tree: tree, Blobs: blobs}, nil
}
