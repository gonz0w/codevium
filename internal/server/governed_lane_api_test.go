// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

var loadTool = sync.OnceValues(func() (validation.Tool, error) { return validation.PinTool(os.Getenv("CODEVIUM_TEST_GO_BINARY")) })
var errStaleLoad = errors.New("spent or stale load job")

type laneRequest struct {
	Runner      int   `json:"runner,omitempty"`
	Epoch       int64 `json:"epoch,omitempty"`
	N           int
	Incarnation string
	Proof       validation.Envelope
	Receipt     string
	Prior       string
}

type laneReply struct {
	Job                           governingJob
	Evidence, Revision, Operation string
}

func laneManifest(r laneRequest, b buildInput, public []byte) (validation.Manifest, error) {
	tool, e := loadTool()
	if e != nil {
		return validation.Manifest{}, e
	}
	return validation.NewGoHTTPManifest(tool, turnID(60004), b.composed.ObjectiveID, public, []string{r.runner()}, expectedChecks(r.N))
}

// Test binary only. The leased routes and content transfers use ServeHTTP.
// The fixture adds four bounded operations on those same two pools. No
// request can specify source, commands, a tool, a destination or an oracle.
func governedLoadHandler(api *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/load/") {
			api.ServeHTTP(w, r)
			return
		}
		var req laneRequest
		body, err := io.ReadAll(io.LimitReader(r.Body, 16385))
		if r.Method != "POST" || r.TLS == nil || err != nil || len(body) > 16384 || source.DecodeCanonical(body, &req) != nil || req.N < 0 || !req.validDispatch(r.URL.Path) {
			w.WriteHeader(400)
			return
		}
		project := loadProject(req.N)
		if !api.admit(project) {
			w.WriteHeader(429)
			return
		}
		defer api.release(project)
		action := "publish-evidence"
		if r.URL.Path == "/load/build" {
			action = workerExecuteAction
		} else if r.URL.Path == "/load/enqueue" {
			action = workerEnqueueAction
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		tx, state, err := api.authenticate(ctx, r.TLS.PeerCertificates, project, action)
		if err != nil {
			http.Error(w, "authentication", http.StatusForbidden)
			return
		}
		defer rollback(tx)
		if req.Incarnation != state.incarnation {
			w.WriteHeader(409)
			return
		}
		b := buildFixture(req.N)
		var reply laneReply
		var download []byte
		switch {
		case r.URL.Path == "/load/build" && state.class == "runner" && state.actor == req.runner():
			download, err = claimedSource(ctx, tx, state, req, b)
		case r.URL.Path == "/load/enqueue" && state.class == "controller" && state.actor == turnID(60005):
			if err = req.stage(ctx, tx, state, b); err == nil {
				var command wire.Command
				command, err = enqueueCommand(req, state)
				if err == nil {
					var receipt []byte
					var replay bool
					receipt, _, replay, err = api.workflowTransaction(ctx, tx, state, project, command)
					if err == nil && !replay {
						_, _ = w.Write(receipt)
						return
					}
					if replay {
						err = errStaleLoad
					}
				}
			}
		case r.URL.Path == "/load/promote" && state.class == "verifier":
			reply, err = req.promote(ctx, tx, state, b)
		case r.URL.Path == "/load/observe" && state.class == "verifier":
			err = req.observe(ctx, tx, state, b)
		default:
			w.WriteHeader(403)
			return
		}
		var denied *wire.Fault
		if r.URL.Path == "/load/enqueue" && errors.As(err, &denied) && denied.Status == 429 && denied.Category == "queue-full" {
			http.Error(w, denied.Category, http.StatusTooManyRequests)
			return
		}
		if errors.Is(err, errStaleLoad) {
			w.WriteHeader(409)
			return
		}
		if err == nil {
			err = tx.Commit(ctx)
		}
		if err != nil {
			http.Error(w, fmt.Sprintf("fixture %s: %v", r.URL.Path, err), 500)
			return
		}
		if r.URL.Path == "/load/build" {
			_, _ = w.Write(download)
			return
		}
		_, _ = w.Write(fixtureJSON(reply))
	}
}

func (r laneRequest) stage(ctx context.Context, tx pgx.Tx, s session, b buildInput) error {
	p, obj := loadProject(r.N), b.composed.ObjectiveID
	policy := fixtureID("policy", fixtureJSON(s.grant))
	if r.N == fixedJob {
		tag, e := tx.Exec(ctx, `UPDATE codevium.objectives SET state='running',version=version+1,block_reason=NULL
   WHERE project_id=$1 AND id=$2 AND state='blocked' AND block_reason=$3 AND accepted_id IS NULL`, p, obj, r.Prior)
		if e != nil {
			return e
		}
		if tag.RowsAffected() != 1 {
			return errStaleLoad
		}
		if e = governingEvent(ctx, tx, p, "load-repair:"+obj, []string{r.Prior, fixtureID("composition", fixtureJSON(b.composed))}); e != nil {
			return e
		}
	} else {
		if _, e := tx.Exec(ctx, `INSERT INTO codevium.objectives(project_id,id,version,state,charter_id,budget_limit,deadline)
  VALUES($1,$2,1,'running',$3,100000,to_timestamp($4))`, p, obj, policy, s.grant.Deadline); e != nil {
			return e
		}
	}
	var charge int64
	for _, m := range append([]source.CompositionMember{b.base}, b.proposals...) {
		if m.ID == b.base.ID && r.N == fixedJob {
			continue
		}
		for _, path := range m.Revision.Dependencies.Writes {
			for _, entry := range m.Tree {
				if entry.Path != path {
					continue
				}
				id := *entry.Blob
				delta, e := storeWorkflowCheckpoint(ctx, tx, p, id, b.blobs[id])
				if e != nil {
					return e
				}
				charge += delta
			}
		}
		if e := insertPreparedRevision(ctx, tx, p, obj, preparedRevisionPublication{changeID: m.Revision.ChangeID, intent: "trusted CV-T17 fixture", treeID: m.Revision.TreeID, revisionID: m.ID, treeBody: fixtureJSON(m.Tree), revisionBody: fixtureJSON(m.Revision), tree: m.Tree, revision: m.Revision}); e != nil {
			return e
		}
	}
	// Store and charge the composed tree once with its revision. The
	// subsequent enqueueWorker validates all source bytes before commit.
	if e := insertPreparedRevision(ctx, tx, p, obj, b.candidate(r.N)); e != nil {
		return e
	}
	raw := fixtureJSON(b.composed)
	cid := fixtureID("composition", raw)
	if _, e := tx.Exec(ctx, "INSERT INTO codevium.compositions VALUES($1,$2,$3,$4,$5,$6)", p, cid, obj, b.base.ID, b.composed.TreeID, raw); e != nil {
		return e
	}
	return chargeWorkflowBytes(ctx, tx, p, charge+int64(len(raw)))
}

func (r laneRequest) promote(ctx context.Context, tx pgx.Tx, s session, b buildInput) (out laneReply, err error) {
	p, obj := loadProject(r.N), b.composed.ObjectiveID
	task := turnID(80000 + r.N)
	var public, stored []byte
	cid := fixtureID("composition", fixtureJSON(b.composed))
	err = tx.QueryRow(ctx, `SELECT k.evidence_key,c.body FROM codevium.tasks t JOIN codevium.compositions c USING(project_id,objective_id)
 JOIN codevium.project_keys k USING(project_id)
 WHERE t.project_id=$1 AND t.id=$2 AND t.owner=$3 AND t.state='owned' AND t.version=$7 AND t.owner_epoch=$8 AND t.attempts=$8 AND t.kind='build' AND NOT t.cancelled
 AND t.lease_until>clock_timestamp() AND t.source_revision=$6 AND c.id=$4 AND k.principal_id=$5 FOR UPDATE OF t`, p, task, r.runner(), cid, s.actor, b.candidate(r.N).revisionID, r.epoch()+1, r.epoch()).Scan(&public, &stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, errStaleLoad
	}
	if err != nil {
		return out, err
	}
	if !bytes.Equal(stored, fixtureJSON(b.composed)) {
		return out, errors.New("composition mismatch")
	}
	m, err := laneManifest(r, b, public)
	if err != nil {
		return out, err
	}
	j, err := governingAuthority(ctx, tx, p, s.actor, m)
	if err != nil {
		return out, err
	}
	j.Policy = fixtureID("policy", fixtureJSON(s.grant))
	j.Manifest = m.ID()
	j.Composition = cid
	out.Job = j
	d, err := r.Proof.Decode(public)
	if err != nil {
		return out, err
	}
	artifact, err := revisionBlob(ctx, tx, p, d.ArtifactBlob, artifactSize)
	if err != nil {
		return out, err
	}
	proof, err := validation.Verify(r.Proof, m, b.composed, cid, artifact, j.Policy, j.PolicyEpoch, j.TrustEpoch, j.IssuerEpoch, s.now.Unix())
	if err != nil || len(artifact) != artifactSize || proof.Purpose != "governing-acceptance" {
		return out, fmt.Errorf("invalid evidence: %v", err)
	}
	if proof.Passed == (r.N == wrongJob) || !proof.Passed && !slices.Equal(proof.Failures, []string{"check3"}) {
		return out, errors.New("unexpected oracle result")
	}
	out.Evidence = fixtureID("evidence", fixtureJSON(r.Proof))
	if err = lockWorkflowUsage(ctx, tx, p); err != nil {
		return out, err
	}
	delta, err := storeWorkflowCheckpoint(ctx, tx, p, fixtureID("blob", fixtureJSON(m)), fixtureJSON(m))
	if err != nil {
		return out, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO codevium.evidence(project_id,id,composition_id,artifact_id,issuer,issuer_epoch,policy_epoch,trust_epoch,issued,expires,payload,signature)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,to_timestamp($9),to_timestamp($10),$11,$12)`, p, out.Evidence, cid, d.ArtifactBlob, s.actor, j.IssuerEpoch, j.PolicyEpoch, j.TrustEpoch, d.Issued, d.Expires, r.Proof.Payload, r.Proof.Signature)
	if err != nil {
		return out, err
	}
	if proof.Passed {
		out.Revision, err = sealGoverningSource(ctx, tx, p, obj, j, b.composed, out.Evidence, []string{d.ArtifactBlob})
		if err != nil {
			return out, err
		}
		params := fixtureJSON([]string{out.Revision, d.ArtifactBlob, out.Evidence})
		out.Operation = fixtureID("intent-batch", []byte(out.Evidence))[:32]
		_, err = tx.Exec(ctx, `INSERT INTO codevium.operations(project_id,id,batch_id,task_id,adapter_id,logical_id,action,params_digest,params,state,reserved_units,attempts,dispatch_incarnation,dispatch_epoch)
 VALUES($1,$2,$2,$3,'synthetic-http',$4,'observe',$5,$6,'dispatched',0,1,$7,1)`, p, out.Operation, task, obj, validation.Raw(params), params, s.incarnation)
		delta += int64(len(params))
	} else {
		_, err = tx.Exec(ctx, "UPDATE codevium.objectives SET state='blocked',block_reason=$3,version=version+1 WHERE project_id=$1 AND id=$2", p, obj, out.Evidence)
	}
	if err != nil {
		return out, err
	}
	if err = chargeWorkflowBytes(ctx, tx, p, delta+int64(len(r.Proof.Payload)+len(r.Proof.Signature))); err != nil {
		return out, err
	}
	if _, err = tx.Exec(ctx, "UPDATE codevium.project_queue SET active=active-1 WHERE project_id=$1", p); err != nil {
		return out, err
	}
	tag, err := tx.Exec(ctx, "UPDATE codevium.tasks SET state='complete',version=version+1 WHERE project_id=$1 AND id=$2 AND version=$4 AND owner_epoch=$5 AND NOT cancelled AND LEAST(lease_until,to_timestamp($3))>clock_timestamp()", p, task, proof.Expires, r.epoch()+1, r.epoch())
	if err == nil && tag.RowsAffected() != 1 {
		err = errStaleLoad
	}
	return out, err
}

func (r laneRequest) observe(ctx context.Context, tx pgx.Tx, s session, b buildInput) error {
	receipt := fixtureJSON(expectedVector(r.N))
	tag, e := tx.Exec(ctx, `UPDATE codevium.operations SET receipt=$1,state='reconciled'
 WHERE project_id=$2 AND logical_id=$3 AND id=$4 AND state='dispatched' AND dispatch_incarnation=$5 AND dispatch_epoch=1`, receipt, loadProject(r.N), b.composed.ObjectiveID, r.Receipt, s.incarnation)
	if e == nil && tag.RowsAffected() != 1 {
		return errStaleLoad
	}
	return e
}
