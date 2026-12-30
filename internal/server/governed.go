// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/toolchain"
	"github.com/gonz0w/codevium/internal/validation"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

type governingSelection struct {
	Members            []string `json:"members"`
	Manifest           string   `json:"manifest"`
	RepairConflict     bool     `json:"repair_conflict,omitempty"`
	RepairChangedReads bool     `json:"repair_changed_reads,omitempty"`
}

type governingJob struct {
	Composition string `json:"composition"`
	Manifest    string `json:"manifest"`
	Policy      string `json:"policy"`
	PolicyEpoch int64  `json:"policy_epoch"`
	TrustEpoch  int64  `json:"trust_epoch"`
	IssuerEpoch int64  `json:"issuer_epoch"`
}

type governingResult struct {
	Composition string `json:"composition"`
	Conflict    string `json:"conflict,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	Repair      string `json:"repair,omitempty"`
	Revision    string `json:"revision,omitempty"`
}

func parseGoverningSelection(c wire.Command) (governingSelection, error) {
	legacy, err := wire.Payload[struct {
		Members  []string `json:"members"`
		Manifest string   `json:"manifest"`
	}](c)
	if err == nil {
		return governingSelection{Members: legacy.Members, Manifest: legacy.Manifest}, nil
	}
	withRepair, err := wire.Payload[struct {
		Members        []string `json:"members"`
		Manifest       string   `json:"manifest"`
		RepairConflict bool     `json:"repair_conflict"`
	}](c)
	if err == nil && withRepair.RepairConflict {
		return governingSelection{Members: withRepair.Members, Manifest: withRepair.Manifest, RepairConflict: true}, nil
	}
	withReads, err := wire.Payload[struct {
		Members            []string `json:"members"`
		Manifest           string   `json:"manifest"`
		RepairConflict     bool     `json:"repair_conflict"`
		RepairChangedReads bool     `json:"repair_changed_reads"`
	}](c)
	if err != nil || !withReads.RepairConflict || !withReads.RepairChangedReads {
		return governingSelection{}, fault(400, "invalid-envelope")
	}
	return governingSelection{Members: withReads.Members, Manifest: withReads.Manifest, RepairConflict: true, RepairChangedReads: true}, nil
}

// repairReason keeps read invalidation separately authorized from write overlaps.
func (p governingSelection) repairReason(err error) string {
	if !p.RepairConflict || !errors.Is(err, source.ErrCompositionConflict) {
		return ""
	}
	if errors.Is(err, source.ErrOverlappingWrites) {
		return "overlapping-writes"
	}
	if p.RepairChangedReads && errors.Is(err, source.ErrChangedRead) {
		return "changed-read"
	}
	return ""
}

func parseGoverning(c wire.Command) error {
	if c.ObjectiveID == nil || c.BaseRevision == nil || c.TaskID != nil || c.WorkerEpoch != 0 || c.ExpectedVersion < 1 {
		return fault(400, "invalid-envelope")
	}
	switch c.Action {
	case "compose":
		p, e := parseGoverningSelection(c)
		if e != nil || !source.ValidID(p.Manifest, 64) || len(p.Members) < 1 || len(p.Members) > 2 || (p.RepairConflict && len(p.Members) != 2) || !slices.IsSorted(p.Members) {
			return fault(400, "invalid-envelope")
		}
		for i, id := range p.Members {
			if !source.ValidID(id, 64) || i > 0 && id == p.Members[i-1] {
				return fault(400, "invalid-envelope")
			}
		}
	case "publish-evidence":
		env, e := wire.Payload[validation.Envelope](c)
		if e != nil || env.PayloadType != validation.PayloadType || len(env.Signature) != ed25519.SignatureSize || len(env.Payload) == 0 {
			return fault(400, "invalid-envelope")
		}
	default:
		return fault(405, "unsupported-action")
	}
	return nil
}

func governingAuthority(ctx context.Context, tx pgx.Tx, project, issuer string, manifest validation.Manifest) (governingJob, error) {
	var j governingJob
	var key []byte
	err := tx.QueryRow(ctx, `SELECT a.policy_epoch,m.security_epoch,p.credential_epoch,k.evidence_key FROM codevium.project_authority a CROSS JOIN codevium.server_meta m JOIN codevium.principals p ON p.id=$2 JOIN codevium.project_keys k ON k.project_id=a.project_id AND k.principal_id=p.id JOIN codevium.memberships u ON u.project_id=k.project_id AND u.principal_id=p.id WHERE a.project_id=$1 AND m.singleton AND p.class='verifier' AND NOT p.revoked AND NOT k.revoked AND NOT u.revoked AND 'publish-evidence'=ANY(u.actions) AND p.not_after>clock_timestamp() AND k.credential_epoch=p.credential_epoch AND k.certificate=p.certificate AND k.evidence_key=p.evidence_key FOR SHARE OF p,u,a`, project, issuer).Scan(&j.PolicyEpoch, &j.TrustEpoch, &j.IssuerEpoch, &key)
	if err != nil || !bytes.Equal(key, manifest.PublicKey) {
		return j, fault(403, "evidence-issuer-rejected")
	}
	return j, nil
}

// A controller may inspect the selected project's peer key, never the
// verifier's private membership row. The authenticated verifier must later
// prove its own current principal class and membership during evidence commit.
func governingSelectionAuthority(ctx context.Context, tx pgx.Tx, project string, m validation.Manifest) (governingJob, error) {
	var j governingJob
	var key []byte
	err := tx.QueryRow(ctx, `SELECT a.policy_epoch,s.security_epoch,k.credential_epoch,k.evidence_key FROM codevium.project_authority a JOIN codevium.project_keys k ON k.project_id=a.project_id CROSS JOIN codevium.server_meta s WHERE a.project_id=$1 AND k.principal_id=$2 AND NOT k.revoked AND s.singleton`, project, m.Issuer).Scan(&j.PolicyEpoch, &j.TrustEpoch, &j.IssuerEpoch, &key)
	if err != nil || !bytes.Equal(key, m.PublicKey) {
		return j, fault(403, "evidence-issuer-rejected")
	}
	return j, nil
}

func governingManifest(ctx context.Context, tx pgx.Tx, project, objective, id string) (validation.Manifest, error) {
	var m validation.Manifest
	b, err := revisionBlob(ctx, tx, project, id, wire.MaxCommand)
	if err != nil {
		return m, err
	}
	if source.DecodeCanonical(b, &m) != nil || m.Check() != nil || (m.Profile != "" && m.Profile != validation.FirstServiceProfile && m.Profile != validation.GoHTTPProfile && m.Profile != validation.GoTestProfile) || m.Scope != objective {
		return m, fault(403, "manifest-rejected")
	}
	return m, nil
}

func governingEvent(ctx context.Context, tx pgx.Tx, project, kind string, value any) error {
	b, err := source.Canonical(value)
	if err != nil || len(b) > 16384 {
		return fault(413, "limit-exceeded")
	}
	_, err = tx.Exec(ctx, `INSERT INTO codevium.events(project_id,kind,body) VALUES($1,$2,$3)`, project, kind, b)
	return err
}

func (p governingSelection) matchesRoots(single bool, tasks int) bool {
	if single {
		return tasks == 1 && len(p.Members) == 1 && !p.RepairConflict && !p.RepairChangedReads
	}
	return tasks >= 2
}

func selectedBodies(members []string) [][]byte {
	bodies := make([][]byte, len(members))
	for i, id := range members {
		bodies[i] = []byte(id)
	}
	return bodies
}

func governingCompose(ctx context.Context, tx pgx.Tx, state session, project string, c wire.Command) (governingResult, int64, time.Time, error) {
	var out governingResult
	p, _ := parseGoverningSelection(c)
	objective, base := *c.ObjectiveID, *c.BaseRevision
	o, err := readWorkflowObjectiveLock(ctx, tx, state, project, objective, c.Action, true)
	if err != nil {
		return out, 0, time.Time{}, err
	}
	until := earlier(o.deadline, time.Unix(o.grant.Deadline, 0))
	if o.version != c.ExpectedVersion || (o.accepted != nil && *o.accepted != base) {
		return out, 0, until, fault(409, "stale-base")
	}
	m, err := governingManifest(ctx, tx, project, objective, p.Manifest)
	if err != nil {
		return out, 0, until, err
	}
	if m.Tool.Version != toolchain.Current {
		return out, 0, until, fault(403, "manifest-rejected")
	}
	j, err := governingSelectionAuthority(ctx, tx, project, m)
	if err != nil {
		return out, 0, until, err
	}
	j.Manifest = p.Manifest
	j.Policy, _ = source.ObjectID("policy", o.grant)
	var tasks int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM codevium.tasks WHERE project_id=$1 AND objective_id=$2 AND kind='agent' AND parent_id IS NULL AND source_revision=$3`, project, objective, base).Scan(&tasks); err != nil {
		return out, 0, until, err
	}
	single := m.Profile == validation.GoTestProfile
	if !p.matchesRoots(single, tasks) {
		return out, 0, until, fault(409, "stale-base")
	}
	_, r, err := projectRevisionRecord(ctx, tx, project, base)
	if err != nil {
		return out, 0, until, err
	}
	_, tree, err := storedRevisionTree(ctx, tx, project, r.TreeID)
	if err != nil {
		return out, 0, until, err
	}
	if err = verifyRevisionTree(ctx, tx, project, tree); err != nil {
		return out, 0, until, err
	}
	proposals := make([]source.CompositionMember, 0, len(p.Members))
	for _, id := range p.Members {
		_, r, err := revisionRecord(ctx, tx, project, objective, id)
		if err != nil {
			return out, 0, until, err
		}
		_, tree, err := storedRevisionTree(ctx, tx, project, r.TreeID)
		if err != nil {
			return out, 0, until, err
		}
		if err = verifyRevisionTree(ctx, tx, project, tree); err != nil {
			return out, 0, until, err
		}
		for _, path := range r.Dependencies.Writes {
			if !revisionPathAllowed(o.grant.Paths, path) || !revisionPathAllowed(state.grant.Paths, path) {
				return out, 0, until, fault(403, "scope-rejected")
			}
		}
		proposals = append(proposals, source.CompositionMember{ID: id, Revision: r, Tree: tree})
	}
	if len(proposals) == 2 || single {
		if _, e := lastGoverningEvent(ctx, tx, project, "governing-job:"+objective); e == nil || !errors.Is(e, pgx.ErrNoRows) {
			return out, 0, until, fault(409, "selection-already-recorded")
		}
		if _, e := lastGoverningEvent(ctx, tx, project, "governing-repair:"+objective); !errors.Is(e, pgx.ErrNoRows) {
			return out, 0, until, fault(409, "selection-already-recorded")
		}
		// Bind selected revision IDs to distinct root tasks and mTLS
		// principals which actually published the original proposals.
		var n, owners, revisions int
		e := tx.QueryRow(ctx, `SELECT count(DISTINCT t.id),count(DISTINCT t.owner),count(DISTINCT e.body) FROM codevium.tasks t JOIN codevium.events e ON e.project_id=t.project_id AND e.kind=('governing-proposal:'||t.id||':'||t.owner||':'||t.owner_epoch::text) WHERE t.project_id=$1 AND t.objective_id=$2 AND t.source_revision=$3 AND NOT t.cancelled AND t.parent_id IS NULL AND t.kind='agent' AND t.state='owned' AND e.body=ANY($4::bytea[])`, project, objective, base, selectedBodies(p.Members)).Scan(&n, &owners, &revisions)
		if e != nil || n != len(proposals) || owners != n || revisions != n {
			return out, 0, until, fault(409, "proposal-binding-rejected")
		}
	}
	composed, merged, err := source.ComposeSameBase(objective, base, tree, proposals)
	if errors.Is(err, source.ErrCompositionConflict) {
		if reason := p.repairReason(err); reason != "" {
			task, e := repairOverlappingProposals(ctx, tx, project, objective, j.Policy, base, p)
			return governingResult{Conflict: reason, Repair: task}, o.version + 1, until, e
		}
		return out, 0, until, fault(409, "composition-conflict")
	}
	if err != nil || !m.AllowsComposition(composed.TreeID) {
		return out, 0, until, fault(403, "composition-rejected")
	}
	if err = verifyRevisionTree(ctx, tx, project, merged); err != nil {
		return out, 0, until, err
	}
	// A single, failed governing job authorizes exactly one repair. The new
	// proposal must have been published through that repair's owned task.
	if len(proposals) == 1 && !single {
		var repair bindingRepair
		body, e := lastGoverningEvent(ctx, tx, project, "governing-repair:"+objective)
		if e != nil || source.DecodeCanonical(body, &repair) != nil || repair.Base != base {
			return out, 0, until, fault(409, "missing-repair")
		}
		var found bool
		if repair.Conflict != nil {
			if repair.Conflict.Manifest != p.Manifest {
				return out, 0, until, fault(409, "repair-contract-changed")
			}
			if _, e = lastGoverningEvent(ctx, tx, project, "governing-job:"+objective); !errors.Is(e, pgx.ErrNoRows) {
				return out, 0, until, fault(409, "selection-already-recorded")
			}
		} else {
			var failed governingJob
			selected, e := lastGoverningEvent(ctx, tx, project, "governing-job:"+objective)
			if e != nil || source.DecodeCanonical(selected, &failed) != nil || failed.Composition != repair.Composition || failed.Manifest != p.Manifest {
				return out, 0, until, fault(409, "repair-contract-changed")
			}
		}
		e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM codevium.tasks t JOIN codevium.events e ON e.project_id=t.project_id AND e.kind=('governing-proposal:'||t.id||':'||t.owner||':'||t.owner_epoch::text) WHERE t.project_id=$1 AND t.objective_id=$2 AND t.id=$3 AND NOT t.cancelled AND e.body=$4)`, project, objective, repair.Task, []byte(proposals[0].ID)).Scan(&found)
		if e != nil || !found {
			return out, 0, until, fault(409, "missing-repair")
		}
	}
	if err = lockWorkflowUsage(ctx, tx, project); err != nil {
		return out, 0, until, err
	}
	body, _ := source.Canonical(merged)
	treeBytes, err := persistGoverningTree(ctx, tx, project, composed.TreeID, merged, body)
	if err != nil {
		return out, 0, until, err
	}
	b, _ := source.Canonical(composed)
	j.Composition = source.ID("composition", b)
	if _, err = tx.Exec(ctx, `INSERT INTO codevium.compositions(project_id,id,objective_id,base_revision,tree_id,body) VALUES($1,$2,$3,$4,$5,$6)`, project, j.Composition, objective, base, composed.TreeID, b); err != nil {
		return out, 0, until, err
	}
	if err = chargeWorkflowBytes(ctx, tx, project, treeBytes+int64(len(b))); err != nil {
		return out, 0, until, err
	}
	if err = governingEvent(ctx, tx, project, "governing-job:"+objective, j); err != nil {
		return out, 0, until, err
	}
	_, err = tx.Exec(ctx, `UPDATE codevium.objectives SET version=version+1,state='validating' WHERE project_id=$1 AND id=$2`, project, objective)
	return governingResult{Composition: j.Composition}, o.version + 1, until, err
}

func persistGoverningTree(ctx context.Context, tx pgx.Tx, project, id string, tree source.Tree, body []byte) (int64, error) {
	tag, err := tx.Exec(ctx, `INSERT INTO codevium.trees(project_id,id,body) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, project, id, body)
	if err != nil {
		return 0, err
	}
	if tag.RowsAffected() == 0 {
		stored, _, e := storedRevisionTree(ctx, tx, project, id)
		if e != nil || !bytes.Equal(stored, body) {
			return 0, fault(503, "recovering")
		}
		return 0, nil
	}
	for _, x := range tree {
		if _, err = tx.Exec(ctx, `INSERT INTO codevium.tree_entries(project_id,tree_id,path,kind,mode,blob_id) VALUES($1,$2,$3,$4,$5,$6)`, project, id, x.Path, x.Kind, x.Mode, x.Blob); err != nil {
			return 0, err
		}
	}
	return int64(len(body)), nil
}

type bindingRepair struct {
	Base        string              `json:"base"`
	Composition string              `json:"composition"`
	Evidence    string              `json:"evidence"`
	Task        string              `json:"task"`
	Conflict    *governingSelection `json:"conflict,omitempty"`
}

func lastGoverningEvent(ctx context.Context, tx pgx.Tx, project, kind string) ([]byte, error) {
	var body []byte
	err := tx.QueryRow(ctx, `SELECT body FROM codevium.events WHERE project_id=$1 AND kind=$2 ORDER BY sequence DESC LIMIT 1`, project, kind).Scan(&body)
	return body, err
}

func governingEvidence(ctx context.Context, tx pgx.Tx, state session, project string, c wire.Command) (governingResult, int64, time.Time, error) {
	var out governingResult
	objective, base := *c.ObjectiveID, *c.BaseRevision
	var version int64
	var status, policy string
	var until time.Time
	if err := tx.QueryRow(ctx, `SELECT version,state,charter_id,deadline FROM codevium.objectives WHERE project_id=$1 AND id=$2 FOR UPDATE`, project, objective).Scan(&version, &status, &policy, &until); err != nil {
		return out, 0, until, err
	}
	if status != "validating" || version != c.ExpectedVersion {
		return out, 0, until, fault(409, "stale-job")
	}
	raw, err := lastGoverningEvent(ctx, tx, project, "governing-job:"+objective)
	var job governingJob
	if err != nil || source.DecodeCanonical(raw, &job) != nil || job.Policy != policy {
		return out, 0, until, fault(409, "stale-job")
	}
	m, err := governingManifest(ctx, tx, project, objective, job.Manifest)
	if err != nil || m.Issuer != state.actor {
		return out, 0, until, fault(403, "evidence-issuer-rejected")
	}
	current, err := governingAuthority(ctx, tx, project, state.actor, m)
	if err != nil || current.PolicyEpoch != job.PolicyEpoch || current.TrustEpoch != job.TrustEpoch || current.IssuerEpoch != job.IssuerEpoch {
		return out, 0, until, fault(409, "stale-job")
	}
	var body []byte
	var composed source.Composition
	if err = tx.QueryRow(ctx, `SELECT body FROM codevium.compositions WHERE project_id=$1 AND objective_id=$2 AND base_revision=$3 AND id=$4`, project, objective, base, job.Composition).Scan(&body); err != nil || source.ID("composition", body) != job.Composition || source.DecodeCanonical(body, &composed) != nil || composed.BaseRevision != base || composed.ObjectiveID != objective {
		return out, 0, until, fault(409, "stale-job")
	}
	env, _ := wire.Payload[validation.Envelope](c)
	decoded, err := env.Decode(m.PublicKey)
	if err != nil || !source.ValidID(decoded.ArtifactBlob, 64) || decoded.Purpose != "governing-acceptance" {
		return out, 0, until, fault(403, "evidence-rejected")
	}
	artifact, err := revisionBlob(ctx, tx, project, decoded.ArtifactBlob, validation.MaxArtifact)
	if err != nil || len(artifact) == 0 {
		return out, 0, until, fault(403, "evidence-rejected")
	}
	now, err := workflowTime(ctx, tx, state, c)
	if err != nil {
		return out, 0, until, err
	}
	p, err := validation.Verify(env, m, composed, job.Composition, artifact, policy, job.PolicyEpoch, job.TrustEpoch, job.IssuerEpoch, now.Unix())
	if err != nil {
		return out, 0, until, fault(403, "evidence-rejected")
	}
	until = earlier(until, time.Unix(p.Expires, 0))
	// Final receipt rechecks expiry after all writes and lock waits.
	evidence, _ := source.ObjectID("evidence", env)
	out = governingResult{Composition: job.Composition, Evidence: evidence}
	closed, err := closeGoverningTasks(ctx, tx, project, objective, composed.BaseRevision, composed.Members)
	if err != nil {
		return out, 0, until, err
	}
	if err = lockWorkflowUsage(ctx, tx, project); err != nil {
		return out, 0, until, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO codevium.evidence(project_id,id,composition_id,artifact_id,issuer,issuer_epoch,policy_epoch,trust_epoch,issued,expires,payload,signature) VALUES($1,$2,$3,$4,$5,$6,$7,$8,to_timestamp($9::double precision),to_timestamp($10::double precision),$11,$12)`, project, evidence, job.Composition, p.ArtifactBlob, state.actor, p.IssuerEpoch, p.PolicyEpoch, p.TrustEpoch, p.Issued, p.Expires, env.Payload, env.Signature); err != nil {
		return out, 0, until, err
	}
	if err = chargeWorkflowBytes(ctx, tx, project, int64(len(env.Payload)+len(env.Signature))); err != nil {
		return out, 0, until, err
	}
	tag, err := tx.Exec(ctx, `UPDATE codevium.project_queue SET active=active-$2 WHERE project_id=$1 AND active>=$2`, project, closed)
	if err != nil || tag.RowsAffected() != 1 {
		return out, 0, until, fault(503, "recovering")
	}
	if !p.Passed {
		out.Repair, err = createGoverningRepair(ctx, tx, project, objective, policy, bindingRepair{Base: base, Composition: job.Composition, Evidence: evidence, Task: source.ID("repair-task", []byte(evidence))[:32]})
	} else {
		out.Revision, err = acceptGoverningSource(ctx, tx, project, objective, job, composed, evidence)
	}
	return out, version + 1, until, err
}

// A source conflict has no artifact or signed validation result. Record the
// exact failed selection in the repair checkpoint and free its two task slots
// atomically with creation of the replacement task and the compose receipt.
func repairOverlappingProposals(ctx context.Context, tx pgx.Tx, project, objective, policy, base string, selection governingSelection) (string, error) {
	closed, err := closeGoverningTasks(ctx, tx, project, objective, base, selection.Members)
	if err != nil {
		return "", err
	}
	if err := lockWorkflowUsage(ctx, tx, project); err != nil {
		return "", err
	}
	tag, err := tx.Exec(ctx, `UPDATE codevium.project_queue SET active=active-$2 WHERE project_id=$1 AND active>=$2`, project, closed)
	if err != nil || tag.RowsAffected() != 1 {
		return "", fault(503, "recovering")
	}
	identity, err := source.ObjectID("conflict-repair-task", selection)
	if err != nil {
		return "", err
	}
	return createGoverningRepair(ctx, tx, project, objective, policy, bindingRepair{Base: base, Task: identity[:32], Conflict: &selection})
}

func createGoverningRepair(ctx context.Context, tx pgx.Tx, project, objective, policy string, repair bindingRepair) (string, error) {
	if _, e := lastGoverningEvent(ctx, tx, project, "governing-repair:"+objective); !errors.Is(e, pgx.ErrNoRows) {
		if e != nil {
			return "", e
		}
		_, e = tx.Exec(ctx, `UPDATE codevium.objectives SET version=version+1,state='blocked',block_reason='repair-budget-exhausted' WHERE project_id=$1 AND id=$2`, project, objective)
		return "", e
	}
	var body []byte
	var grant charter
	if err := tx.QueryRow(ctx, `SELECT body FROM codevium.policies WHERE project_id=$1 AND id=$2`, project, policy).Scan(&body); err != nil || source.ID("policy", body) != policy || source.DecodeCanonical(body, &grant) != nil || !validRevisionGrant(grant) {
		return "", fault(503, "recovering")
	}
	actions := []string{}
	for _, a := range []string{"checkpoint", "claim", "heartbeat", "inspect", "publish-revision"} {
		if slices.Contains(grant.Actions, a) {
			actions = append(actions, a)
		}
	}
	grant.Actions = actions
	task := repair.Task
	context, _ := source.Canonical(repair)
	cp := revisionCheckpoint{Context: json.RawMessage(context), Grant: grant, Reads: []source.Read{}, Role: "repair", Schema: "codevium.checkpoint/v1"}
	if !validWorkflowCheckpoint(cp) {
		return "", fault(403, "repair-grant-rejected")
	}
	b, _ := source.Canonical(cp)
	id := source.ID("blob", b)
	added, err := storeWorkflowCheckpoint(ctx, tx, project, id, b)
	if err != nil {
		return "", err
	}
	if err = chargeWorkflowBytes(ctx, tx, project, added); err != nil {
		return "", err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO codevium.tasks(project_id,id,objective_id,kind,state,owner_epoch,version,source_revision,checkpoint_id) VALUES($1,$2,$3,'agent','ready',0,1,$4,$5)`, project, task, objective, repair.Base, id); err != nil {
		return "", err
	}
	if err = enqueueWorkflowSlot(ctx, tx, project, task); err != nil {
		return "", err
	}
	if err = governingEvent(ctx, tx, project, "governing-repair:"+objective, repair); err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx, `UPDATE codevium.objectives SET state='running',version=version+1 WHERE project_id=$1 AND id=$2`, project, objective)
	return task, err
}

func acceptGoverningSource(ctx context.Context, tx pgx.Tx, project, objective string, job governingJob, composed source.Composition, evidence string) (string, error) {
	// The product pilot requests no infrastructure and always seals a zero-effect plan.
	return sealGoverningSource(ctx, tx, project, objective, job, composed, evidence, []string{})
}

// Each resource requires one operation in this transaction. PostgreSQL verifies
// the batch count, accepted revision and evidence together at commit.
func sealGoverningSource(ctx context.Context, tx pgx.Tx, project, objective string, job governingJob, composed source.Composition, evidence string, resources []string) (string, error) {
	treeBody, tree, err := storedRevisionTree(ctx, tx, project, composed.TreeID)
	if err != nil {
		return "", err
	}
	_, base, err := projectRevisionRecord(ctx, tx, project, composed.BaseRevision)
	if err != nil {
		return "", err
	}
	_, baseTree, err := storedRevisionTree(ctx, tx, project, base.TreeID)
	if err != nil {
		return "", err
	}
	deps, err := source.NewDependencies(baseTree, tree, nil, composed.Members)
	if err != nil {
		return "", err
	}
	change := source.ID("governing-change", []byte(evidence))[:32]
	r := source.Revision{ChangeID: change, ParentID: &composed.BaseRevision, TreeID: composed.TreeID, Dependencies: deps}
	b, _ := source.Canonical(r)
	id := source.ID("revision", b)
	if err = insertPreparedRevision(ctx, tx, project, objective, preparedRevisionPublication{changeID: change, intent: "governing acceptance", treeID: composed.TreeID, revisionID: id, treeBody: treeBody, revisionBody: b, tree: tree, revision: r}); err != nil {
		return "", err
	}
	plan, _ := source.Canonical(struct {
		Evidence  string   `json:"evidence"`
		Objective string   `json:"objective"`
		Resources []string `json:"resources"`
	}{evidence, objective, resources})
	planID := source.ID("plan", plan)
	batch := source.ID("intent-batch", []byte(evidence))[:32]
	acceptance := source.ID("acceptance", []byte(evidence))[:32]
	for _, stmt := range []struct {
		q    string
		args []any
	}{
		{`INSERT INTO codevium.plans(project_id,id,objective_id,body,policy_epoch) VALUES($1,$2,$3,$4,$5)`, []any{project, planID, objective, plan, job.PolicyEpoch}},
		{`INSERT INTO codevium.intent_batches(project_id,id,plan_id,accepted_revision,operation_count) VALUES($1,$2,$3,$4,$5)`, []any{project, batch, planID, id, len(resources)}},
		{`INSERT INTO codevium.acceptances(project_id,id,objective_id,revision_id,evidence_id,batch_id) VALUES($1,$2,$3,$4,$5,$6)`, []any{project, acceptance, objective, id, evidence, batch}},
		{`UPDATE codevium.objectives SET accepted_id=$3,state='complete',version=version+1 WHERE project_id=$1 AND id=$2`, []any{project, objective, acceptance}},
	} {
		if _, err = tx.Exec(ctx, stmt.q, stmt.args...); err != nil {
			return "", err
		}
	}
	if err = chargeWorkflowBytes(ctx, tx, project, int64(len(plan))); err != nil {
		return "", err
	}
	return id, nil
}

func closeGoverningTasks(ctx context.Context, tx pgx.Tx, project, objective, base string, members []string) (int64, error) {
	// Match the selected revision to its original task and currently bound owner
	// epoch again. An intervening replacement or cancellation invalidates proof.
	var closed int64
	for _, id := range members {
		tag, err := tx.Exec(ctx, `UPDATE codevium.tasks t SET state='complete',version=version+1 WHERE t.project_id=$1 AND t.objective_id=$2 AND t.kind='agent' AND t.state='owned' AND NOT t.cancelled AND t.source_revision=$3 AND EXISTS (SELECT 1 FROM codevium.events e WHERE e.project_id=t.project_id AND e.kind=('governing-proposal:'||t.id||':'||t.owner||':'||t.owner_epoch::text) AND e.body=$4)`, project, objective, base, []byte(id))
		if err != nil {
			return 0, err
		}
		if tag.RowsAffected() != 1 {
			return 0, fault(409, "stale-proposal")
		}
		closed++
	}
	return closed, nil
}

type pilotComposition struct {
	Composition source.Composition `json:"composition"`
	Job         governingJob       `json:"job"`
	Tree        source.Tree        `json:"tree"`
}

func inspectPilotComposition(ctx context.Context, tx pgx.Tx, state session, project string, c wire.Command, id string) ([]byte, error) {
	if state.class != "verifier" || !slices.Contains(state.actions, "publish-evidence") {
		return nil, fault(403, "scope-rejected")
	}
	objective := *c.ObjectiveID
	var version int64
	var deadline time.Time
	var policy string
	if err := tx.QueryRow(ctx, `SELECT version,deadline,charter_id FROM codevium.objectives WHERE project_id=$1 AND id=$2 AND state='validating' FOR SHARE`, project, objective).Scan(&version, &deadline, &policy); err != nil {
		return nil, fault(403, "scope-rejected")
	}
	raw, err := lastGoverningEvent(ctx, tx, project, "governing-job:"+objective)
	var job governingJob
	if err != nil || source.DecodeCanonical(raw, &job) != nil || job.Composition != id || job.Policy != policy {
		return nil, fault(403, "scope-rejected")
	}
	m, err := governingManifest(ctx, tx, project, objective, job.Manifest)
	if err != nil || m.Issuer != state.actor {
		return nil, fault(403, "evidence-issuer-rejected")
	}
	current, err := governingAuthority(ctx, tx, project, state.actor, m)
	if err != nil || current.PolicyEpoch != job.PolicyEpoch || current.TrustEpoch != job.TrustEpoch || current.IssuerEpoch != job.IssuerEpoch {
		return nil, fault(409, "stale-job")
	}
	var body []byte
	var composition source.Composition
	if err = tx.QueryRow(ctx, `SELECT body FROM codevium.compositions WHERE project_id=$1 AND objective_id=$2 AND id=$3`, project, objective, id).Scan(&body); err != nil || source.ID("composition", body) != id || source.DecodeCanonical(body, &composition) != nil || composition.ObjectiveID != objective {
		return nil, fault(503, "recovering")
	}
	_, tree, err := storedRevisionTree(ctx, tx, project, composition.TreeID)
	if err != nil {
		return nil, err
	}
	for _, entry := range tree {
		if !revisionPathAllowed(state.grant.Paths, entry.Path) {
			return nil, fault(403, "scope-rejected")
		}
	}
	if !slices.Contains(state.actions, "content:read") {
		return nil, fault(403, "scope-rejected")
	}
	now, err := workflowTime(ctx, tx, state, c)
	if err != nil {
		return nil, err
	}
	if !deadline.After(now) {
		return nil, fault(403, "scope-rejected")
	}
	reply, err := wire.Reply(c, state.incarnation, wire.Versions{Objective: version}, pilotComposition{Composition: composition, Job: job, Tree: tree})
	if err != nil {
		return nil, err
	}
	out, err := source.Canonical(reply)
	if err != nil || len(out) > wire.MaxResponse {
		return nil, fault(413, "limit-exceeded")
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, fault(503, "unavailable")
	}
	return out, nil
}
