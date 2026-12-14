// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

type publishedRevision struct {
	ChangeID   string `json:"change_id"`
	RevisionID string `json:"revision_id"`
	TreeID     string `json:"tree_id"`
}

func (s *Server) revisionTransaction(ctx context.Context, tx pgx.Tx, state session, project string, c wire.Command) ([]byte, string, bool, error) {
	defer rollback(tx)
	body, replayed, err := s.writeRevision(ctx, tx, state, project, c)
	if err != nil {
		return nil, "", false, err
	}
	if !replayed {
		if err = tx.Commit(ctx); err != nil {
			return nil, "", false, fault(503, "unresolved-request")
		}
	}
	return body, state.incarnation, replayed, nil
}

func revisionCommand(c wire.Command) (wire.Command, revisionPublicationPayload, error) {
	var p revisionPublicationPayload
	encoded, err := source.Canonical(c)
	if err != nil {
		return c, p, fault(400, "invalid-envelope")
	}
	c, err = wire.Parse(encoded)
	if err != nil {
		return c, p, err
	}
	if c.Action != "publish-revision" {
		return c, p, fault(405, "unsupported-action")
	}
	p, _, err = publicationMetadata(c)
	if err != nil || c.ObjectiveID == nil || c.Incarnation == nil || !source.ValidID(p.ChangeID, 32) ||
		!source.ValidID(p.ManifestBlob, 64) || !source.ValidID(p.DependenciesBlob, 64) || !source.ValidID(p.TreeID, 64) ||
		len(p.Intent) == 0 || len(p.Intent) > 4096 || strings.ContainsRune(p.Intent, 0) || !sameRevision(p.ParentID, c.BaseRevision) {
		return c, p, fault(400, "invalid-envelope")
	}
	return c, p, nil
}

func revisionRequestDigest(project, actor string, c wire.Command) string {
	body, _ := source.Canonical(struct {
		Method    string       `json:"method"`
		Route     string       `json:"route"`
		Principal string       `json:"principal"`
		Command   wire.Command `json:"command"`
	}{"POST", "/v1/projects/" + project + "/commands", actor, c})
	return source.ID("request", body)
}

func sameRevision(a, b *string) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
func revisionPathAllowed(paths []string, p string) bool {
	for _, allowed := range paths {
		if allowed == "." || p == allowed || strings.HasPrefix(p, allowed+"/") {
			return true
		}
	}
	return false
}
func validRevisionGrant(g charter) bool {
	if g.Budget < 0 || g.Deadline < 1 || g.Actions == nil || g.Paths == nil || !slices.IsSorted(g.Actions) || !slices.IsSorted(g.Paths) ||
		len(slices.Compact(slices.Clone(g.Actions))) != len(g.Actions) || len(slices.Compact(slices.Clone(g.Paths))) != len(g.Paths) {
		return false
	}
	for _, p := range g.Paths {
		if p != "." && !source.ValidPath(p) {
			return false
		}
	}
	return true
}
func narrowedRevisionGrant(child, parent charter) bool {
	if !validRevisionGrant(child) || child.Budget > parent.Budget || child.Deadline > parent.Deadline {
		return false
	}
	for _, a := range child.Actions {
		if !slices.Contains(parent.Actions, a) {
			return false
		}
	}
	for _, p := range child.Paths {
		if !revisionPathAllowed(parent.Paths, p) {
			return false
		}
	}
	return true
}

type revisionCheckpoint struct {
	Candidate *string         `json:"candidate"`
	Context   json.RawMessage `json:"context"`
	Grant     charter         `json:"grant"`
	Reads     []source.Read   `json:"reads"`
	Role      string          `json:"role"`
	Schema    string          `json:"schema"`
}

func revisionBlob(ctx context.Context, tx pgx.Tx, project, id string, maximum int) ([]byte, error) {
	var n int
	if err := tx.QueryRow(ctx, `SELECT byte_length FROM codevium.blobs WHERE project_id=$1 AND id=$2`, project, id).Scan(&n); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fault(403, "scope-rejected")
		}
		return nil, err
	}
	if n < 0 || n > maximum {
		return nil, fault(413, "content-limit")
	}
	var body []byte
	err := tx.QueryRow(ctx, `SELECT body FROM codevium.blobs WHERE project_id=$1 AND id=$2 AND byte_length=$3 AND octet_length(body)=$3`, project, id, n).Scan(&body)
	if err != nil || len(body) != n || source.ID("blob", body) != id {
		return nil, fault(503, "recovering")
	}
	return body, nil
}

func revisionRecord(ctx context.Context, tx pgx.Tx, project, objective, id string) ([]byte, source.Revision, error) {
	return decodeRevisionRecord(tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(r.body)<=1048576 THEN r.body END,r.change_id,r.tree_id,r.parent_id FROM codevium.revisions r JOIN codevium.changes c ON c.project_id=r.project_id AND c.id=r.change_id WHERE r.project_id=$1 AND c.project_id=$1 AND c.objective_id=$2 AND r.id=$3`, project, objective, id), id)
}

// Call only for a controller-selected baseline or after checking the exact
// baseline on the authenticated task. Ordinary reads stay objective scoped.
func projectRevisionRecord(ctx context.Context, tx pgx.Tx, project, id string) ([]byte, source.Revision, error) {
	return decodeRevisionRecord(tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(body)<=1048576 THEN body END,change_id,tree_id,parent_id FROM codevium.revisions WHERE project_id=$1 AND id=$2`, project, id), id)
}

func decodeRevisionRecord(row pgx.Row, id string) ([]byte, source.Revision, error) {
	var body []byte
	var r source.Revision
	var change, tree string
	var parent *string
	err := row.Scan(&body, &change, &tree, &parent)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, r, fault(403, "scope-rejected")
	}
	if err != nil {
		return nil, r, err
	}
	if len(body) > source.MaxManifestBytes || source.ID("revision", body) != id || source.DecodeCanonical(body, &r) != nil ||
		r.ChangeID != change || r.TreeID != tree || !source.ValidID(change, 32) || !source.ValidID(tree, 64) ||
		(parent != nil && !source.ValidID(*parent, 64)) || r.Dependencies.Reads == nil || r.Dependencies.Writes == nil || r.Dependencies.Revisions == nil ||
		!sameRevision(r.ParentID, parent) {
		return nil, r, fault(503, "recovering")
	}
	return body, r, nil
}

func storedRevisionTree(ctx context.Context, tx pgx.Tx, project, id string) ([]byte, source.Tree, error) {
	var body []byte
	var tree source.Tree
	err := tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(body)<=1048576 THEN body END FROM codevium.trees WHERE project_id=$1 AND id=$2`, project, id).Scan(&body)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, fault(403, "scope-rejected")
	}
	if err != nil {
		return nil, nil, err
	}
	if source.ID("tree", body) != id || source.DecodeCanonical(body, &tree) != nil {
		return nil, nil, fault(503, "recovering")
	}
	return body, tree, nil
}

// All actual content is verified under explicit tenant predicates. The map is
// cleared on every return, so parent and current content maps are never retained
// together. Logical repeated paths still consume the full 32 MiB tree limit.
func verifyRevisionTree(ctx context.Context, tx pgx.Tx, project string, tree source.Tree) error {
	bounds := deploymentSourceBounds(ctx)
	if len(tree) > bounds.Entries {
		return fault(413, "content-limit")
	}
	blobs := map[string][]byte{}
	defer clear(blobs)
	total := 0
	for _, entry := range tree {
		if entry.Blob == nil {
			continue
		}
		body, ok := blobs[*entry.Blob]
		if !ok {
			var err error
			body, err = revisionBlob(ctx, tx, project, *entry.Blob, min(bounds.FileBytes, bounds.SourceBytes-total))
			if err != nil {
				return err
			}
			blobs[*entry.Blob] = body
		}
		if len(body) > bounds.SourceBytes-total {
			return fault(413, "content-limit")
		}
		total += len(body)
	}
	if bounds.Validate(tree, blobs) != nil {
		return fault(400, "invalid-envelope")
	}
	return nil
}

// The supplied tx/session must be from authenticate for this actor/project/action.
// This is not an alternate public authorization entry point or storage backend.
func (s *Server) writeRevision(ctx context.Context, tx pgx.Tx, state session, project string, c wire.Command) ([]byte, bool, error) {
	c, p, err := revisionCommand(c)
	if err != nil {
		return nil, false, err
	}
	if !source.ValidID(project, 32) || !source.ValidID(state.actor, 32) || !slices.Contains(state.actions, "publish-revision") ||
		(state.class != "agent" && state.class != "controller") || !validRevisionGrant(state.grant) ||
		state.now.Unix() >= state.grant.Deadline || !slices.Contains(state.grant.Actions, "publish-revision") {
		return nil, false, fault(403, "scope-rejected")
	}
	digest := revisionRequestDigest(project, state.actor, c)
	tag, err := tx.Exec(ctx, `INSERT INTO codevium.requests(project_id,principal_id,action,request_id,body_digest) VALUES($1,$2,'publish-revision',$3,$4) ON CONFLICT DO NOTHING`, project, state.actor, c.RequestID, digest)
	if err != nil {
		return nil, false, err
	}
	if tag.RowsAffected() == 0 {
		var action, stored string
		var body []byte
		var status int
		err = tx.QueryRow(ctx, `SELECT action,body_digest,response,status FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3`, project, state.actor, c.RequestID).Scan(&action, &stored, &body, &status)
		if err != nil {
			return nil, false, fault(503, "recovering")
		}
		if action != "publish-revision" || stored != digest {
			return nil, false, fault(409, "body-conflict")
		}
		if !validRevisionReceipt(body, status, c.RequestID) {
			return nil, false, fault(503, "recovering")
		}
		// A duplicate reservation can wait for another transaction to finish.
		// Authority rows remain locked, but wall expiry is not blocked by locks.
		// Revalidate only current authority, never the original request deadline
		// or task state: an authorized caller must still resolve a lost COMMIT.
		if err = currentReceiptCharter(ctx, tx, state); err != nil {
			return nil, false, err
		}
		return body, true, nil
	}
	var now time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return nil, false, err
	}
	if state.validUntil.IsZero() || !state.validUntil.After(now) || now.Unix() >= state.grant.Deadline {
		return nil, false, fault(403, "scope-rejected")
	}
	if c.ExpiresUnix <= now.Unix() || c.ExpiresUnix > now.Unix()+60 {
		return nil, false, fault(409, "expired-request")
	}
	if *c.Incarnation != state.incarnation {
		return nil, false, fault(409, "stale-incarnation")
	}
	// Keep the legacy maximum reservation. Inline metadata selects a smaller
	// independently enforced content ceiling for both verification stages.
	_, inline, err := publicationMetadata(c)
	if err != nil {
		return nil, false, err
	}
	verify := verifyRevisionTree
	if inline != nil {
		if !s.reserve(inlineTreeBytes) {
			return nil, false, fault(503, "content-unavailable")
		}
		defer s.unreserve(inlineTreeBytes)
		blobs := make(map[string][]byte)
		verify = func(ctx context.Context, tx pgx.Tx, project string, tree source.Tree) error {
			return verifyInlineTree(ctx, tx, project, tree, blobs)
		}
	} else {
		releaseSource, ok := s.reserveRevision(ctx)
		if !ok {
			return nil, false, fault(503, "content-unavailable")
		}
		defer releaseSource()
	}
	var objectiveVersion int64
	var objectiveState, policyID string
	var objectiveDeadline time.Time
	var accepted *string
	err = tx.QueryRow(ctx, `SELECT o.version,o.state,o.deadline,o.charter_id,a.revision_id FROM codevium.objectives o LEFT JOIN codevium.acceptances a ON a.project_id=o.project_id AND a.id=o.accepted_id WHERE o.project_id=$1 AND o.id=$2 FOR SHARE OF o`, project, *c.ObjectiveID).Scan(&objectiveVersion, &objectiveState, &objectiveDeadline, &policyID, &accepted)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, fault(403, "scope-rejected")
		}
		return nil, false, err
	}
	if objectiveState != "ready" && objectiveState != "running" {
		return nil, false, fault(403, "scope-rejected")
	}
	if (accepted != nil || c.TaskID == nil) && !sameRevision(accepted, c.BaseRevision) {
		return nil, false, fault(409, "stale-base")
	}
	var objectivePolicy []byte
	err = tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(body)<=65536 THEN body END FROM codevium.policies WHERE project_id=$1 AND id=$2`, project, policyID).Scan(&objectivePolicy)
	var objectiveGrant charter
	if err != nil || source.ID("policy", objectivePolicy) != policyID || source.DecodeCanonical(objectivePolicy, &objectiveGrant) != nil || !validRevisionGrant(objectiveGrant) {
		return nil, false, fault(503, "recovering")
	}
	if !slices.Contains(objectiveGrant.Actions, c.Action) {
		return nil, false, fault(403, "scope-rejected")
	}
	until := earlier(time.Unix(state.grant.Deadline, 0), state.validUntil)
	for _, deadline := range []time.Time{objectiveDeadline, time.Unix(objectiveGrant.Deadline, 0)} {
		if deadline.Before(until) {
			until = deadline
		}
	}
	paths := objectiveGrant.Paths
	taskVersion := int64(0)
	if c.TaskID == nil {
		if state.class != "controller" {
			return nil, false, fault(403, "scope-rejected")
		}
		if c.ExpectedVersion != objectiveVersion {
			return nil, false, fault(409, "stale-version")
		}
		if c.WorkerEpoch != 0 {
			return nil, false, fault(409, "stale-owner")
		}
	} else {
		paths, taskVersion, until, err = revisionTaskAuthority(ctx, tx, project, c, state.actor, objectiveGrant, until, now)
		if err != nil {
			return nil, false, err
		}
		// A stale wider checkpoint cannot silently remain a valid delegation,
		// even when this proposal only uses a still-permitted subset of paths.
		for _, path := range paths {
			if !revisionPathAllowed(state.grant.Paths, path) {
				return nil, false, fault(403, "scope-rejected")
			}
		}
	}
	if !until.After(now) {
		return nil, false, fault(403, "scope-rejected")
	}
	var manifest, deps []byte
	if inline != nil {
		manifest, deps = inline.Manifest, inline.Dependencies
	} else {
		manifest, err = revisionBlob(ctx, tx, project, p.ManifestBlob, source.MaxManifestBytes)
		if err != nil {
			return nil, false, err
		}
		deps, err = revisionBlob(ctx, tx, project, p.DependenciesBlob, source.MaxManifestBytes)
		if err != nil {
			return nil, false, err
		}
	}
	var parentBody, parentManifest []byte
	if p.ParentID != nil {
		var parent source.Revision
		if accepted == nil && c.TaskID != nil {
			// revisionTaskAuthority already matched the immutable task baseline.
			parentBody, parent, err = projectRevisionRecord(ctx, tx, project, *p.ParentID)
		} else {
			parentBody, parent, err = revisionRecord(ctx, tx, project, *c.ObjectiveID, *p.ParentID)
		}
		if err != nil {
			return nil, false, err
		}
		var tree source.Tree
		parentManifest, tree, err = storedRevisionTree(ctx, tx, project, parent.TreeID)
		if err != nil {
			return nil, false, err
		}
		if err = verify(ctx, tx, project, tree); err != nil {
			return nil, false, err
		}
	}
	prepared, err := prepareRevisionMetadata(c, manifest, deps, parentBody, parentManifest)
	if err != nil {
		return nil, false, fault(400, "invalid-envelope")
	}
	for _, path := range prepared.revision.Dependencies.Writes {
		if !revisionPathAllowed(paths, path) || !revisionPathAllowed(state.grant.Paths, path) || !revisionPathAllowed(objectiveGrant.Paths, path) {
			return nil, false, fault(403, "scope-rejected")
		}
	}
	for _, read := range prepared.revision.Dependencies.Reads {
		if !revisionPathAllowed(paths, read.Path) || !revisionPathAllowed(state.grant.Paths, read.Path) || !revisionPathAllowed(objectiveGrant.Paths, read.Path) {
			return nil, false, fault(403, "scope-rejected")
		}
	}
	if err = verify(ctx, tx, project, prepared.tree); err != nil {
		return nil, false, err
	}
	for _, id := range prepared.revision.Dependencies.Revisions {
		if _, _, err = revisionRecord(ctx, tx, project, *c.ObjectiveID, id); err != nil {
			return nil, false, err
		}
	}
	if err = insertPreparedRevision(ctx, tx, project, *c.ObjectiveID, prepared); err != nil {
		return nil, false, err
	}
	if c.TaskID != nil && c.BaseRevision != nil && slices.Contains(objectiveGrant.Actions, "compose") {
		kind := "governing-proposal:" + *c.TaskID + ":" + state.actor + ":" + strconv.FormatInt(c.WorkerEpoch, 10)
		if _, err = tx.Exec(ctx, `INSERT INTO codevium.events(project_id,kind,body) VALUES($1,$2,$3)`, project, kind, []byte(prepared.revisionID)); err != nil {
			return nil, false, err
		}
	}
	data, _ := source.Canonical(publishedRevision{prepared.changeID, prepared.revisionID, prepared.treeID})
	body, _ := source.Canonical(wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: c.RequestID, Incarnation: state.incarnation, Versions: wire.Versions{Objective: objectiveVersion, Task: taskVersion}, Data: data})
	// Recheck DB time after ALL row waits/content validation, while authority,
	// objective and task rows remain shared-locked. Expired writes roll back with
	// their incomplete reservation; no receipt/head can survive independently.
	tag, err = tx.Exec(ctx, `UPDATE codevium.requests SET response=$4,status=200 WHERE project_id=$1 AND principal_id=$2 AND request_id=$3 AND to_timestamp($5::double precision)>clock_timestamp() AND to_timestamp($5::double precision)<=clock_timestamp()+interval '60 seconds' AND $6::timestamptz>clock_timestamp()`, project, state.actor, c.RequestID, body, c.ExpiresUnix, until)
	if err != nil {
		return nil, false, err
	}
	if tag.RowsAffected() != 1 {
		return nil, false, fault(409, "expired-authority")
	}
	return body, false, nil
}

func validRevisionReceipt(body []byte, status int, key string) bool {
	var response wire.Response
	var data publishedRevision
	return status == 200 && source.DecodeCanonical(body, &response) == nil && response.Schema == "codevium.responses/v1" && response.RequestID == key &&
		response.Category == "ok" && source.ValidID(response.Incarnation, 64) && source.DecodeCanonical(response.Data, &data) == nil &&
		source.ValidID(data.ChangeID, 32) && source.ValidID(data.RevisionID, 64) && source.ValidID(data.TreeID, 64)
}

func revisionTaskAuthority(ctx context.Context, tx pgx.Tx, project string, c wire.Command, actor string, objective charter, until, now time.Time) ([]string, int64, time.Time, error) {
	id := *c.TaskID
	seen := map[string]bool{}
	var leafPaths []string
	var leafVersion int64
	var child *charter
	// Bounded metadata work, never permission relaxation for deeper lineages.
	// Exhaustion is unavailable, not a fabricated valid root or successful write.
	for len(seen) < 4096 {
		if !source.ValidID(id, 32) || seen[id] {
			return nil, 0, until, fault(503, "recovering")
		}
		seen[id] = true
		var parent, owner, base, checkpoint *string
		var kind, state string
		var epoch, version int64
		var lease *time.Time
		var cancelled bool
		err := tx.QueryRow(ctx, `SELECT parent_id,kind,state,owner,owner_epoch,version,lease_until,source_revision,checkpoint_id,cancelled FROM codevium.tasks WHERE project_id=$1 AND objective_id=$2 AND id=$3 FOR SHARE`, project, *c.ObjectiveID, id).Scan(&parent, &kind, &state, &owner, &epoch, &version, &lease, &base, &checkpoint, &cancelled)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, 0, until, fault(403, "scope-rejected")
		}
		if err != nil {
			return nil, 0, until, err
		}
		if cancelled || state == "cancelled" {
			return nil, 0, until, fault(403, "scope-rejected")
		}
		if checkpoint == nil || !source.ValidID(*checkpoint, 64) {
			return nil, 0, until, fault(503, "recovering")
		}
		body, err := revisionBlob(ctx, tx, project, *checkpoint, wire.MaxCommand)
		if err != nil {
			return nil, 0, until, err
		}
		var record revisionCheckpoint
		if source.DecodeCanonical(body, &record) != nil || record.Schema != "codevium.checkpoint/v1" || record.Context == nil || record.Reads == nil ||
			!validRevisionGrant(record.Grant) || len(record.Grant.Paths) == 0 || len(record.Grant.Actions) == 0 || !narrowedRevisionGrant(record.Grant, objective) {
			return nil, 0, until, fault(503, "recovering")
		}
		if child != nil && !narrowedRevisionGrant(*child, record.Grant) {
			return nil, 0, until, fault(503, "recovering")
		}
		if d := time.Unix(record.Grant.Deadline, 0); d.Before(until) {
			until = d
		}
		if id == *c.TaskID {
			if !slices.Contains(record.Grant.Actions, c.Action) {
				return nil, 0, until, fault(403, "scope-rejected")
			}
			if kind != "agent" || state != "owned" || owner == nil || *owner != actor || epoch != c.WorkerEpoch || lease == nil || !lease.After(now) {
				return nil, 0, until, fault(409, "stale-owner")
			}
			if c.ExpectedVersion != version {
				return nil, 0, until, fault(409, "stale-version")
			}
			if !sameRevision(base, c.BaseRevision) {
				return nil, 0, until, fault(409, "stale-base")
			}
			// Heartbeat may renew an unexpired lease, bounded by every immutable
			// grant above. Publications remain bounded by the existing lease.
			if c.Action != "heartbeat" && lease.Before(until) {
				until = *lease
			}
			leafPaths, leafVersion = record.Grant.Paths, version
		}
		if parent == nil {
			return leafPaths, leafVersion, until, nil
		}
		grant := record.Grant
		child = &grant
		id = *parent
	}
	return nil, 0, until, fault(503, "lineage-unavailable")
}

func insertPreparedRevision(ctx context.Context, tx pgx.Tx, project, objective string, p preparedRevisionPublication) error {
	// This row serializes only this project's storage charge, never global work.
	var one int
	if err := tx.QueryRow(ctx, `SELECT 1 FROM codevium.project_usage WHERE project_id=$1 FOR UPDATE`, project).Scan(&one); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO codevium.changes(project_id,id,objective_id,intent) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, project, p.changeID, objective, p.intent); err != nil {
		return err
	}
	var owner, intent string
	if err := tx.QueryRow(ctx, `SELECT objective_id,intent FROM codevium.changes WHERE project_id=$1 AND id=$2`, project, p.changeID).Scan(&owner, &intent); err != nil {
		return err
	}
	if owner != objective || intent != p.intent {
		return fault(409, "change-conflict")
	}
	tag, err := tx.Exec(ctx, `INSERT INTO codevium.trees(project_id,id,body) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, project, p.treeID, p.treeBody)
	if err != nil {
		return err
	}
	charge := int64(0)
	if tag.RowsAffected() == 1 {
		charge += int64(len(p.treeBody))
		if len(p.tree) >= 16 {
			_, err = tx.Exec(ctx, `INSERT INTO codevium.tree_entries(project_id,tree_id,path,kind,mode,blob_id)
 SELECT $1,$2,path,kind,mode,blob FROM jsonb_to_recordset($3::jsonb)
 AS entry(path text,kind text,mode integer,blob text)`, project, p.treeID, string(p.treeBody))
			if err != nil {
				return err
			}
		} else {
			for _, entry := range p.tree {
				if _, err = tx.Exec(ctx, `INSERT INTO codevium.tree_entries(project_id,tree_id,path,kind,mode,blob_id) VALUES($1,$2,$3,$4,$5,$6)`, project, p.treeID, entry.Path, entry.Kind, entry.Mode, entry.Blob); err != nil {
					return err
				}
			}
		}

	}
	var equal bool
	if err = tx.QueryRow(ctx, `SELECT body=$3 FROM codevium.trees WHERE project_id=$1 AND id=$2`, project, p.treeID, p.treeBody).Scan(&equal); err != nil {
		return err
	}
	if !equal {
		return fault(503, "recovering")
	}
	rows, err := tx.Query(ctx, `SELECT path,kind,mode,blob_id FROM codevium.tree_entries WHERE project_id=$1 AND tree_id=$2 ORDER BY path COLLATE "C" LIMIT 4097`, project, p.treeID)
	if err != nil {
		return err
	}
	index := 0
	for rows.Next() {
		var entry source.Entry
		if rows.Scan(&entry.Path, &entry.Kind, &entry.Mode, &entry.Blob) != nil || index >= len(p.tree) || entry.Path != p.tree[index].Path || entry.Kind != p.tree[index].Kind || entry.Mode != p.tree[index].Mode || !sameRevision(entry.Blob, p.tree[index].Blob) {
			rows.Close()
			return fault(503, "recovering")
		}
		index++
	}
	rows.Close()
	if rows.Err() != nil {
		return rows.Err()
	}
	if index != len(p.tree) {
		return fault(503, "recovering")
	}
	tag, err = tx.Exec(ctx, `INSERT INTO codevium.revisions(project_id,id,change_id,tree_id,parent_id,body) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, project, p.revisionID, p.changeID, p.treeID, p.revision.ParentID, p.revisionBody)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		charge += int64(len(p.revisionBody))
		for _, id := range p.revision.Dependencies.Revisions {
			if _, err = tx.Exec(ctx, `INSERT INTO codevium.revision_dependencies(project_id,revision_id,dependency_id) VALUES($1,$2,$3)`, project, p.revisionID, id); err != nil {
				return err
			}
		}
	}
	if err = tx.QueryRow(ctx, `SELECT body=$3 AND change_id=$4 AND tree_id=$5 AND parent_id IS NOT DISTINCT FROM $6 FROM codevium.revisions WHERE project_id=$1 AND id=$2`, project, p.revisionID, p.revisionBody, p.changeID, p.treeID, p.revision.ParentID).Scan(&equal); err != nil {
		return err
	}
	if !equal {
		return fault(503, "recovering")
	}
	rows, err = tx.Query(ctx, `SELECT dependency_id FROM codevium.revision_dependencies WHERE project_id=$1 AND revision_id=$2 ORDER BY dependency_id COLLATE "C" LIMIT 16385`, project, p.revisionID)
	if err != nil {
		return err
	}
	index = 0
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil || index >= len(p.revision.Dependencies.Revisions) || id != p.revision.Dependencies.Revisions[index] {
			rows.Close()
			return fault(503, "recovering")
		}
		index++
	}
	rows.Close()
	if rows.Err() != nil {
		return rows.Err()
	}
	if index != len(p.revision.Dependencies.Revisions) {
		return fault(503, "recovering")
	}
	if charge > 0 {
		tag, err = tx.Exec(ctx, `UPDATE codevium.project_usage SET used_bytes=used_bytes+$2 WHERE project_id=$1 AND $2<=limit_bytes-used_bytes-reserved_bytes`, project, charge)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fault(413, "project-quota")
		}
	}
	return nil
}
