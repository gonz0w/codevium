// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/gonz0w/codevium/internal/source"
)

type queryer interface {
	QueryRow(string, ...any) *sql.Row
	Query(string, ...any) (*sql.Rows, error)
}
type Proposal struct {
	Revision source.Revision
	Tree     source.Tree
	Blobs    map[string][]byte
}
type Published struct {
	ChangeID   string `json:"change_id"`
	RevisionID string `json:"revision_id"`
	TreeID     string `json:"tree_id"`
}
type HistoryEntry struct {
	ChangeID   string  `json:"change_id"`
	ParentID   *string `json:"parent_id"`
	RevisionID string  `json:"revision_id"`
	TreeID     string  `json:"tree_id"`
}

func loadBlob(q queryer, id string) ([]byte, error) {
	if e := safeID(id); e != nil {
		return nil, e
	}
	var b []byte
	if e := q.QueryRow("SELECT bytes FROM blobs WHERE digest=?", id).Scan(&b); e != nil {
		return nil, e
	}
	if len(b) > source.MaxSourceBytes || source.ID("blob", b) != id {
		return nil, errors.New("corrupt blob")
	}
	return b, nil
}
func loadTree(q queryer, id string) (source.Tree, map[string][]byte, error) {
	if e := safeID(id); e != nil {
		return nil, nil, e
	}
	var b []byte
	if e := q.QueryRow("SELECT manifest FROM trees WHERE id=?", id).Scan(&b); e != nil {
		return nil, nil, e
	}
	var tree source.Tree
	if e := source.DecodeCanonical(b, &tree); e != nil {
		return nil, nil, e
	}
	if source.ID("tree", b) != id {
		return nil, nil, errors.New("corrupt tree identity")
	}
	blobs, e := loadTreeBlobs(q, tree)
	if e != nil {
		return nil, nil, e
	}
	if e := tree.Validate(blobs); e != nil {
		return nil, nil, e
	}
	rows, e := q.Query("SELECT path,kind,mode,blob_digest FROM tree_entries WHERE tree_id=? ORDER BY path", id)
	if e != nil {
		return nil, nil, e
	}
	defer rows.Close()
	mirror := source.Tree{}
	for rows.Next() {
		var ent source.Entry
		var blob sql.NullString
		if e = rows.Scan(&ent.Path, &ent.Kind, &ent.Mode, &blob); e != nil {
			return nil, nil, e
		}
		ent.Blob = stringPointer(blob)
		mirror = append(mirror, ent)
	}
	if e = rows.Err(); e != nil {
		return nil, nil, e
	}
	other, e := source.Canonical(mirror)
	if e != nil {
		return nil, nil, e
	}
	if !bytes.Equal(b, other) {
		return nil, nil, errors.New("manifest/entry mismatch")
	}
	return tree, blobs, nil
}

// loadTreeBlobs reads at most the referenced bounded files in one query. Its
// caller must run Tree.Validate to verify every source digest and tree rule.
func loadTreeBlobs(q queryer, tree source.Tree) (map[string][]byte, error) {
	if tree == nil || len(tree) > source.MaxEntries {
		return nil, errors.New("invalid tree entry count")
	}
	refs := map[string]bool{}
	files := 0
	for _, entry := range tree {
		if entry.Blob != nil {
			files++
			if files > source.MaxFiles || !source.ValidID(*entry.Blob, 64) {
				return nil, errors.New("invalid tree blob references")
			}
			refs[*entry.Blob] = true
		}
	}
	blobs := map[string][]byte{}
	if len(refs) == 0 {
		return blobs, nil
	}
	args := []any{source.MaxFileBytes}
	for id := range refs {
		args = append(args, id)
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(refs)), ",")
	rows, e := q.Query("SELECT digest,CASE WHEN typeof(bytes)='blob' THEN length(bytes) ELSE -1 END,CASE WHEN typeof(bytes)='blob' AND length(bytes)<=? THEN bytes ELSE NULL END FROM blobs WHERE digest IN ("+marks+")", args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var length int
		var data []byte
		if e = rows.Scan(&id, &length, &data); e != nil {
			return nil, e
		}
		if length > source.MaxFileBytes || length != len(data) {
			return nil, errors.New("referenced file byte limit or length mismatch")
		}
		blobs[id] = data
	}
	return blobs, rows.Err()
}

func loadRevision(q queryer, id, objective string) (source.Revision, error) {
	var r source.Revision
	if e := safeID(id); e != nil {
		return r, e
	}
	var parent sql.NullString
	var deps []byte
	var owner string
	e := q.QueryRow("SELECT r.change_id,r.tree_id,r.parent_id,r.dependencies,c.objective_id FROM revisions r JOIN changes c ON c.id=r.change_id WHERE r.id=?", id).Scan(&r.ChangeID, &r.TreeID, &parent, &deps, &owner)
	if e != nil {
		return r, e
	}
	r.ParentID = stringPointer(parent)
	if owner != objective || !source.ValidID(r.ChangeID, 32) {
		return r, errors.New("foreign revision or invalid change")
	}
	if e = source.DecodeCanonical(deps, &r.Dependencies); e != nil {
		return r, e
	}
	computed, e := source.ObjectID("revision", r)
	if e != nil {
		return r, e
	}
	if computed != id {
		return r, errors.New("corrupt revision identity")
	}
	return r, nil
}
func validateRevision(q queryer, r source.Revision, tree source.Tree, objective string) error {
	before := source.Tree{}
	if r.ParentID != nil {
		p, e := loadRevision(q, *r.ParentID, objective)
		if e != nil {
			return e
		}
		before, _, e = loadTree(q, p.TreeID)
		if e != nil {
			return e
		}
	}
	if e := source.ValidateDependencies(r.Dependencies, before, tree); e != nil {
		return e
	}
	for _, id := range r.Dependencies.Revisions {
		if _, e := loadRevision(q, id, objective); e != nil {
			return e
		}
	}
	return nil
}
func insertTree(tx *sql.Tx, tree source.Tree, blobs map[string][]byte) (string, error) {
	if e := tree.Validate(blobs); e != nil {
		return "", e
	}
	for _, entry := range tree {
		if entry.Blob == nil {
			continue
		}
		b := blobs[*entry.Blob]
		if b == nil {
			b = []byte{}
		}
		if _, e := tx.Exec("INSERT INTO blobs(digest,bytes) VALUES(?,?) ON CONFLICT(digest) DO NOTHING", *entry.Blob, b); e != nil {
			return "", e
		}
		if _, e := loadBlob(tx, *entry.Blob); e != nil {
			return "", e
		}
	}
	manifest, e := source.Canonical(tree)
	if e != nil {
		return "", e
	}
	id := source.ID("tree", manifest)
	result, e := tx.Exec("INSERT INTO trees VALUES(?,?) ON CONFLICT(id) DO NOTHING", id, manifest)
	if e != nil {
		return "", e
	}
	n, e := result.RowsAffected()
	if e != nil {
		return "", e
	}
	if n == 1 {
		for _, entry := range tree {
			if _, e = tx.Exec("INSERT INTO tree_entries VALUES(?,?,?,?,?)", id, entry.Path, entry.Kind, entry.Mode, nullID(entry.Blob)); e != nil {
				return "", e
			}
		}
	}
	if _, _, e = loadTree(tx, id); e != nil {
		return "", e
	}
	return id, nil
}
func (s *Store) NewChange(intent string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !validIntent(intent) || !utf8.ValidString(intent) {
		return "", errors.New("invalid intent")
	}
	id, e := source.NewID()
	if e != nil {
		return "", e
	}
	e = s.transaction(func(tx *sql.Tx) error {
		_, e := tx.Exec("INSERT INTO changes VALUES(?,?,?)", id, s.objective, intent)
		return e
	})
	return id, e
}
func (s *Store) Publish(p Proposal) (Published, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out Published
	e := s.transaction(func(tx *sql.Tx) error { var e error; out, e = s.publish(tx, p); return e })
	return out, e
}
func (s *Store) publish(tx *sql.Tx, p Proposal) (Published, error) {
	var out Published
	if !source.ValidID(p.Revision.ChangeID, 32) {
		return out, errors.New("invalid change ID")
	}
	e := func() error {
		var objective string
		if e := tx.QueryRow("SELECT objective_id FROM changes WHERE id=?", p.Revision.ChangeID).Scan(&objective); e != nil {
			return e
		}
		if objective != s.objective {
			return errors.New("foreign change")
		}
		blobs := map[string][]byte{}
		for _, entry := range p.Tree {
			if entry.Blob != nil {
				data, ok := p.Blobs[*entry.Blob]
				if !ok {
					var e error
					data, e = loadBlob(tx, *entry.Blob)
					if e != nil {
						return e
					}
				}
				blobs[*entry.Blob] = data
			}
		}
		treeID, e := insertTree(tx, p.Tree, blobs)
		if e != nil {
			return e
		}
		if treeID != p.Revision.TreeID {
			return errors.New("expected tree mismatch")
		}
		if e = validateRevision(tx, p.Revision, p.Tree, s.objective); e != nil {
			return e
		}
		deps, e := source.Canonical(p.Revision.Dependencies)
		if e != nil {
			return e
		}
		id, e := source.ObjectID("revision", p.Revision)
		if e != nil {
			return e
		}
		if _, e = tx.Exec("INSERT INTO revisions VALUES(?,?,?,?,?) ON CONFLICT(id) DO NOTHING", id, p.Revision.ChangeID, treeID, nullID(p.Revision.ParentID), deps); e != nil {
			return e
		}
		if _, e = loadRevision(tx, id, s.objective); e != nil {
			return e
		}
		out = Published{p.Revision.ChangeID, id, treeID}
		return nil
	}()
	return out, e
}

func (s *Store) Revision(id string) (source.Revision, source.Tree, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return source.Revision{}, nil, ErrClosed
	}
	r, e := loadRevision(s.db, id, s.objective)
	if e != nil {
		return r, nil, e
	}
	tree, _, e := loadTree(s.db, r.TreeID)
	if e == nil {
		e = validateRevision(s.db, r, tree, s.objective)
	}
	return r, tree, e
}
func (s *Store) Snapshot(input, change, intent string, parent *string, reads, revisions []string) (Published, error) {
	var out Published
	if e := source.Disjoint(input, s.root); e != nil {
		return out, e
	}
	tree, blobs, e := source.Snapshot(input)
	if e != nil {
		return out, e
	}
	before := source.Tree{}
	if parent != nil {
		_, before, e = s.Revision(*parent)
		if e != nil {
			return out, e
		}
	}
	deps, e := source.NewDependencies(before, tree, reads, revisions)
	if e != nil {
		return out, e
	}
	if change == "" {
		change, e = s.NewChange(intent)
		if e != nil {
			return out, e
		}
	}
	treeID, e := source.ObjectID("tree", tree)
	if e != nil {
		return out, e
	}
	return s.Publish(Proposal{source.Revision{ChangeID: change, Dependencies: deps, ParentID: parent, TreeID: treeID}, tree, blobs})
}
func (s *Store) Materialize(revision string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return "", ErrClosed
	}
	r, e := loadRevision(s.db, revision, s.objective)
	if e != nil {
		return "", e
	}
	tree, blobs, e := loadTree(s.db, r.TreeID)
	if e != nil {
		return "", e
	}
	if e = validateRevision(s.db, r, tree, s.objective); e != nil {
		return "", e
	}
	if e = s.stateSize(); e != nil {
		return "", e
	}
	var size int64
	for _, ent := range tree {
		if ent.Blob != nil {
			size += int64(len(blobs[*ent.Blob]))
		}
	}
	if e = s.capacity(size + int64(len(tree)+1)*4096); e != nil {
		return "", e
	}
	dir, e := os.MkdirTemp(filepath.Join(s.root, "scratch"), "source-")
	if e != nil {
		return "", e
	}
	if e = source.Populate(dir, tree, blobs); e != nil {
		_ = os.RemoveAll(dir)
		return "", e
	}
	return dir, nil
}
func (s *Store) capacity(extra int64) error {
	total, e := s.managedBytes()
	if e != nil {
		return e
	}
	if extra < 0 || extra > MaxStateBytes-total {
		return errors.New("managed state capacity")
	}
	return nil
}

// History pages immutable identities by lexicographic cursor; source is never pruned.
func (s *Store) History(after string, limit int) ([]HistoryEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	if limit < 1 || limit > 100 || after != "" && !source.ValidID(after, 64) {
		return nil, errors.New("invalid history page")
	}
	rows, e := s.db.Query("SELECT r.id,r.change_id,r.tree_id,r.parent_id FROM revisions r JOIN changes c ON c.id=r.change_id WHERE c.objective_id=? AND r.id>? ORDER BY r.id LIMIT ?", s.objective, after, limit)
	if e != nil {
		return nil, e
	}
	result := []HistoryEntry{}
	for rows.Next() {
		var h HistoryEntry
		var parent sql.NullString
		if e = rows.Scan(&h.RevisionID, &h.ChangeID, &h.TreeID, &parent); e != nil {
			rows.Close()
			return nil, e
		}
		h.ParentID = stringPointer(parent)
		result = append(result, h)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	for _, h := range result {
		r, e := loadRevision(s.db, h.RevisionID, s.objective)
		if e != nil {
			return nil, e
		}
		tree, _, e := loadTree(s.db, r.TreeID)
		if e != nil {
			return nil, e
		}
		if e = validateRevision(s.db, r, tree, s.objective); e != nil {
			return nil, e
		}
	}
	return result, nil
}
func ids(q queryer, sqlQuery string) ([]string, error) {
	rows, e := q.Query(sqlQuery)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			return nil, e
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
func (s *Store) verifySource() error {
	var retained int64
	if e := s.db.QueryRow("SELECT COALESCE(SUM(length(bytes)),0) FROM blobs").Scan(&retained); e != nil {
		return e
	}
	if retained > source.MaxSourceBytes {
		return errors.New("retained source limit")
	}
	list, e := ids(s.db, "SELECT digest FROM blobs")
	if e != nil {
		return e
	}
	var total int
	for _, id := range list {
		b, e := loadBlob(s.db, id)
		if e != nil {
			return e
		}
		total += len(b)
		if total > source.MaxSourceBytes {
			return errors.New("retained source limit")
		}
	}
	list, e = ids(s.db, "SELECT id FROM trees")
	if e != nil {
		return e
	}
	for _, id := range list {
		if _, _, e = loadTree(s.db, id); e != nil {
			return e
		}
	}
	list, e = ids(s.db, "SELECT id FROM revisions")
	if e != nil {
		return e
	}
	parents := map[string]string{}
	for _, id := range list {
		r, e := loadRevision(s.db, id, s.objective)
		if e != nil {
			return e
		}
		tree, _, e := loadTree(s.db, r.TreeID)
		if e != nil {
			return e
		}
		if e = validateRevision(s.db, r, tree, s.objective); e != nil {
			return e
		}
		if r.ParentID != nil {
			parents[id] = *r.ParentID
		}
	}
	for _, id := range list {
		seen := map[string]bool{}
		for id != "" {
			if seen[id] {
				return errors.New("revision ancestry cycle")
			}
			seen[id] = true
			id = parents[id]
		}
	}
	policies, e := ids(s.db, "SELECT digest FROM policies")
	if e != nil {
		return e
	}
	for _, id := range policies {
		var b []byte
		if e = s.db.QueryRow("SELECT body FROM policies WHERE digest=?", id).Scan(&b); e != nil {
			return e
		}
		if source.ID("policy", b) != id {
			return errors.New("corrupt policy")
		}
	}
	comps, e := ids(s.db, "SELECT id FROM compositions")
	if e != nil {
		return e
	}
	for _, id := range comps {
		if _, e = s.loadComposition(id); e != nil {
			return e
		}
	}
	return s.stateSize()
}

// Compose combines whole-path edits against an explicit immutable base. All read
// preconditions are checked against that base, and overlapping writes are rejected.
// Full independent validation remains mandatory even when structural composition passes.
func (s *Store) Compose(base string, members []string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var id string
	e := s.transaction(func(tx *sql.Tx) error { var e error; id, e = s.compose(tx, base, members); return e })
	return id, e
}
func (s *Store) compose(tx *sql.Tx, base string, members []string) (string, error) {
	var id string
	members = slices.Clone(members)
	slices.Sort(members)
	if len(members) == 0 || len(members) > 8 || len(slices.Compact(slices.Clone(members))) != len(members) {
		return "", errors.New("invalid composition members")
	}
	e := func() error {
		baseRev, e := loadRevision(tx, base, s.objective)
		if e != nil {
			return e
		}
		before, blobs, e := loadTree(tx, baseRev.TreeID)
		if e != nil {
			return e
		}
		ancestry := map[string]bool{}
		for id := base; id != ""; {
			if ancestry[id] {
				return errors.New("base ancestry cycle")
			}
			ancestry[id] = true
			r, e := loadRevision(tx, id, s.objective)
			if e != nil {
				return e
			}
			if r.ParentID == nil {
				break
			}
			id = *r.ParentID
		}
		memberSet := map[string]bool{}
		for _, id := range members {
			memberSet[id] = true
		}
		view := before.Index()
		writes := map[string]bool{}
		for _, member := range members {
			r, e := loadRevision(tx, member, s.objective)
			if e != nil {
				return e
			}
			if r.ParentID != nil && !ancestry[*r.ParentID] {
				return errors.New("member parent must be in base ancestry; publish an explicit repair")
			}
			for _, dependency := range r.Dependencies.Revisions {
				if !ancestry[dependency] && !memberSet[dependency] {
					return errors.New("missing composition dependency")
				}
			}
			tree, newBlobs, e := loadTree(tx, r.TreeID)
			if e != nil {
				return e
			}
			if e = validateRevision(tx, r, tree, s.objective); e != nil {
				return e
			}
			for _, read := range r.Dependencies.Reads {
				v, e := before.Version(read.Path)
				if e != nil {
					return e
				}
				if v != read.Version {
					return ErrConflict
				}
			}
			after := tree.Index()
			for _, p := range r.Dependencies.Writes {
				if writes[p] {
					return ErrConflict
				}
				writes[p] = true
				if ent, ok := after[p]; ok {
					view[p] = ent
				} else {
					delete(view, p)
				}
			}
			for blob, data := range newBlobs {
				blobs[blob] = data
			}
		}
		// A member's reads must also survive every other member's writes. The structural
		// oracle cannot decide semantic conflicts; K04 independently validates all results.
		final := source.Tree{}
		for _, ent := range view {
			final = append(final, ent)
		}
		slices.SortFunc(final, func(a, b source.Entry) int {
			if a.Path < b.Path {
				return -1
			}
			if a.Path > b.Path {
				return 1
			}
			return 0
		})
		for _, member := range members {
			r, e := loadRevision(tx, member, s.objective)
			if e != nil {
				return e
			}
			own := map[string]bool{}
			for _, p := range r.Dependencies.Writes {
				own[p] = true
			}
			for _, read := range r.Dependencies.Reads {
				if own[read.Path] {
					continue
				}
				v, e := final.Version(read.Path)
				if e != nil {
					return e
				}
				if v != read.Version {
					return ErrConflict
				}
			}
		}
		treeID, e := insertTree(tx, final, blobs)
		if e != nil {
			return e
		}
		c := source.Composition{BaseRevision: base, Members: members, ObjectiveID: s.objective, TreeID: treeID}
		id, e = source.ObjectID("composition", c)
		if e != nil {
			return e
		}
		m, e := source.Canonical(members)
		if e != nil {
			return e
		}
		_, e = tx.Exec("INSERT INTO compositions VALUES(?,?,?,?,?,1) ON CONFLICT(id) DO NOTHING", id, s.objective, base, treeID, m)
		return e
	}()
	return id, e
}

func (s *Store) loadComposition(id string) (source.Composition, error) {
	var c source.Composition
	if e := safeID(id); e != nil {
		return c, e
	}
	var m []byte
	var full int
	if e := s.db.QueryRow("SELECT objective_id,base_revision,tree_id,members,full_validation FROM compositions WHERE id=?", id).Scan(&c.ObjectiveID, &c.BaseRevision, &c.TreeID, &m, &full); e != nil {
		return c, e
	}
	if e := source.DecodeCanonical(m, &c.Members); e != nil {
		return c, e
	}
	got, e := source.ObjectID("composition", c)
	if e != nil {
		return c, e
	}
	if got != id || c.ObjectiveID != s.objective || full != 1 || len(c.Members) == 0 || len(c.Members) > 8 || !slices.IsSorted(c.Members) || len(slices.Compact(slices.Clone(c.Members))) != len(c.Members) {
		return c, errors.New("invalid composition")
	}
	if _, e = loadRevision(s.db, c.BaseRevision, s.objective); e != nil {
		return c, e
	}
	if _, _, e = loadTree(s.db, c.TreeID); e != nil {
		return c, e
	}
	for _, member := range c.Members {
		if _, e = loadRevision(s.db, member, s.objective); e != nil {
			return c, e
		}
	}
	return c, nil
}
func (s *Store) Verify() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	if e := s.check(); e != nil {
		return fmt.Errorf("source integrity: %w", e)
	}
	return nil
}
