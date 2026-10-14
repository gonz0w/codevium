// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	s, e := Init(filepath.Join(t.TempDir(), "project"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}
func publish(t *testing.T, s *Store, parent *string, change string, files map[string]string, reads ...string) Published {
	t.Helper()
	tree := source.Tree{}
	blobs := map[string][]byte{}
	paths := []string{}
	for p := range files {
		paths = append(paths, p)
	}
	sortStrings(paths)
	for _, p := range paths {
		b := []byte(files[p])
		id := source.ID("blob", b)
		blobs[id] = b
		tree = append(tree, source.Entry{Blob: &id, Kind: "file", Mode: 0644, Path: p})
	}
	before := source.Tree{}
	var e error
	if parent != nil {
		_, before, e = s.Revision(*parent)
		if e != nil {
			t.Fatal(e)
		}
	}
	if change == "" {
		change, e = s.NewChange("test source intent")
		if e != nil {
			t.Fatal(e)
		}
	}
	d, e := source.NewDependencies(before, tree, reads, nil)
	if e != nil {
		t.Fatal(e)
	}
	treeID, e := source.ObjectID("tree", tree)
	if e != nil {
		t.Fatal(e)
	}
	got, e := s.Publish(Proposal{source.Revision{ChangeID: change, Dependencies: d, ParentID: parent, TreeID: treeID}, tree, blobs})
	if e != nil {
		t.Fatal(e)
	}
	return got
}
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
func scalar(t *testing.T, s *Store, q string) int {
	t.Helper()
	var n int
	if e := s.db.QueryRow(q).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}
func TestPersistentSourceHistoryAndRename(t *testing.T) {
	s := newStore(t)
	base := publish(t, s, nil, "", map[string]string{"old": "\x00\xff"})
	next := publish(t, s, &base.RevisionID, base.ChangeID, map[string]string{"new": "\x00\xff"})
	root := s.root
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e := Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	r, tree, e := s.Revision(next.RevisionID)
	if e != nil {
		t.Fatal(e)
	}
	if r.ChangeID != base.ChangeID || strings.Join(r.Dependencies.Writes, ",") != "new,old" {
		t.Fatal("rename or stable change identity lost")
	}
	dir, e := s.Materialize(next.RevisionID)
	if e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(filepath.Join(dir, "new"))
	if e != nil || !bytes.Equal(b, []byte{0, 255}) {
		t.Fatal("wrong persisted bytes", e)
	}
	if len(tree) != 1 {
		t.Fatal("tree count")
	}
	old, e := s.Materialize(base.RevisionID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(old, "old")); e != nil {
		t.Fatal("history changed")
	}
	page, e := s.History("", 1)
	if e != nil || len(page) != 1 {
		t.Fatal(page, e)
	}
	second, e := s.History(page[0].RevisionID, 1)
	if e != nil || len(second) != 1 || second[0].RevisionID == page[0].RevisionID {
		t.Fatal("history cursor", e)
	}
	if scalar(t, s, "SELECT count(*) FROM revisions") != 2 || scalar(t, s, "SELECT count(*) FROM blobs") != 1 {
		t.Fatal("immutable deduplication failed")
	}
	if _, e = s.Snapshot(s.root, "", "invalid governing snapshot", nil, nil, nil); e == nil {
		t.Fatal("snapshot of authority allowed")
	}
}
func TestCompositionCausalIdentityConflictsAndReads(t *testing.T) {
	s := newStore(t)
	base := publish(t, s, nil, "", map[string]string{"a": "0", "b": "0"})
	a := publish(t, s, &base.RevisionID, "", map[string]string{"a": "1", "b": "0"})
	b := publish(t, s, &base.RevisionID, "", map[string]string{"a": "0", "b": "1"})
	first, e := s.Compose(base.RevisionID, []string{a.RevisionID, b.RevisionID})
	if e != nil {
		t.Fatal(e)
	}
	reverse, e := s.Compose(base.RevisionID, []string{b.RevisionID, a.RevisionID})
	if e != nil || first != reverse {
		t.Fatal("noncanonical members", e)
	}
	same := publish(t, s, &base.RevisionID, "", map[string]string{"a": "1", "b": "0"})
	different, e := s.Compose(base.RevisionID, []string{same.RevisionID, b.RevisionID})
	if e != nil || first == different {
		t.Fatal("causal identity collapsed", e)
	}
	conflict := publish(t, s, &base.RevisionID, "", map[string]string{"a": "2", "b": "0"})
	if _, e = s.Compose(base.RevisionID, []string{a.RevisionID, conflict.RevisionID}); !errors.Is(e, ErrConflict) {
		t.Fatal("overlapping writes accepted", e)
	}
	negative := publish(t, s, &base.RevisionID, "", map[string]string{"a": "1", "b": "0"}, "missing")
	adds := publish(t, s, &base.RevisionID, "", map[string]string{"a": "0", "b": "0", "missing": "now present"})
	if _, e = s.Compose(base.RevisionID, []string{negative.RevisionID, adds.RevisionID}); !errors.Is(e, ErrConflict) {
		t.Fatal("negative read invalidated", e)
	}
	reads := publish(t, s, &base.RevisionID, "", map[string]string{"a": "1", "b": "0"}, "b")
	if _, e = s.Compose(base.RevisionID, []string{reads.RevisionID, b.RevisionID}); !errors.Is(e, ErrConflict) {
		t.Fatal("positive read invalidated", e)
	}
	if _, e = s.Compose(a.RevisionID, []string{conflict.RevisionID}); !errors.Is(e, ErrConflict) {
		t.Fatal("stale base read accepted", e)
	}
}
func TestCorruptionRejectedBeforeOutput(t *testing.T) {
	for _, fault := range []string{"blob", "missing-blob", "manifest", "entry", "revision", "dependencies"} {
		t.Run(fault, func(t *testing.T) {
			s := newStore(t)
			p := publish(t, s, nil, "", map[string]string{"x": "content"})
			switch fault {
			case "blob":
				_, _ = s.db.Exec("DROP TRIGGER immutable_blob")
				_, _ = s.db.Exec("UPDATE blobs SET bytes=x'00'")
			case "missing-blob":
				_, _ = s.db.Exec("PRAGMA foreign_keys=OFF")
				_, _ = s.db.Exec("DELETE FROM blobs")
			case "manifest":
				_, _ = s.db.Exec("DROP TRIGGER immutable_tree")
				_, _ = s.db.Exec("UPDATE trees SET manifest='[] '")
			case "entry":
				_, _ = s.db.Exec("DROP TRIGGER immutable_entry")
				_, _ = s.db.Exec("UPDATE tree_entries SET mode=493")
			case "revision":
				_, _ = s.db.Exec("PRAGMA foreign_keys=OFF")
				_, _ = s.db.Exec("DROP TRIGGER immutable_revision")
				_, _ = s.db.Exec("UPDATE revisions SET tree_id=?", strings.Repeat("0", 64))
			case "dependencies":
				_, _ = s.db.Exec("DROP TRIGGER immutable_revision")
				_, _ = s.db.Exec(`UPDATE revisions SET dependencies='{"reads":[],"revisions":[],"writes":[]}'`)
			}
			before, _ := os.ReadDir(filepath.Join(s.root, "scratch"))
			if _, e := s.Materialize(p.RevisionID); e == nil {
				t.Fatal("corruption materialized")
			}
			after, _ := os.ReadDir(filepath.Join(s.root, "scratch"))
			if len(before) != len(after) {
				t.Fatal("output allocated before integrity check")
			}
			if s.Verify() == nil {
				t.Fatal("corruption verified")
			}
		})
	}
}
func TestPublishRollbackImmutabilityAndForeignDependencies(t *testing.T) {
	s := newStore(t)
	base := publish(t, s, nil, "", map[string]string{"x": "old"})
	for _, table := range []string{"blobs", "trees", "tree_entries", "revisions", "policies"} {
		if _, e := s.db.Exec("UPDATE " + table + " SET " + map[string]string{"blobs": "digest=digest", "trees": "id=id", "tree_entries": "path=path", "revisions": "id=id", "policies": "digest=digest"}[table]); e == nil {
			t.Fatalf("mutable %s", table)
		}
	}
	r, tree, e := s.Revision(base.RevisionID)
	if e != nil {
		t.Fatal(e)
	}
	r.Dependencies.Revisions = []string{strings.Repeat("0", 64)}
	count := scalar(t, s, "SELECT count(*) FROM revisions")
	if _, e = s.Publish(Proposal{Revision: r, Tree: tree}); e == nil {
		t.Fatal("missing dependency")
	}
	if scalar(t, s, "SELECT count(*) FROM revisions") != count {
		t.Fatal("partial revision")
	}
	// Existing revision from a distinct objective must not become a dependency.
	foreignID, _ := source.NewID()
	_, e = s.db.Exec("INSERT INTO objectives SELECT ?,1,'proposed',charter_digest,NULL,0,0,0,0,NULL FROM objectives LIMIT 1", foreignID)
	if e != nil {
		t.Fatal(e)
	}
	_, e = s.db.Exec("UPDATE changes SET objective_id=? WHERE id=?", foreignID, base.ChangeID)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Revision(base.RevisionID); e == nil {
		t.Fatal("foreign objective exposed")
	}
}
func TestHeadCASAndActualCommitFailure(t *testing.T) {
	s := newStore(t)
	a := publish(t, s, nil, "", map[string]string{"x": "a"})
	b := publish(t, s, nil, "", map[string]string{"x": "b"})
	var wg sync.WaitGroup
	wins := 0
	var mu sync.Mutex
	for _, id := range []string{a.RevisionID, b.RevisionID} {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			s.mu.Lock()
			e := s.transaction(func(tx *sql.Tx) error { return s.advanceHead(tx, nil, id) })
			s.mu.Unlock()
			if e == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			} else if !errors.Is(e, ErrConflict) {
				t.Error(e)
			}
		}(id)
	}
	wg.Wait()
	if wins != 1 || scalar(t, s, "SELECT count(*) FROM events WHERE kind='source-accepted'") != 1 {
		t.Fatal("CAS had multiple winners")
	}
	head, e := s.Head()
	if e != nil {
		t.Fatal(e)
	}
	next := b.RevisionID
	if head == next {
		next = a.RevisionID
	}
	s.beforeCommit = func(tx *sql.Tx) error {
		if _, e := tx.Exec("PRAGMA defer_foreign_keys=ON"); e != nil {
			return e
		}
		_, e := tx.Exec("INSERT INTO changes VALUES(?,?,?)", "bad-change", "missing-objective", "fail at real COMMIT")
		return e
	}
	s.mu.Lock()
	e = s.transaction(func(tx *sql.Tx) error { return s.advanceHead(tx, &head, next) })
	s.mu.Unlock()
	s.beforeCommit = nil
	if e == nil {
		t.Fatal("COMMIT fault not injected")
	}
	unchanged, e := s.Head()
	if e != nil || head != unchanged || scalar(t, s, "SELECT count(*) FROM events") != 1 {
		t.Fatal("COMMIT failure changed accepted view", e)
	}
	if s.Verify() != nil {
		t.Fatal("rollback lost integrity")
	}
}
func TestLockPermissionsAndUnsupportedSchema(t *testing.T) {
	s := newStore(t)
	if _, e := Open(s.root); e == nil {
		t.Fatal("second writer opened")
	}
	if _, e := Init(s.root); e == nil {
		t.Fatal("existing project overwritten")
	}
	link := filepath.Join(t.TempDir(), "link")
	if e := os.Symlink(s.root, link); e != nil {
		t.Fatal(e)
	}
	if _, e := Open(link); e == nil {
		t.Fatal("symlink project accepted")
	}
	root := s.root
	_, e := s.db.Exec("PRAGMA user_version=99")
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(root, "state", "store.db")
	before, _ := os.ReadFile(path)
	if _, e = Open(root); e == nil {
		t.Fatal("unsupported schema opened")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("unsupported database mutated")
	}
	if e = os.Chmod(filepath.Join(root, "state"), 0755); e != nil {
		t.Fatal(e)
	}
	if _, e = Open(root); e == nil {
		t.Fatal("permissive state accepted")
	}
}
func TestRuntimeSchemaMatchesAdmittedSchema(t *testing.T) {
	b, e := os.ReadFile("../../docs/milestones/M2-local-kernel/schema.sql")
	if e != nil {
		t.Fatal(e)
	}
	if string(b) != schema {
		t.Fatal("runtime DDL drifted from admitted format")
	}
}

func TestSourceAndManagedStateExhaustionRollback(t *testing.T) {
	s := newStore(t)
	base := publish(t, s, nil, "", map[string]string{"x": "old"})
	content := make([]byte, source.MaxSourceBytes-3)
	digest := source.ID("blob", content)
	if e := s.transaction(func(tx *sql.Tx) error { _, e := tx.Exec("INSERT INTO blobs VALUES(?,?)", digest, content); return e }); e != nil {
		t.Fatal(e)
	}
	change, e := s.NewChange("source budget denial")
	if e != nil {
		t.Fatal(e)
	}
	tree := source.Tree{}
	id := source.ID("blob", []byte("new bytes"))
	tree = append(tree, source.Entry{Blob: &id, Kind: "file", Mode: 0644, Path: "x"})
	treeID, _ := source.ObjectID("tree", tree)
	deps, _ := source.NewDependencies(source.Tree{}, tree, nil, nil)
	if _, e = s.Publish(Proposal{Revision: source.Revision{ChangeID: change, TreeID: treeID, Dependencies: deps}, Tree: tree, Blobs: map[string][]byte{id: []byte("new bytes")}}); e == nil {
		t.Fatal("retained source budget exceeded")
	}
	if scalar(t, s, "SELECT count(*) FROM revisions") != 1 {
		t.Fatal("failed source allocation published")
	}
	if _, _, e = s.Revision(base.RevisionID); e != nil {
		t.Fatal("old source lost")
	}
	path := filepath.Join(s.root, "artifacts", "capacity-fixture")
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Truncate(MaxStateBytes); e != nil {
		t.Fatal(e)
	}
	f.Close()
	if _, e = s.Materialize(base.RevisionID); e == nil {
		t.Fatal("managed state budget exceeded")
	}
	if _, e = s.NewChange("out of capacity"); e == nil {
		t.Fatal("state allocation continued")
	}
}
func TestPinnedSQLiteRuntimeAndExtensionBoundary(t *testing.T) {
	s := newStore(t)
	var version, id string
	var omitted int
	if e := s.db.QueryRow("SELECT sqlite_version(),sqlite_source_id(),sqlite_compileoption_used('OMIT_LOAD_EXTENSION')").Scan(&version, &id, &omitted); e != nil {
		t.Fatal(e)
	}
	if version != "3.53.4" || id != "2026-07-24 19:02:57 bf7c7f30031888f4e796e429ab3978879485813aaca6f641c7b33e4e09459bcc" || omitted != 1 {
		t.Fatal("wrong linked SQLite profile", version, id, omitted)
	}
	if _, e := s.db.Exec("SELECT load_extension('source-cannot-load-code')"); e == nil {
		t.Fatal("extension entry point exposed")
	}
}

func TestDirectoryMembershipAndCausalCompositionPrerequisites(t *testing.T) {
	s := newStore(t)
	input := t.TempDir()
	if e := os.Mkdir(filepath.Join(input, "dir"), 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(input, "x"), []byte("old"), 0644); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(filepath.Join(input, "dir"), 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(filepath.Join(input, "x"), 0644); e != nil {
		t.Fatal(e)
	}
	base, e := s.Snapshot(input, "", "baseline directories", nil, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(input, "x"), []byte("updated"), 0644); e != nil {
		t.Fatal(e)
	}
	reads, e := s.Snapshot(input, "", "observe membership", &base.RevisionID, []string{"dir"}, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(input, "x"), []byte("old"), 0644); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(input, "dir", "child"), []byte("new"), 0644); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(filepath.Join(input, "dir", "child"), 0644); e != nil {
		t.Fatal(e)
	}
	adds, e := s.Snapshot(input, "", "change directory membership", &base.RevisionID, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Compose(base.RevisionID, []string{reads.RevisionID, adds.RevisionID}); !errors.Is(e, ErrConflict) {
		t.Fatal("directory read invalidated", e)
	}
	dependent, e := s.Snapshot(input, "", "causal dependency", &base.RevisionID, nil, []string{reads.RevisionID})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Compose(base.RevisionID, []string{dependent.RevisionID}); e == nil {
		t.Fatal("omitted causal member")
	}
	if _, e = s.Compose(base.RevisionID, []string{dependent.RevisionID, reads.RevisionID}); !errors.Is(e, ErrConflict) {
		t.Fatal("dependency did not retain read constraint", e)
	}
	child, e := s.Snapshot(input, "", "intermediate parent", &dependent.RevisionID, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Compose(base.RevisionID, []string{child.RevisionID}); e == nil {
		t.Fatal("uncomposed parent dropped")
	}
}
func TestUnsafeSidecarDeniedBeforeSQLiteOpen(t *testing.T) {
	s := newStore(t)
	root := s.root
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	sentinel := filepath.Join(t.TempDir(), "foreign")
	if e := os.WriteFile(sentinel, []byte("untouched"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(sentinel, filepath.Join(root, "state", "store.db-wal")); e != nil {
		t.Fatal(e)
	}
	if opened, e := Open(root); e == nil {
		opened.Close()
		t.Fatal("SQLite sidecar symlink followed")
	}
	b, e := os.ReadFile(sentinel)
	if e != nil || string(b) != "untouched" {
		t.Fatal("foreign sidecar target changed", e)
	}
}

func TestSourceLimitsMatchAdmittedBudgets(t *testing.T) {
	body, e := os.ReadFile("../../docs/milestones/M2-local-kernel/budgets.json")
	if e != nil {
		t.Fatal(e)
	}
	var budgets map[string]any
	if e = json.Unmarshal(body, &budgets); e != nil {
		t.Fatal(e)
	}
	for key, value := range map[string]int64{"source_files": source.MaxFiles, "source_file_bytes": source.MaxFileBytes, "accepted_source_bytes": source.MaxSourceBytes, "source_entries": source.MaxEntries, "tree_manifest_bytes": source.MaxManifestBytes, "managed_state_bytes": MaxStateBytes} {
		if budgets[key] != float64(value) {
			t.Fatalf("admitted source limit drift: %s", key)
		}
	}
}

func TestManagedBytesCountLinksWithoutFollowing(t *testing.T) {
	s := newStore(t)
	foreign := filepath.Join(t.TempDir(), strings.Repeat("x", 180))
	f, e := os.OpenFile(foreign, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Truncate(MaxStateBytes * 2); e != nil {
		t.Fatal(e)
	}
	f.Close()
	before, e := s.managedBytes()
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(foreign, filepath.Join(s.root, "artifacts", "foreign-link")); e != nil {
		t.Fatal(e)
	}
	after, e := s.managedBytes()
	if e != nil {
		t.Fatal("followed foreign link", e)
	}
	if after-before < int64(len(foreign)) {
		t.Fatal("link storage omitted")
	}
}
