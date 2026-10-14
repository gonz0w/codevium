// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"bytes"
	"database/sql"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

func TestBackupRestoreSourceAndCorruptSnapshots(t *testing.T) {
	s := newStore(t)
	base := publish(t, s, nil, "", map[string]string{"a": "one"})
	next := publish(t, s, &base.RevisionID, base.ChangeID, map[string]string{"b": "two"})
	if e := os.WriteFile(filepath.Join(s.root, "security", "canary"), []byte("private-source-test-canary"), 0600); e != nil {
		t.Fatal(e)
	}
	backup, e := s.Backup()
	if e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(filepath.Join(backup, "snapshot.db"))
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(b, []byte("private-source-test-canary")) {
		t.Fatal("security file leaked into database")
	}
	restored, e := RestoreSource(filepath.Join(t.TempDir(), "restored"), backup)
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	if restored.Objective() != s.Objective() {
		t.Fatal("source identity replaced")
	}
	if _, _, e = restored.Revision(base.RevisionID); e != nil {
		t.Fatal(e)
	}
	if _, _, e = restored.Revision(next.RevisionID); e != nil {
		t.Fatal(e)
	}
	var old, fresh string
	_ = s.db.QueryRow("SELECT incarnation FROM store_meta").Scan(&old)
	_ = restored.db.QueryRow("SELECT incarnation FROM store_meta").Scan(&fresh)
	if old == fresh {
		t.Fatal("incarnation reused")
	}
	if scalar(t, restored, "SELECT count(*) FROM store_meta WHERE mode='active'") != 0 {
		t.Fatal("source restore activated authority")
	}
	if _, e = RestoreSource(restored.root, backup); e == nil {
		t.Fatal("existing authority replaced")
	}
	for _, fault := range []string{"digest", "schema", "blob", "missing-object", "manifest", "sidecar", "metadata", "authority-state", "inventory", "foreign-key"} {
		t.Run(fault, func(t *testing.T) {
			dir := t.TempDir()
			if e := os.Chmod(dir, 0700); e != nil {
				t.Fatal(e)
			}
			for _, name := range []string{"snapshot.db", "manifest.json"} {
				b, e := os.ReadFile(filepath.Join(backup, name))
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			snapshot := filepath.Join(dir, "snapshot.db")
			if fault == "digest" {
				f, e := os.OpenFile(snapshot, os.O_WRONLY, 0)
				if e != nil {
					t.Fatal(e)
				}
				_, e = f.WriteAt([]byte("damage"), 100)
				f.Close()
				if e != nil {
					t.Fatal(e)
				}
			} else if fault == "manifest" {
				_ = os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"schema":2}`), 0600)
			} else if fault == "sidecar" {
				_ = os.WriteFile(snapshot+"-wal", []byte("untrusted"), 0600)
			} else {
				db, e := database(snapshot, false)
				if e != nil {
					t.Fatal(e)
				}
				switch fault {
				case "schema":
					_, e = db.Exec("PRAGMA user_version=2")
				case "blob":
					_, e = db.Exec("DROP TRIGGER immutable_blob")
					if e == nil {
						_, e = db.Exec("UPDATE blobs SET bytes=x'00'")
					}
				case "missing-object":
					_, e = db.Exec("PRAGMA foreign_keys=OFF")
					if e == nil {
						_, e = db.Exec("DELETE FROM blobs")
					}
				case "metadata":
					_, e = db.Exec("UPDATE store_meta SET generation=generation+1")
				case "inventory":
					_, e = db.Exec("DELETE FROM changes WHERE id NOT IN (SELECT change_id FROM revisions)")
				case "foreign-key":
					_, e = db.Exec("PRAGMA foreign_keys=OFF")
					if e == nil {
						_, e = db.Exec("UPDATE objectives SET charter_digest=?", strings.Repeat("0", 64))
					}
				case "authority-state":
					_, e = db.Exec("INSERT INTO principals VALUES('test','controller',?,1,1,0,NULL,'[]')", strings.Repeat("0", 64))
				}
				if e != nil {
					t.Fatal(e)
				}
				if e = db.Close(); e != nil {
					t.Fatal(e)
				}
				mbody, _ := os.ReadFile(filepath.Join(dir, "manifest.json"))
				var m backupManifest
				if e = source.DecodeCanonical(mbody, &m); e != nil {
					t.Fatal(e)
				}
				if fault == "inventory" {
					m.Objects.Blobs = []string{}
				}
				m.SnapshotSHA256, e = fileSHA(snapshot)
				if e != nil {
					t.Fatal(e)
				}
				mbody, _ = source.Canonical(m)
				if e = os.WriteFile(filepath.Join(dir, "manifest.json"), mbody, 0600); e != nil {
					t.Fatal(e)
				}
			}
			target := filepath.Join(t.TempDir(), "denied")
			if r, e := RestoreSource(target, dir); e == nil {
				r.Close()
				t.Fatal("corrupt snapshot restored")
			}
			if _, e := os.Stat(target); !os.IsNotExist(e) {
				t.Fatal("failed restore left project")
			}
		})
	}
}
func TestKilledWriterHelper(t *testing.T) {
	mode := os.Getenv("CODEVIUM_TEST_CRASH_MODE")
	if mode == "" {
		return
	}
	s, e := Open(os.Getenv("CODEVIUM_TEST_CRASH_ROOT"))
	if e != nil {
		t.Fatal(e)
	}
	if mode == "before" {
		s.beforeCommit = func(_ *sql.Tx) error {
			fmt.Println("ready")
			for {
				time.Sleep(time.Second)
			}
		}
	}
	_, e = s.NewChange("survive commit boundary")
	if e != nil {
		t.Fatal(e)
	}
	fmt.Println("ready")
	for {
		time.Sleep(time.Second)
	}
}
func TestKilledWriterBeforeAndAfterCommit(t *testing.T) {
	for _, mode := range []string{"before", "after"} {
		t.Run(mode, func(t *testing.T) {
			s := newStore(t)
			base := publish(t, s, nil, "", map[string]string{"saved": "source"})
			root := s.root
			before := scalar(t, s, "SELECT count(*) FROM changes")
			if e := s.Close(); e != nil {
				t.Fatal(e)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestKilledWriterHelper$")
			cmd.Env = append(os.Environ(), "CODEVIUM_TEST_CRASH_MODE="+mode, "CODEVIUM_TEST_CRASH_ROOT="+root)
			pipe, e := cmd.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			var diagnostics bytes.Buffer
			cmd.Stderr = &diagnostics
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			ready := make(chan error, 1)
			go func() {
				var b [6]byte
				_, e := io.ReadFull(pipe, b[:])
				if e == nil && string(b[:]) != "ready\n" {
					e = fmt.Errorf("unexpected helper: %q", b)
				}
				ready <- e
			}()
			select {
			case e = <-ready:
				if e != nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
					t.Fatal(e, diagnostics.String())
				}
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatal("writer did not reach boundary", diagnostics.String())
			}
			if e = cmd.Process.Kill(); e != nil {
				t.Fatal(e)
			}
			_ = cmd.Wait()
			reopened, e := Open(root)
			if e != nil {
				t.Fatal(e)
			}
			defer reopened.Close()
			if _, _, e = reopened.Revision(base.RevisionID); e != nil {
				t.Fatal("reachable source lost", e)
			}
			want := before
			if mode == "after" {
				want++
			}
			if scalar(t, reopened, "SELECT count(*) FROM changes") != want {
				t.Fatal("wrong crash boundary persisted")
			}
		})
	}
}
func TestChunkReceiptsContiguityAndIncompleteSource(t *testing.T) {
	s := newStore(t)
	principal, _ := source.NewID()
	if _, e := s.db.Exec("INSERT INTO principals VALUES(?,'controller',?,1,1,0,NULL,'[]')", principal, strings.Repeat("0", 64)); e != nil {
		t.Fatal(e)
	}
	// The test supplies a transaction as a future authenticated command handler would.
	// This registered-but-revoked fixture is not a usable product credential.
	chunk := func(request string, c Chunk) ([]byte, error) {
		var reply []byte
		e := s.transaction(func(tx *sql.Tx) error { var e error; reply, e = s.putChunk(tx, principal, request, c, 1); return e })
		return reply, e
	}
	request, _ := source.NewID()
	content := bytes.Repeat([]byte{0xff}, 32769)
	id := source.ID("blob", content)
	first := Chunk{id, content[:32768], false, 0, len(content)}
	a, e := chunk(request, first)
	if e != nil {
		t.Fatal(e)
	}
	generation := scalar(t, s, "SELECT generation FROM store_meta")
	b, e := chunk(request, first)
	if e != nil || !bytes.Equal(a, b) {
		t.Fatal("retry did not replay receipt", e)
	}
	if scalar(t, s, "SELECT generation FROM store_meta") != generation {
		t.Fatal("receipt replay mutated generation")
	}
	if scalar(t, s, "SELECT count(*) FROM upload_chunks") != 1 || scalar(t, s, "SELECT count(*) FROM requests") != 1 {
		t.Fatal("retry allocated twice")
	}
	bad := first
	bad.Bytes = []byte("changed")
	if _, e = chunk(request, bad); e == nil {
		t.Fatal("same-ID payload change")
	}
	change, e := s.NewChange("cannot reference incomplete source")
	if e != nil {
		t.Fatal(e)
	}
	tree := source.Tree{{Blob: &id, Kind: "file", Mode: 0644, Path: "x"}}
	deps, _ := source.NewDependencies(source.Tree{}, tree, nil, nil)
	treeID, _ := source.ObjectID("tree", tree)
	if _, e = s.Publish(Proposal{Revision: source.Revision{ChangeID: change, TreeID: treeID, Dependencies: deps}, Tree: tree}); e == nil {
		t.Fatal("incomplete upload referenced")
	}
	for _, c := range []Chunk{{id, []byte{0xff}, true, 32767, len(content)}, {id, bytes.Repeat([]byte{0}, 32769), true, 0, 32769}, {id, []byte{0}, true, 32768, len(content)}} {
		rid, _ := source.NewID()
		if _, e = chunk(rid, c); e == nil {
			t.Fatal("invalid chunk accepted")
		}
	}
	finalRequest, _ := source.NewID()
	if _, e = chunk(finalRequest, Chunk{id, content[32768:], true, 32768, len(content)}); e != nil {
		t.Fatal(e)
	}
	if scalar(t, s, "SELECT count(*) FROM uploads") != 0 || scalar(t, s, "SELECT count(*) FROM upload_chunks") != 0 {
		t.Fatal("staging not finalized")
	}
	if _, e = s.Publish(Proposal{Revision: source.Revision{ChangeID: change, TreeID: treeID, Dependencies: deps}, Tree: tree}); e != nil {
		t.Fatal(e)
	}
	empty := source.ID("blob", []byte{})
	rid, _ := source.NewID()
	if _, e = chunk(rid, Chunk{empty, []byte{}, true, 0, 0}); e != nil {
		t.Fatal(e)
	}
	// Metadata/blob staging reserves the full declared size before allocation.
	largeID := source.ID("blob", []byte("different"))
	rid, _ = source.NewID()
	if _, e = chunk(rid, Chunk{largeID, []byte{1}, false, 0, source.MaxSourceBytes}); e == nil {
		t.Fatal("retained source staging budget not enforced")
	}
	if scalar(t, s, "SELECT count(*) FROM requests") != 3 {
		t.Fatal("failed chunk left receipt")
	}
}
