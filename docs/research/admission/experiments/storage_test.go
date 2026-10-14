// SPDX-License-Identifier: BSD-3-Clause
package admission

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	sqlite3 "github.com/mattn/go-sqlite3"
)

func hash(s string) string { sum := sha256.Sum256([]byte(s)); return hex.EncodeToString(sum[:]) }
func openStore(t *testing.T, file string) *sql.DB {
	t.Helper()
	uri := url.URL{Scheme: "file", Path: file}
	db, err := sql.Open("sqlite3", uri.String()+"?_foreign_keys=on&_journal_mode=WAL&_synchronous=FULL&_busy_timeout=1000&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	if err = db.Ping(); err != nil {
		t.Fatal(err)
	}
	return db
}
func mustExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}
func setupStore(t *testing.T, file string) *sql.DB {
	t.Helper()
	db := openStore(t, file)
	schema, err := os.ReadFile("../../../milestones/M2-local-kernel/schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, string(schema))
	mustExec(t, db, `INSERT INTO store_meta VALUES(1,1,'authority','first',0,'active',1,1,0)`)
	mustExec(t, db, `INSERT INTO policies VALUES(?,?)`, hash("policy"), []byte(`{"scope":"fixture"}`))
	mustExec(t, db, `INSERT INTO principals VALUES('agent','agent',?,1,0,100,NULL,'[]')`, hash("certificate"))
	mustExec(t, db, `INSERT INTO objectives VALUES('objective',1,'running',?,NULL,32,0,0,120,NULL)`, hash("policy"))
	mustExec(t, db, `INSERT INTO changes VALUES('change','objective','fixture')`)
	mustExec(t, db, `INSERT INTO blobs VALUES(?,?)`, hash("source-v0"), []byte("source-v0"))
	mustExec(t, db, `INSERT INTO trees VALUES(?,?)`, hash("tree-v0"), []byte(`[]`))
	mustExec(t, db, `INSERT INTO tree_entries VALUES(?,'main.go','file',420,?)`, hash("tree-v0"), hash("source-v0"))
	mustExec(t, db, `INSERT INTO revisions VALUES(?,'change',?,NULL,'[]')`, hash("revision-v0"), hash("tree-v0"))
	mustExec(t, db, `UPDATE objectives SET accepted_revision=?`, hash("revision-v0"))
	mustExec(t, db, `INSERT INTO tasks VALUES('task','objective',NULL,'agent','owned','agent',1,1,5,?,NULL,NULL,0)`, hash("revision-v0"))
	mustExec(t, db, `INSERT INTO plans VALUES(?,'objective','[]','[]','{}',1,'accepted')`, hash("plan"))
	return db
}

// Fixed SQL admission probe: version/authority guards and associated writes share a transaction.
// This is not the product acceptance engine or its independent evidence verifier.
func apply(ctx context.Context, db *sql.DB, id, incarnation string, trust int) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var old string
	err = tx.QueryRowContext(ctx, `SELECT body_digest FROM requests WHERE principal='agent' AND objective_id='objective' AND request_id=?`, id).Scan(&old)
	if err == nil {
		if old != hash("payload") {
			return errors.New("request-reused")
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE store_meta SET generation=generation+1 WHERE singleton=1 AND generation=0 AND mode='active' AND incarnation=? AND policy_epoch=1 AND trust_epoch=? AND EXISTS(SELECT 1 FROM principals WHERE id='agent' AND revoked=0)`, incarnation, trust)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("stale-view-or-authority")
	}
	statements := []struct {
		q    string
		args []any
	}{
		{`INSERT INTO blobs VALUES(?,?)`, []any{hash("source-v1"), []byte("source-v1")}},
		{`INSERT INTO trees VALUES(?,?)`, []any{hash("tree-v1"), []byte(`[]`)}},
		{`INSERT INTO tree_entries VALUES(?,'main.go','file',420,?)`, []any{hash("tree-v1"), hash("source-v1")}},
		{`INSERT INTO revisions VALUES(?,'change',?,?,'[]')`, []any{hash("revision-v1"), hash("tree-v1"), hash("revision-v0")}},
		{`UPDATE objectives SET accepted_revision=?,version=version+1,budget_reserved=budget_reserved+1 WHERE id='objective'`, []any{hash("revision-v1")}},
		{`INSERT INTO operations VALUES('operation','objective','task',?,'synthetic','service','create',?,'{}','intent',0,3,NULL,NULL,1,NULL,NULL)`, []any{hash("plan"), hash("effect")}},
		{`INSERT INTO requests VALUES('agent','objective',?,?,'{"ok":true}',200,1,60)`, []any{id, hash("payload")}},
		{`INSERT INTO events(objective_id,kind,body,created) VALUES('objective','accepted','{}',1)`, nil},
	}
	for _, s := range statements {
		if _, err = tx.ExecContext(ctx, s.q, s.args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func scalar(t *testing.T, db *sql.DB, q string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(q).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
func integrity(t *testing.T, db *sql.DB) {
	t.Helper()
	var result string
	if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&result); err != nil || result != "ok" {
		t.Fatal("integrity", result, err)
	}
	rows, err := db.Query(`PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if rows.Next() || rows.Err() != nil {
		t.Fatal("dangling references", rows.Err())
	}
}
func TestDriverIdentityAndRestrictions(t *testing.T) {
	db := setupStore(t, filepath.Join(t.TempDir(), "store.sqlite"))
	data, err := os.ReadFile("pins.json")
	if err != nil {
		t.Fatal(err)
	}
	var pins struct{ Version, SourceID string }
	var raw map[string]any
	if json.Unmarshal(data, &raw) != nil {
		t.Fatal("pins")
	}
	pins.Version = raw["sqlite_version"].(string)
	pins.SourceID = raw["sqlite_source_id"].(string)
	var version, source string
	if err := db.QueryRow(`SELECT sqlite_version(),sqlite_source_id()`).Scan(&version, &source); err != nil || version != pins.Version || source != pins.SourceID {
		t.Fatal("wrong SQLite", version, source, err)
	}
	for query, want := range map[string]int{`PRAGMA foreign_keys`: 1, `PRAGMA synchronous`: 2, `PRAGMA user_version`: 1} {
		if scalar(t, db, query) != want {
			t.Fatal(query)
		}
	}
	var journal string
	if err := db.QueryRow(`PRAGMA journal_mode`).Scan(&journal); err != nil || journal != "wal" {
		t.Fatal(journal, err)
	}
	if _, err := db.Exec(`SELECT load_extension('/nonexistent')`); err == nil || !strings.Contains(err.Error(), "no such function") {
		t.Fatal("extension support not compiled out", err)
	}
	if _, err := db.Exec(`INSERT INTO tree_entries VALUES(?,'dangling','file',420,?)`, hash("tree-v0"), hash("missing")); err == nil {
		t.Fatal("foreign keys disabled")
	}
	integrity(t, db)
}
func TestDriverTransactionsReplayAndCompetingWriters(t *testing.T) {
	file := filepath.Join(t.TempDir(), "store.sqlite")
	a := setupStore(t, file)
	b := openStore(t, file)
	start := make(chan struct{})
	results := make(chan error, 2)
	var group sync.WaitGroup
	for i, db := range []*sql.DB{a, b} {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			results <- apply(context.Background(), db, fmt.Sprint(i), "first", 1)
		}()
	}
	close(start)
	group.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		}
	}
	if wins != 1 || scalar(t, a, `SELECT budget_reserved FROM objectives`) != 1 || scalar(t, a, `SELECT count(*) FROM operations`) != 1 {
		t.Fatal("acceptance was not atomic")
	}
	var id string
	if err := a.QueryRow(`SELECT request_id FROM requests`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := apply(context.Background(), b, id, "first", 1); err != nil || scalar(t, a, `SELECT generation FROM store_meta`) != 1 {
		t.Fatal("duplicate charged twice", err)
	}
	integrity(t, a)
}
func TestDriverRollbackAndTrustRecheck(t *testing.T) {
	for _, fault := range []string{"policy", "trust", "late-write"} {
		t.Run(fault, func(t *testing.T) {
			db := setupStore(t, filepath.Join(t.TempDir(), "store.sqlite"))
			switch fault {
			case "policy":
				mustExec(t, db, `UPDATE store_meta SET policy_epoch=2`)
			case "trust":
				mustExec(t, db, `UPDATE store_meta SET trust_epoch=2`)
			case "late-write":
				mustExec(t, db, `CREATE TRIGGER reject_operation BEFORE INSERT ON operations BEGIN SELECT RAISE(ABORT,'injected write failure'); END`)
			}
			if apply(context.Background(), db, "request", "first", 1) == nil {
				t.Fatal("fault accepted")
			}
			if scalar(t, db, `SELECT generation FROM store_meta`) != 0 || scalar(t, db, `SELECT count(*) FROM blobs`) != 1 || scalar(t, db, `SELECT budget_reserved FROM objectives`) != 0 {
				t.Fatal("partial transaction leaked")
			}
			integrity(t, db)
		})
	}
}
func TestDriverContextCancellation(t *testing.T) {
	db := setupStore(t, filepath.Join(t.TempDir(), "store.sqlite"))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, err := db.ExecContext(ctx, `WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM n WHERE x<1000000000) SELECT sum(x) FROM n`)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("long SQL was not cancelled", err)
	}
	if scalar(t, db, `SELECT 1`) != 1 {
		t.Fatal("connection did not recover")
	}
}
func TestAdmissionWorker(t *testing.T) {
	if os.Getenv("CV_ADMISSION_WORKER") != "1" {
		return
	}
	db := openStore(t, os.Getenv("CV_ADMISSION_DB"))
	if os.Getenv("CV_ADMISSION_POINT") == "after" {
		if err := apply(context.Background(), db, "request", "first", 1); err != nil {
			t.Fatal(err)
		}
	} else {
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = tx.Exec(`UPDATE store_meta SET generation=1`); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(`UPDATE objectives SET budget_reserved=1`); err != nil {
			t.Fatal(err)
		}
	}
	fmt.Println("ADMISSION_READY")
	time.Sleep(time.Minute)
}
func TestDriverProcessLoss(t *testing.T) {
	for _, point := range []string{"before", "after"} {
		t.Run(point, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "store.sqlite")
			db := setupStore(t, file)
			cmd := exec.Command(os.Args[0], "-test.run=^TestAdmissionWorker$", "-test.timeout=30s")
			cmd.Env = append(os.Environ(), "CV_ADMISSION_WORKER=1", "CV_ADMISSION_DB="+file, "CV_ADMISSION_POINT="+point)
			output, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			cmd.Stderr = os.Stderr
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if cmd.ProcessState == nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			})
			ready := make(chan bool, 1)
			go func() {
				scanner := bufio.NewScanner(output)
				for scanner.Scan() {
					if scanner.Text() == "ADMISSION_READY" {
						ready <- true
						return
					}
				}
				ready <- false
			}()
			select {
			case ok := <-ready:
				if !ok {
					t.Fatal("worker stopped before boundary")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("worker watchdog")
			}
			if err = cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			_ = cmd.Wait()
			reopened := openStore(t, file)
			want := 0
			if point == "after" {
				want = 1
			}
			if scalar(t, reopened, `SELECT generation FROM store_meta`) != want || scalar(t, reopened, `SELECT budget_reserved FROM objectives`) != want || scalar(t, reopened, `SELECT count(*) FROM operations`) != want {
				t.Fatal("wrong recovered boundary")
			}
			integrity(t, reopened)
			integrity(t, db)
		})
	}
}
func copyBackup(ctx context.Context, src, dst *sql.DB) error {
	a, err := src.Conn(ctx)
	if err != nil {
		return err
	}
	defer a.Close()
	b, err := dst.Conn(ctx)
	if err != nil {
		return err
	}
	defer b.Close()
	return a.Raw(func(source any) error {
		return b.Raw(func(dest any) error {
			backup, err := dest.(*sqlite3.SQLiteConn).Backup("main", source.(*sqlite3.SQLiteConn), "main")
			if err != nil {
				return err
			}
			for {
				if err = ctx.Err(); err != nil {
					_ = backup.Finish()
					return err
				}
				done, stepErr := backup.Step(64)
				if stepErr != nil {
					_ = backup.Finish()
					return stepErr
				}
				if done {
					return backup.Finish()
				}
				time.Sleep(time.Millisecond)
			}
		})
	})
}
func TestDriverBackupRestoreAndActivationFencing(t *testing.T) {
	root := t.TempDir()
	src := setupStore(t, filepath.Join(root, "source.sqlite"))
	if err := apply(context.Background(), src, "request", "first", 1); err != nil {
		t.Fatal(err)
	}
	mustExec(t, src, `UPDATE operations SET state='dispatched',attempts=1,dispatch_incarnation='first',dispatch_epoch=1`)
	dst := openStore(t, filepath.Join(root, "restored.sqlite"))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := copyBackup(ctx, src, dst); err != nil {
		t.Fatal(err)
	}
	integrity(t, dst)
	var content []byte
	if err := dst.QueryRow(`SELECT b.bytes FROM objectives o JOIN revisions r ON r.id=o.accepted_revision JOIN tree_entries e ON e.tree_id=r.tree_id JOIN blobs b ON b.digest=e.blob_digest`).Scan(&content); err != nil || string(content) != "source-v1" {
		t.Fatal("source lost", err)
	}
	// Current security inputs come from outside the restored DB; do not revive its old registry.
	mustExec(t, dst, `BEGIN IMMEDIATE; UPDATE store_meta SET mode='recovering',incarnation='second',trust_epoch=2; UPDATE principals SET revoked=1,credential_epoch=2; UPDATE tasks SET owner=NULL,owner_epoch=owner_epoch+1; UPDATE operations SET state='unknown' WHERE state='dispatched'; COMMIT;`)
	if apply(context.Background(), dst, "old-worker", "first", 1) == nil {
		t.Fatal("old activation accepted")
	}
	if scalar(t, dst, `SELECT budget_reserved FROM objectives`) != 1 || scalar(t, dst, `SELECT count(*) FROM operations WHERE id='operation' AND state='unknown'`) != 1 || scalar(t, dst, `SELECT count(*) FROM requests`) != 1 {
		t.Fatal("restore lost recovery context")
	}
	if scalar(t, dst, `SELECT owner_epoch FROM tasks`) != 2 || scalar(t, dst, `SELECT revoked FROM principals`) != 1 {
		t.Fatal("restore revived authority")
	}
	// Unsupported schema must be rejected before a product writer activates.
	mustExec(t, dst, `PRAGMA user_version=2`)
	if schemaCompatible(dst) == nil {
		t.Fatal("schema fault not injected")
	}
}

func schemaCompatible(db *sql.DB) error {
	var user, meta int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&user); err != nil {
		return err
	}
	if err := db.QueryRow(`SELECT schema_version FROM store_meta WHERE singleton=1`).Scan(&meta); err != nil {
		return err
	}
	if user != 1 || meta != 1 {
		return errors.New("unsupported-schema")
	}
	return nil
}

// Journal publication precedes the corresponding DB registry update; mismatch denies dispatch.
func TestSecurityJournalPublicationFailsClosed(t *testing.T) {
	root := t.TempDir()
	db := setupStore(t, filepath.Join(root, "store.sqlite"))
	file := filepath.Join(root, "security.json")
	publish := func(epoch int) {
		t.Helper()
		data, _ := json.Marshal(struct{ TrustEpoch int }{epoch})
		f, err := os.OpenFile(file+".new", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write(data); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		if err = f.Sync(); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
		if err = os.Rename(file+".new", file); err != nil {
			t.Fatal(err)
		}
		dir, err := os.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		err = dir.Sync()
		_ = dir.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	guarded := func(id string) error {
		data, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		var journal struct{ TrustEpoch int }
		if err = json.Unmarshal(data, &journal); err != nil {
			return err
		}
		return apply(context.Background(), db, id, "first", journal.TrustEpoch)
	}
	publish(1)
	publish(2) // injected crash boundary: trusted journal advanced; old DB remains unchanged
	if guarded("after-journal") == nil || scalar(t, db, `SELECT generation FROM store_meta`) != 0 {
		t.Fatal("journal/database mismatch authorized work")
	}
	mustExec(t, db, `UPDATE store_meta SET trust_epoch=2; UPDATE principals SET revoked=1`)
	if guarded("after-sync") == nil {
		t.Fatal("synchronized revocation authorized work")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if guarded("missing-journal") == nil {
		t.Fatal("missing current security input authorized work")
	}
}

func TestSchemaImmutableAcceptedSource(t *testing.T) {
	db := setupStore(t, filepath.Join(t.TempDir(), "store.sqlite"))
	for _, query := range []string{
		`UPDATE blobs SET bytes='tampered'`,
		`UPDATE tree_entries SET path='moved.go'`,
		`UPDATE revisions SET dependencies='["forged"]'`,
		`UPDATE policies SET body='{"scope":"all"}'`,
	} {
		if _, err := db.Exec(query); err == nil {
			t.Fatal("immutable source/policy update succeeded")
		}
	}
	var content []byte
	if err := db.QueryRow(`SELECT bytes FROM blobs WHERE digest=?`, hash("source-v0")).Scan(&content); err != nil || string(content) != "source-v0" {
		t.Fatal("accepted bytes changed", err)
	}
	integrity(t, db)
}
