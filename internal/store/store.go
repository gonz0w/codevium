// SPDX-License-Identifier: BSD-3-Clause
// Package store owns the format-1 local source database. All mutation is serialized
// under one process lock; only the internal broker dispatches governed synthetic effects.
package store

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/synthetic"
	_ "github.com/mattn/go-sqlite3"
)

//go:embed schema.sql
var schema string

const MaxStateBytes int64 = 256 << 20

var ErrConflict = errors.New("stale source precondition")
var ErrClosed = errors.New("store closed")

type Store struct {
	mu        sync.Mutex
	root      string
	db        *sql.DB
	lock      *os.File
	objective string
	// beforeCommit is an internal failure boundary, never supplied by a client.
	providers      map[string]synthetic.Provider
	providerRoot   string
	effectBoundary func(string, string) error
	beforeCommit   func(*sql.Tx) error
	afterJournal   func()
	// Immutable credential-byte derivations only; all authority stays current.
	credentialProofMu sync.Mutex
	credentialProofs  map[[32]byte]string

	commandContext context.Context
	commandGuard   func(*sql.Tx) error
}

func private(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() != directory || !directory && !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("unsafe project permissions or type")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return errors.New("project not owned by current user")
	}
	return nil
}
func database(path string, readonly bool) (*sql.DB, error) {
	mode := "rw"
	if readonly {
		mode = "ro"
	}
	u := url.URL{Scheme: "file", Path: path}
	q := url.Values{"mode": {mode}, "_foreign_keys": {"on"}, "_busy_timeout": {"1000"}}
	if !readonly {
		q.Set("_journal_mode", "WAL")
		q.Set("_synchronous", "FULL")
		q.Set("_txlock", "immediate")
	}
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err = db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// Init creates a new private source-only project. Its authority remains recovering:
// K02 must install current security and activate before any agent/effect operation.
func Init(root string) (result *Store, err error) {
	root, err = filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if err = os.Mkdir(root, 0700); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(root)
		}
	}()
	for _, dir := range []string{"state", "security", "scratch", "artifacts", "providers"} {
		if err = os.Mkdir(filepath.Join(root, dir), 0700); err != nil {
			return nil, err
		}
	}
	f, e := os.OpenFile(filepath.Join(root, "state", "owner.lock"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = f.Close(); e != nil {
		return nil, e
	}
	lock, e := acquire(root)
	if e != nil {
		return nil, e
	}
	defer func() {
		if err != nil {
			lock.Close()
		}
	}()
	file, e := os.OpenFile(filepath.Join(root, "state", "store.db"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = file.Close(); e != nil {
		return nil, e
	}
	db, e := database(filepath.Join(root, "state", "store.db"), false)
	if e != nil {
		return nil, e
	}
	defer func() {
		if err != nil {
			db.Close()
		}
	}()
	objective, e := source.NewID()
	if e != nil {
		return nil, e
	}
	incarnation, e := source.NewID()
	if e != nil {
		return nil, e
	}
	second, e := source.NewID()
	if e != nil {
		return nil, e
	}
	tx, e := db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if _, e = tx.Exec(schema); e != nil {
		return nil, e
	}
	if _, e = tx.Exec("INSERT INTO store_meta VALUES(1,1,?,?,0,'recovering',1,1,0)", objective, incarnation+second); e != nil {
		return nil, e
	}
	policy := []byte(`{"schema":"codevium.source-bootstrap/v1"}`)
	policyID := source.ID("policy", policy)
	if _, e = tx.Exec("INSERT INTO policies VALUES(?,?)", policyID, policy); e != nil {
		return nil, e
	}
	if _, e = tx.Exec("INSERT INTO objectives VALUES(?,1,'proposed',?,NULL,0,0,0,0,'source-only; activation unimplemented')", objective, policyID); e != nil {
		return nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	s := &Store{root: root, db: db, lock: lock, objective: objective}
	if e = s.check(); e != nil {
		return nil, e
	}
	return s, nil
}
func acquire(root string) (*os.File, error) {
	for _, p := range []string{root, filepath.Join(root, "state"), filepath.Join(root, "security"), filepath.Join(root, "scratch"), filepath.Join(root, "artifacts"), filepath.Join(root, "providers")} {
		if e := private(p, true); e != nil {
			return nil, e
		}
	}
	p := filepath.Join(root, "state", "owner.lock")
	if e := private(p, false); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(p, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("source authority already owned")
	}
	return f, nil
}
func Open(root string) (*Store, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if err = private(root, true); err != nil {
		return nil, err
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	lock, err := acquire(root)
	if err != nil {
		return nil, err
	}
	failed := true
	defer func() {
		if failed {
			lock.Close()
		}
	}()
	p := filepath.Join(root, "state", "store.db")
	if err = private(p, false); err != nil {
		return nil, err
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, e := os.Lstat(p + suffix); e == nil {
			if e = private(p+suffix, false); e != nil {
				return nil, e
			}
		} else if !os.IsNotExist(e) {
			return nil, e
		}
	}
	// Format checks happen through a read-only connection before any WAL pragmas.
	ro, err := database(p, true)
	if err != nil {
		return nil, err
	}
	var version, meta int
	err = ro.QueryRow("PRAGMA user_version").Scan(&version)
	if err == nil && version == 1 {
		err = ro.QueryRow("SELECT schema_version FROM store_meta WHERE singleton=1").Scan(&meta)
	}
	closeErr := ro.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if version != 1 || meta != 1 {
		return nil, errors.New("unsupported store format")
	}
	db, err := database(p, false)
	if err != nil {
		return nil, err
	}
	s := &Store{root: root, db: db, lock: lock}
	if err = s.check(); err != nil {
		db.Close()
		return nil, err
	}
	failed = false
	return s, nil
}
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	for _, p := range s.providers {
		_ = p.Close()
	}
	s.providers = nil
	e := s.db.Close()
	s.db = nil
	lockErr := s.lock.Close()
	if e != nil {
		return e
	}
	return lockErr
}
func (s *Store) Objective() string { return s.objective }
func (s *Store) check() error {
	if e := s.stateSize(); e != nil {
		return e
	}
	var integrity string
	if e := s.db.QueryRow("PRAGMA integrity_check").Scan(&integrity); e != nil {
		return e
	}
	if integrity != "ok" {
		return errors.New("database integrity failed")
	}
	rows, e := s.db.Query("PRAGMA foreign_key_check")
	if e != nil {
		return e
	}
	bad := rows.Next()
	rowErr := rows.Err()
	rows.Close()
	if rowErr != nil {
		return rowErr
	}
	if bad {
		return errors.New("foreign key integrity failed")
	}
	for name, want := range map[string]int{"foreign_keys": 1, "synchronous": 2, "busy_timeout": 1000} {
		var n int
		if e := s.db.QueryRow("PRAGMA " + name).Scan(&n); e != nil {
			return e
		}
		if n != want {
			return fmt.Errorf("incorrect %s", name)
		}
	}
	var mode string
	if e := s.db.QueryRow("PRAGMA journal_mode").Scan(&mode); e != nil {
		return e
	}
	if mode != "wal" {
		return errors.New("WAL required")
	}
	if e := s.db.QueryRow("SELECT authority_id FROM store_meta WHERE singleton=1 AND schema_version=1 AND mode IN ('recovering','active')").Scan(&s.objective); e != nil {
		return errors.New("invalid store metadata")
	}
	return s.verifySource()
}
func (s *Store) transaction(fn func(*sql.Tx) error) error {
	if s.db == nil {
		return ErrClosed
	}
	if e := s.stateSize(); e != nil {
		return e
	}
	tx, e := s.db.BeginTx(s.txContext(), nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var changesBefore int64
	if e = tx.QueryRow("SELECT total_changes()").Scan(&changesBefore); e != nil {
		return e
	}
	if e = fn(tx); e != nil {
		return e
	}
	var size int64
	if e = tx.QueryRow("SELECT (SELECT COALESCE(SUM(length(bytes)),0) FROM blobs)+(SELECT COALESCE(SUM(total_bytes),0) FROM uploads)").Scan(&size); e != nil {
		return e
	}
	if size > source.MaxSourceBytes {
		return errors.New("retained source byte limit")
	}
	var pages, pageSize int64
	if e = tx.QueryRow("PRAGMA page_count").Scan(&pages); e != nil {
		return e
	}
	if e = tx.QueryRow("PRAGMA page_size").Scan(&pageSize); e != nil {
		return e
	}
	if e = s.capacity(pages * pageSize * 2); e != nil {
		return e
	}
	if pages*pageSize*2 > MaxStateBytes {
		return errors.New("state byte limit")
	}
	var changesAfter int64
	if e = tx.QueryRow("SELECT total_changes()").Scan(&changesAfter); e != nil {
		return e
	}
	if changesAfter != changesBefore {
		if _, e = tx.Exec("UPDATE store_meta SET generation=generation+1 WHERE singleton=1"); e != nil {
			return e
		}
	}
	if s.beforeCommit != nil {
		if e = s.beforeCommit(tx); e != nil {
			return e
		}
	}
	if e = s.txContext().Err(); e != nil {
		return e
	}
	if s.commandGuard != nil {
		if e = s.commandGuard(tx); e != nil {
			return e
		}
	}
	if e = s.txContext().Err(); e != nil {
		return e
	}
	if e = tx.Commit(); e != nil {
		return e
	}
	// Bounded WAL lifetime; a checkpoint failure after COMMIT must never be reported
	// as a rolled-back command. Receipts/source identities settle an ambiguous retry.
	_, _ = s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	return nil
}
func (s *Store) managedBytes() (int64, error) {
	var total int64
	visit := func(path string, d os.DirEntry, e error) error {
		// The governed compiler owns transient scratch files concurrently with API
		// inspection. A file removed during enumeration consumes no retained bytes.
		transient := strings.HasPrefix(path, filepath.Join(s.root, "scratch")+string(os.PathSeparator))
		if filepath.Dir(path) == s.securityDir() {
			name := filepath.Base(path)
			transient = strings.HasPrefix(name, ".security-") || name == "validation.run" || name == "validation.retiring" || name == "validation.replacing" || name == "validation.unavailable" || name == "validation.failure"
		}
		if transient && os.IsNotExist(e) {
			return nil
		}
		if e != nil {
			return e
		}
		// DirEntry.Info uses Lstat: count links and directory metadata without following
		// source links into another view or a foreign host directory.
		info, e := d.Info()
		if transient && os.IsNotExist(e) {
			return nil
		}
		if e != nil {
			return e
		}
		total += info.Size()
		if total > MaxStateBytes {
			return errors.New("managed state byte limit")
		}
		return nil
	}
	err := filepath.WalkDir(s.root, visit)
	if err == nil && s.providerRoot != "" && s.providerRoot != filepath.Join(s.root, "providers") {
		err = filepath.WalkDir(s.providerRoot, visit)
	}
	return total, err
}
func (s *Store) stateSize() error { return s.capacity(0) }

func safeID(id string) error {
	if !source.ValidID(id, 64) {
		return errors.New("invalid immutable ID")
	}
	return nil
}
func nullID(v *string) any {
	if v == nil {
		return nil
	}
	return *v
}
func stringPointer(n sql.NullString) *string {
	if !n.Valid {
		return nil
	}
	return &n.String
}
func validIntent(s string) bool { return len(s) > 0 && len(s) <= 4096 && !strings.ContainsRune(s, 0) }

func (s *Store) txContext() context.Context {
	if s.commandContext != nil {
		return s.commandContext
	}
	return context.Background()
}
