// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/mattn/go-sqlite3"
)

type objectInventory struct {
	Blobs        []string `json:"blobs"`
	Compositions []string `json:"compositions"`
	Policies     []string `json:"policies"`
	Revisions    []string `json:"revisions"`
	Trees        []string `json:"trees"`
}

func inventory(q queryer) (objectInventory, error) {
	var out objectInventory
	for _, item := range []struct {
		query  string
		target *[]string
	}{
		{"SELECT digest FROM blobs ORDER BY digest", &out.Blobs},
		{"SELECT id FROM compositions ORDER BY id", &out.Compositions},
		{"SELECT digest FROM policies ORDER BY digest", &out.Policies},
		{"SELECT id FROM revisions ORDER BY id", &out.Revisions},
		{"SELECT id FROM trees ORDER BY id", &out.Trees}} {
		var e error
		*item.target, e = ids(q, item.query)
		if e != nil {
			return out, e
		}
	}
	return out, nil
}

type backupManifest struct {
	AuthorityID    string          `json:"authority_id"`
	Boundary       string          `json:"boundary"`
	Generation     int64           `json:"generation"`
	LogicalTime    int64           `json:"logical_time"`
	Objects        objectInventory `json:"objects"`
	Schema         int             `json:"schema"`
	SnapshotSHA256 string          `json:"snapshot_sha256"`
}

func copyDatabase(ctx context.Context, src, dst *sql.DB) error {
	from, e := src.Conn(ctx)
	if e != nil {
		return e
	}
	defer from.Close()
	to, e := dst.Conn(ctx)
	if e != nil {
		return e
	}
	defer to.Close()
	return from.Raw(func(a any) error {
		return to.Raw(func(b any) error {
			backup, e := b.(*sqlite3.SQLiteConn).Backup("main", a.(*sqlite3.SQLiteConn), "main")
			if e != nil {
				return e
			}
			for {
				if e = ctx.Err(); e != nil {
					_ = backup.Finish()
					return e
				}
				done, stepErr := backup.Step(64)
				if stepErr != nil {
					_ = backup.Finish()
					return stepErr
				}
				if done {
					return backup.Finish()
				}
			}
		})
	})
}
func sourceOnly(db *sql.DB) error {
	// This source slice cannot restore work, credentials or effects. The later full
	// authority restore must synchronize current security and provider fences first.
	for _, table := range []string{"principals", "tasks", "evidence", "plans", "operations", "bindings", "requests", "uploads", "upload_chunks"} {
		var n int
		if e := db.QueryRow("SELECT count(*) FROM " + table).Scan(&n); e != nil {
			return e
		}
		if n != 0 {
			return errors.New("full authority recovery requires K02–K05")
		}
	}
	return nil
}
func fileSHA(p string) (string, error) {
	f, e := os.Open(p)
	if e != nil {
		return "", e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return "", e
	}
	if info.Size() > MaxStateBytes {
		return "", errors.New("snapshot size limit")
	}
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return "", e
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func (s *Store) Backup() (result string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return "", ErrClosed
	}
	if err = s.check(); err != nil {
		return "", err
	}
	if err = sourceOnly(s.db); err != nil {
		return "", err
	}
	var pages, size int64
	if err = s.db.QueryRow("PRAGMA page_count").Scan(&pages); err != nil {
		return "", err
	}
	if err = s.db.QueryRow("PRAGMA page_size").Scan(&size); err != nil {
		return "", err
	}
	if err = s.capacity(pages*size + source.MaxManifestBytes); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(filepath.Join(s.root, "artifacts"), "source-backup-")
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(dir)
		}
	}()
	path := filepath.Join(dir, "snapshot.db")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return "", err
	}
	if err = f.Close(); err != nil {
		return "", err
	}
	dst, err := database(path, false)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = copyDatabase(ctx, s.db, dst)
	closeErr := dst.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	m := backupManifest{AuthorityID: s.objective, Boundary: "source-only; no authority activation or provider rollback", Schema: 1}
	if err = s.db.QueryRow("SELECT generation,logical_time FROM store_meta WHERE singleton=1").Scan(&m.Generation, &m.LogicalTime); err != nil {
		return "", err
	}
	m.Objects, err = inventory(s.db)
	if err != nil {
		return "", err
	}
	m.SnapshotSHA256, err = fileSHA(path)
	if err != nil {
		return "", err
	}
	body, err := source.Canonical(m)
	if err != nil {
		return "", err
	}
	if len(body) > source.MaxManifestBytes {
		return "", errors.New("backup manifest limit")
	}
	if err = os.WriteFile(filepath.Join(dir, "manifest.json"), body, 0600); err != nil {
		return "", err
	}
	return dir, nil
}

// RestoreSource restores into a new private project and keeps authority recovering.
// It cannot be used on an existing project or as full security/provider recovery.
func RestoreSource(root, backup string) (result *Store, err error) {
	if err = private(backup, true); err != nil {
		return nil, err
	}
	for _, name := range []string{"snapshot.db", "manifest.json"} {
		if err = private(filepath.Join(backup, name), false); err != nil {
			return nil, err
		}
	}
	info, err := os.Stat(filepath.Join(backup, "manifest.json"))
	if err != nil {
		return nil, err
	}
	if info.Size() > source.MaxManifestBytes {
		return nil, errors.New("backup manifest limit")
	}
	body, err := os.ReadFile(filepath.Join(backup, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var m backupManifest
	if err = source.DecodeCanonical(body, &m); err != nil {
		return nil, err
	}
	if m.Schema != 1 || !source.ValidID(m.AuthorityID, 32) || !source.ValidID(m.SnapshotSHA256, 64) || m.Boundary != "source-only; no authority activation or provider rollback" {
		return nil, errors.New("unsupported backup manifest")
	}
	path := filepath.Join(backup, "snapshot.db")
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, e := os.Lstat(path + suffix); !os.IsNotExist(e) {
			return nil, errors.New("backup must be a closed standalone snapshot")
		}
	}
	digest, err := fileSHA(path)
	if err != nil {
		return nil, err
	}
	if digest != m.SnapshotSHA256 {
		return nil, errors.New("snapshot digest mismatch")
	}
	ro, err := database(path, true)
	if err != nil {
		return nil, err
	}
	defer ro.Close()
	var version int
	if err = ro.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return nil, err
	}
	if version != 1 {
		return nil, errors.New("unsupported backup schema")
	}
	var authority, mode string
	var generation, logical int64
	if err = ro.QueryRow("SELECT authority_id,generation,logical_time,mode FROM store_meta WHERE singleton=1 AND schema_version=1").Scan(&authority, &generation, &logical, &mode); err != nil {
		return nil, err
	}
	if authority != m.AuthorityID || generation != m.Generation || logical != m.LogicalTime || mode != "recovering" {
		return nil, errors.New("backup metadata mismatch")
	}
	if err = sourceOnly(ro); err != nil {
		return nil, err
	}
	check := &Store{root: backup, db: ro, objective: authority}
	if err = check.verifySource(); err != nil {
		return nil, err
	}
	observed, e := inventory(ro)
	if e != nil {
		return nil, e
	}
	expectedBytes, e := source.Canonical(m.Objects)
	if e != nil {
		return nil, e
	}
	observedBytes, e := source.Canonical(observed)
	if e != nil {
		return nil, e
	}
	if !bytes.Equal(expectedBytes, observedBytes) {
		return nil, errors.New("backup object inventory mismatch")
	}
	var integrity string
	if err = ro.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil {
		return nil, err
	}
	if integrity != "ok" {
		return nil, errors.New("backup integrity failed")
	}
	result, err = Init(root)
	if err != nil {
		return nil, err
	}
	created := result
	defer func() {
		if err != nil {
			created.Close()
			_ = os.RemoveAll(created.root)
			result = nil
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err = copyDatabase(ctx, ro, result.db); err != nil {
		return nil, err
	}
	fresh, err := source.NewID()
	if err != nil {
		return nil, err
	}
	extra, err := source.NewID()
	if err != nil {
		return nil, err
	}
	if _, err = result.db.Exec("UPDATE store_meta SET mode='recovering',incarnation=?,generation=generation+1 WHERE singleton=1", fresh+extra); err != nil {
		return nil, err
	}
	if err = result.check(); err != nil {
		return nil, err
	}
	again, err := fileSHA(path)
	if err != nil {
		return nil, err
	}
	if again != digest {
		return nil, errors.New("backup changed during restore")
	}
	return result, nil
}
