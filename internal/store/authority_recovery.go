// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
)

// BackupAuthority retains work/receipts/accounting while excluding every private
// credential/provider file. It does not roll providers or current security back.
func (s *Store) BackupAuthority() (result string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return "", ErrClosed
	}
	if _, err = s.loadSecurity(); err != nil {
		return "", err
	}
	if err = s.validationMetadata(s.db); err != nil {
		return "", err
	}
	if err = s.evidenceIntegrity(s.db); err != nil {
		return "", err
	}
	if err = s.infrastructureIntegrity(s.db); err != nil {
		return "", err
	}
	if err = s.check(); err != nil {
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
	dir, err := os.MkdirTemp(filepath.Join(s.root, "artifacts"), "authority-backup-")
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
	manifest := backupManifest{AuthorityID: s.objective, Boundary: "authority snapshot; activation requires current security and provider inventory", Schema: 1}
	if err = s.db.QueryRow("SELECT generation,logical_time FROM store_meta WHERE singleton=1").Scan(&manifest.Generation, &manifest.LogicalTime); err != nil {
		return "", err
	}
	manifest.Objects, err = inventory(s.db)
	if err != nil {
		return "", err
	}
	manifest.SnapshotSHA256, err = fileSHA(path)
	if err != nil {
		return "", err
	}
	body, err := source.Canonical(manifest)
	if err != nil {
		return "", err
	}
	if len(body) > source.MaxManifestBytes {
		return "", errors.New("manifest size limit")
	}
	if err = os.WriteFile(filepath.Join(dir, "manifest.json"), body, 0600); err != nil {
		return "", err
	}
	return dir, nil
}

// RestoreAuthority creates a new recovering project. Current security is supplied
// independently by owner administration; provider state is retained independently.
// K02 cannot activate restored provider/effect records, so it fails closed there.
func RestoreAuthority(root, backup, currentSecurity string) (result *Store, err error) {
	if err = security.Private(currentSecurity, true); err != nil {
		return nil, err
	}
	if _, e := os.Lstat(filepath.Join(currentSecurity, "validation.run")); !os.IsNotExist(e) {
		return nil, errors.New("current verifier session must be retired before restore")
	}
	if _, e := os.Lstat(filepath.Join(currentSecurity, "validation.replacing")); !os.IsNotExist(e) {
		return nil, errors.New("current verifier replacement must settle before restore")
	}
	if _, e := os.Lstat(filepath.Join(currentSecurity, "validation.retiring")); !os.IsNotExist(e) {
		return nil, errors.New("current verifier retirement must settle before restore")
	}
	current, err := security.Load(currentSecurity)
	if err != nil {
		return nil, err
	}
	if err = security.Private(backup, true); err != nil {
		return nil, err
	}
	body, err := security.ReadPrivate(filepath.Join(backup, "manifest.json"), source.MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	var m backupManifest
	if err = source.DecodeCanonical(body, &m); err != nil {
		return nil, err
	}
	if m.Schema != 1 || m.AuthorityID != current.AuthorityID || m.Boundary != "authority snapshot; activation requires current security and provider inventory" {
		return nil, errors.New("invalid authority backup")
	}
	snapshot := filepath.Join(backup, "snapshot.db")
	if err = security.Private(snapshot, false); err != nil {
		return nil, err
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, e := os.Lstat(snapshot + suffix); !os.IsNotExist(e) {
			return nil, errors.New("standalone snapshot required")
		}
	}
	digest, err := fileSHA(snapshot)
	if err != nil {
		return nil, err
	}
	if digest != m.SnapshotSHA256 {
		return nil, errors.New("snapshot digest mismatch")
	}
	ro, err := database(snapshot, true)
	if err != nil {
		return nil, err
	}
	defer ro.Close()
	var format int
	if err = ro.QueryRow("PRAGMA user_version").Scan(&format); err != nil {
		return nil, err
	}
	if format != 1 {
		return nil, errors.New("unsupported backup format")
	}
	var authority string
	var generation, logical, policy, trust int64
	if err = ro.QueryRow("SELECT authority_id,generation,logical_time,policy_epoch,trust_epoch FROM store_meta WHERE singleton=1 AND schema_version=1").Scan(&authority, &generation, &logical, &policy, &trust); err != nil {
		return nil, err
	}
	if authority != m.AuthorityID || generation != m.Generation || logical != m.LogicalTime || logical > current.LogicalTime || policy > current.PolicyEpoch || trust > current.TrustEpoch {
		return nil, errors.New("current security behind snapshot")
	}
	check := &Store{root: backup, db: ro, objective: authority}
	if err = check.workIntegrity(ro); err != nil {
		return nil, err
	}
	if err = check.infrastructureIntegrity(ro); err != nil {
		return nil, err
	}
	if err = check.verifySource(); err != nil {
		return nil, err
	}
	observed, err := inventory(ro)
	if err != nil {
		return nil, err
	}
	x, _ := source.Canonical(observed)
	y, _ := source.Canonical(m.Objects)
	if string(x) != string(y) {
		return nil, errors.New("object inventory mismatch")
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
	// Copy only validated owner-only security files. No key is read from the backup.
	entries, err := os.ReadDir(currentSecurity)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return nil, errors.New("unsupported security entry")
		}
		b, e := security.ReadPrivate(filepath.Join(currentSecurity, entry.Name()), source.MaxManifestBytes)
		if e != nil {
			return nil, e
		}
		if err = security.Atomic(filepath.Join(created.securityDir(), entry.Name()), b); err != nil {
			return nil, err
		}
	}
	created.objective = current.AuthorityID
	if _, err = created.Activate(); err != nil {
		return nil, err
	}
	// Restore publishes no active authority itself. serve will perform another fresh
	// incarnation/fence pass; any provider state still requires K03 reconciliation.
	if _, err = created.db.Exec("UPDATE store_meta SET mode='recovering' WHERE singleton=1"); err != nil {
		return nil, err
	}
	if err = created.check(); err != nil {
		return nil, err
	}
	again, err := fileSHA(snapshot)
	if err != nil {
		return nil, err
	}
	if again != digest {
		return nil, errors.New("backup changed during restore")
	}
	return created, nil
}
