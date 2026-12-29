// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

// Compare every application table in a single database snapshot. Restore can
// reorder physical rows, so sort their complete JSONB encodings in C order.
func snapshotRows(t *testing.T, ctx context.Context, tx pgx.Tx) map[string][32]byte {
	t.Helper()
	rows, err := tx.Query(ctx, "SELECT tablename FROM pg_tables WHERE schemaname='codevium'")
	if err != nil {
		t.Fatal(err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(names) == 0 {
		t.Fatal("snapshot inventory", err)
	}
	hashes := map[string][32]byte{}
	for _, name := range names {
		path := pgx.Identifier{"codevium", name}.Sanitize()
		hashes[name] = snapshotHash(t, ctx, tx, `SELECT to_jsonb(r)::text COLLATE "C" FROM `+path+" r ORDER BY 1")
	}
	return hashes
}

func snapshotHash(t *testing.T, ctx context.Context, tx pgx.Tx, query string, args ...any) [32]byte {
	t.Helper()
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	for rows.Next() {
		raw := rows.RawValues()[0]
		fmt.Fprintf(h, "%d:", len(raw))
		h.Write(raw)
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	return [32]byte(h.Sum(nil))
}

func restoreDuringLoad(t *testing.T, ctx context.Context, db *pgx.Conn, cfg *pgx.ConnConfig, owner contractOwner, api DatabaseConfig, cert *x509.Certificate, actor, project string, start time.Time) snapshotCut {
	t.Helper()
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	opts := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	cut := snapshotCut{before: time.Since(start)}
	snapshot, err := db.BeginTx(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer rollback(snapshot)
	var token string
	if err = snapshot.QueryRow(ctx, "SELECT pg_export_snapshot()").Scan(&token); err != nil {
		t.Fatal(err)
	}
	cut.after = time.Since(start)
	if err = snapshot.QueryRow(ctx, "SELECT count(*) FROM codevium.requests WHERE principal_id=$1 AND status=200", actor).Scan(&cut.total); err != nil || cut.total <= 4 {
		t.Fatal("no live writes before backup", err)
	}
	expected := snapshotRows(t, ctx, snapshot)
	// Neither secrets nor the portable archive leave the owned lab. The archive
	// is produced here, never supplied by a caller. No in-place restore or clean.
	dump := exec.CommandContext(ctx, "podman", "exec", owner.Name, "pg_dump", "-U", "codevium_lab", "-d", "codevium", "-Fc", "--schema=codevium", "--snapshot="+token)
	archive := boundedArchive{limit: 32 << 20}
	dump.Stdout = &archive
	if err = dump.Run(); err != nil || archive.data.Len() == 0 || archive.data.Len() > 32<<20 {
		t.Fatal("portable dump failed or outside fixture size", err)
	}
	if err = snapshot.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "CREATE DATABASE codevium_restore TEMPLATE template0"); err != nil {
		t.Fatal(err)
	}
	dest := cfg.Copy()
	dest.Database = "codevium_restore"
	target, err := pgx.ConnectConfig(ctx, dest)
	if err != nil {
		t.Fatal("fresh restore connection unavailable")
	}
	defer target.Close(context.Background())
	restore := exec.CommandContext(ctx, "podman", "exec", "-i", owner.Name, "pg_restore", "-U", "codevium_lab", "-d", dest.Database, "--single-transaction", "--exit-on-error")
	restore.Stdin = bytes.NewReader(archive.data.Bytes())
	if err = restore.Run(); err != nil {
		t.Fatal("portable restore failed", err)
	}
	var clean bool
	if err = target.QueryRow(ctx, "SELECT to_regnamespace('codevium_anchor') IS NULL").Scan(&clean); err != nil || !clean {
		t.Fatal("portable dump contained installer authority", err)
	}
	// Install only the inactive anchor from the same schema definition. There is
	// deliberately no rebinding, credential rotation or witness activation here.
	_, anchor, found := strings.Cut(schemaSQL, "CREATE SCHEMA codevium;")
	anchor, _, end := strings.Cut(anchor, "CREATE TABLE codevium.authority_snapshots")
	if !found || !end {
		t.Fatal("anchor DDL changed")
	}
	if _, err = target.Exec(ctx, anchor+"GRANT USAGE ON SCHEMA codevium_anchor TO codevium_api; GRANT SELECT,UPDATE(lock_pad) ON codevium_anchor.runtime TO codevium_api"); err != nil {
		t.Fatal(err)
	}
	var random [16]byte
	rand.Read(random[:])
	nonce := hex.EncodeToString(random[:])
	if _, err = target.Exec(ctx, "INSERT INTO codevium_anchor.runtime(singleton,instance_nonce) VALUES(true,$1)", nonce); err != nil {
		t.Fatal(err)
	}
	read, err := target.BeginTx(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer rollback(read)
	if !maps.Equal(expected, snapshotRows(t, ctx, read)) {
		t.Fatal("restored application rows differ from exported snapshot")
	}
	rows, err := read.Query(ctx, "SELECT project_id,id,body,byte_length FROM codevium.blobs")
	if err != nil {
		t.Fatal(err)
	}
	cut.blobs = make(map[string]bool)
	blobs := 0
	for rows.Next() {
		var ownerProject, id string
		var body []byte
		var size int
		if err := rows.Scan(&ownerProject, &id, &body, &size); err != nil || size != len(body) || id != oracleBlobID(body) {
			t.Fatal("restored blob failed independent hash")
		}
		if ownerProject == project {
			cut.blobs[id] = true
		}
		blobs++
	}
	if rows.Err() != nil || blobs == 0 {
		t.Fatal("restored content unavailable", rows.Err())
	}
	if err = read.QueryRow(ctx, "SELECT used_bytes FROM codevium.project_usage WHERE project_id=$1", project).Scan(&cut.used); err != nil {
		t.Fatal(err)
	}
	cut.replies = restoredWrites(t, ctx, read, actor, project)
	if err = read.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	api.Database = dest.Database
	server, err := Open(ctx, api, nonce)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	var inactive bool
	if err = server.pool.QueryRow(ctx, "SELECT NOT active AND instance_nonce=$1 FROM codevium_anchor.runtime WHERE singleton FOR SHARE", nonce).Scan(&inactive); err != nil || !inactive {
		t.Fatal("fresh anchor inaccessible", err)
	}
	tx, _, err := server.authenticate(ctx, []*x509.Certificate{cert}, "", "")
	if tx != nil {
		rollback(tx)
	}
	var denial *wire.Fault
	if tx != nil || !errors.As(err, &denial) || denial.Status != 503 || denial.Category != "recovering" {
		t.Fatal("restored authority failed open or unexpected error", err)
	}
	t.Logf("fresh anchor refused restored authority, %d application tables and %d blobs verified, %d portable bytes in %s", len(expected), blobs, archive.data.Len(), time.Since(started))
	return cut
}

// A named field keeps io.Copy from bypassing Write via Buffer.ReadFrom.
type boundedArchive struct {
	data  bytes.Buffer
	limit int
}

func (a *boundedArchive) Write(p []byte) (int, error) {
	if len(p) > a.limit-a.data.Len() {
		return 0, errors.New("portable archive exceeds lab bound")
	}
	return a.data.Write(p)
}
func TestRestoreArchiveRefusesOverflowBeforeBuffering(t *testing.T) {
	a := boundedArchive{limit: 8}
	for range 2 {
		if n, err := a.Write([]byte("1234")); err != nil || n != 4 {
			t.Fatal("valid chunk refused")
		}
	}
	if n, err := a.Write([]byte("x")); n != 0 || err == nil || a.data.String() != "12341234" {
		t.Fatal("archive overflow buffered")
	}
}
