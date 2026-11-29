// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestWorkerConnectionConfigurationIsSeparateAndBounded(t *testing.T) {
	_, _, root := testCA(t)
	c := DatabaseConfig{Host: "127.0.0.1", Port: 5432, Database: "owned", User: "codevium_worker_login", Password: "disposable-test-value", ServerName: "postgres.codevium.test", RootCA: root}
	w, err := workerPoolConfig(c)
	if err != nil || w.MaxConns != 4 || w.MinConns != 0 || w.ConnConfig.TLSConfig.MinVersion != tls.VersionTLS13 || w.ConnConfig.TLSConfig.InsecureSkipVerify || w.ConnConfig.TLSConfig.ServerName != c.ServerName || w.ConnConfig.RequireAuth != "scram-sha-256" || len(w.ConnConfig.Fallbacks) != 0 || w.AfterConnect == nil || w.ConnConfig.RuntimeParams["application_name"] != "codevium-worker" || w.ConnConfig.RuntimeParams["search_path"] != "pg_catalog" {
		t.Fatal("worker transport/capacity differs", err)
	}
	if _, err = poolConfig(c); err == nil {
		t.Fatal("API accepted worker login")
	}
	c.User = "codevium_api"
	if _, err = workerPoolConfig(c); err == nil {
		t.Fatal("worker accepted API login")
	}
	a, err := poolConfig(c)
	if err != nil || a.MaxConns != 16 {
		t.Fatal("API configuration changed", err)
	}
	c.User = "codevium_worker_login"
	t.Setenv("PGSERVICE", "foreign")
	if _, err = workerPoolConfig(c); err == nil {
		t.Fatal("ambient worker configuration accepted")
	}
}

type workerRoleTx struct {
	pgx.Tx
	t       *testing.T
	checks  int
	failure string
	set     bool
}

func (tx *workerRoleTx) QueryRow(_ context.Context, q string, a ...any) pgx.Row {
	tx.t.Helper()
	tx.checks++
	if q != workerConnectionRoleSQL || len(a) != 1 || (tx.checks == 1 && a[0] != "codevium_worker_login") || (tx.checks == 2 && (a[0] != "codevium_worker" || !tx.set)) {
		tx.t.Fatal("role/session verification ordering lost")
	}
	return revisionRow{tx.t, []any{!((tx.failure == "before" && tx.checks == 1) || (tx.failure == "after" && tx.checks == 2))}, nil}
}
func (tx *workerRoleTx) Exec(_ context.Context, q string, _ ...any) (pgconn.CommandTag, error) {
	if q != "SET LOCAL ROLE codevium_worker" || tx.checks != 1 || tx.set {
		tx.t.Fatal("unexpected role mutation")
	}
	tx.set = true
	if tx.failure == "set" {
		return pgconn.CommandTag{}, errors.New("role unavailable")
	}
	return pgconn.NewCommandTag("SET"), nil
}
func TestWorkerConnectionRolePreparationFailsBeforeData(t *testing.T) {
	for _, failure := range []string{"", "before", "set", "after"} {
		t.Run("case-"+failure, func(t *testing.T) {
			tx := &workerRoleTx{t: t, failure: failure}
			err := prepareWorkerRole(context.Background(), tx)
			if (err != nil) != (failure != "") || (failure == "before" && tx.set) || (failure == "set" && tx.checks != 1) {
				t.Fatal("worker role failure opened data path", err)
			}
		})
	}
	for _, required := range []string{"session_user='codevium_worker_login'", "count(*)=1", "NOT m.admin_option", "NOT m.inherit_option", "m.set_option", "w.rolcanlogin", "m.member=w.oid", "c.relowner IN (l.oid,w.oid)"} {
		if !strings.Contains(workerConnectionRoleSQL, required) {
			t.Fatal("missing role boundary", required)
		}
	}
}
