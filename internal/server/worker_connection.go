// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
)

type workerRoleQuery interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// The LOGIN wrapper may assume only the existing NOLOGIN worker capability.
// PostgreSQL membership-option checks are qualified natively before activation.
const workerConnectionRoleSQL = `SELECT current_user=$1 AND session_user='codevium_worker_login' AND l.rolcanlogin
 AND NOT(l.rolsuper OR l.rolbypassrls OR l.rolcreatedb OR l.rolcreaterole OR l.rolreplication OR l.rolinherit)
 AND NOT has_database_privilege(l.oid,current_database(),'CREATE') AND NOT has_schema_privilege(l.oid,'codevium','CREATE')
 AND (SELECT count(*)=1 AND bool_and(r.rolname='codevium_worker' AND NOT m.admin_option AND NOT m.inherit_option AND m.set_option) FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid WHERE m.member=l.oid)
 AND EXISTS(SELECT 1 FROM pg_roles w WHERE w.rolname='codevium_worker' AND NOT(w.rolcanlogin OR w.rolsuper OR w.rolbypassrls OR w.rolcreatedb OR w.rolcreaterole OR w.rolreplication OR w.rolinherit)
  AND NOT has_database_privilege(w.oid,current_database(),'CREATE') AND NOT has_schema_privilege(w.oid,'codevium','CREATE')
  AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=w.oid)
  AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('codevium','codevium_anchor') AND c.relowner IN (l.oid,w.oid)))
 FROM pg_roles l WHERE l.rolname='codevium_worker_login'`

func workerConnectionSafe(ctx context.Context, q workerRoleQuery, current string) error {
	if current != "codevium_worker_login" && current != "codevium_worker" {
		return errors.New("invalid worker role")
	}
	var safe bool
	if err := q.QueryRow(ctx, workerConnectionRoleSQL, current).Scan(&safe); err != nil || !safe {
		return errors.New("unsafe worker database authority")
	}
	return nil
}

func prepareWorkerRole(ctx context.Context, tx pgx.Tx) error {
	if err := workerConnectionSafe(ctx, tx, "codevium_worker_login"); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE codevium_worker`); err != nil {
		return err
	}
	return workerConnectionSafe(ctx, tx, "codevium_worker")
}
