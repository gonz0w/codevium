// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type upload struct {
	RequestID   string `json:"request_id"`
	ExpiresUnix int64  `json:"expires_unix"`
	Incarnation string `json:"incarnation"`
	Length      int64  `json:"length"`
}

func uploadEnvelope(r *http.Request) (upload, error) {
	var u upload
	for _, key := range []string{"Content-Type", "Codevium-Request-ID", "Codevium-Expires-Unix", "Codevium-Incarnation"} {
		if len(r.Header.Values(key)) != 1 {
			return u, fault(400, "invalid-envelope")
		}
	}
	u.RequestID = r.Header.Get("Codevium-Request-ID")
	u.Incarnation = r.Header.Get("Codevium-Incarnation")
	expiry := r.Header.Get("Codevium-Expires-Unix")
	var err error
	u.ExpiresUnix, err = strconv.ParseInt(expiry, 10, 64)
	if err != nil || strconv.FormatInt(u.ExpiresUnix, 10) != expiry || !source.ValidID(u.RequestID, 32) || !source.ValidID(u.Incarnation, 64) || r.Header.Get("Content-Type") != "application/octet-stream" || r.ContentLength < 0 || len(r.TransferEncoding) > 0 {
		return u, fault(400, "invalid-envelope")
	}
	if r.ContentLength > 32<<20 {
		return u, fault(413, "content-limit")
	}
	u.Length = r.ContentLength
	return u, nil
}
func uploadDigest(project, id, actor string, u upload) string {
	body, _ := source.Canonical(struct {
		Method    string `json:"method"`
		Route     string `json:"route"`
		Principal string `json:"principal"`
		Upload    upload `json:"upload"`
		BlobID    string `json:"blob_id"`
	}{http.MethodPut, "/v1/projects/" + project + "/content/" + id, actor, u, id})
	return source.ID("request", body)
}
func (s *Server) putContent(ctx context.Context, r *http.Request, project, id string) ([]byte, string, bool, error) {
	u, e := uploadEnvelope(r)
	if e != nil {
		return nil, "", false, e
	}
	// Authenticate before allocation, then release SQL locks before client IO.
	tx, _, e := s.authenticate(ctx, r.TLS.PeerCertificates, project, "content:write")
	if e != nil {
		return nil, "", false, e
	}
	rollback(tx)
	if !s.reserve(u.Length) {
		return nil, "", false, fault(503, "content-unavailable")
	}
	defer s.unreserve(u.Length)
	body, e := io.ReadAll(io.LimitReader(r.Body, u.Length+1))
	if e != nil || int64(len(body)) != u.Length {
		return nil, "", false, fault(400, "invalid-body")
	}
	if source.ID("blob", body) != id {
		return nil, "", false, fault(400, "body-mismatch")
	}
	for attempt := 0; attempt < 3; attempt++ {
		response, inc, replayed, err := s.publish(ctx, r.TLS.PeerCertificates, project, id, u, body)
		var pg *pgconn.PgError
		if errors.As(err, &pg) && (pg.Code == "40001" || pg.Code == "40P01") && ctx.Err() == nil {
			continue
		}
		return response, inc, replayed, err
	}
	return nil, "", false, fault(503, "unavailable")
}
func (s *Server) publish(ctx context.Context, certs []*x509.Certificate, project, id string, u upload, body []byte) ([]byte, string, bool, error) {
	tx, state, e := s.authenticate(ctx, certs, project, "content:write")
	if e != nil {
		return nil, "", false, e
	}
	return s.publicationTransaction(ctx, tx, state, project, id, u, body)
}

// tx/state come only from current content:write authentication in production.
// This remains the direct PostgreSQL transaction, not an alternate API/backend.
func (s *Server) publicationTransaction(ctx context.Context, tx pgx.Tx, state session, project, id string, u upload, body []byte) ([]byte, string, bool, error) {
	defer rollback(tx)
	digest := uploadDigest(project, id, state.actor, u)
	// The unique key waits for an in-flight duplicate. A subsequent READ COMMITTED
	// statement observes its completed receipt; aborted reservations disappear.
	tag, e := tx.Exec(ctx, `INSERT INTO codevium.requests(project_id,principal_id,action,request_id,body_digest) VALUES($1,$2,'content:write',$3,$4) ON CONFLICT DO NOTHING`, project, state.actor, u.RequestID, digest)
	if e != nil {
		return nil, "", false, e
	}
	if tag.RowsAffected() == 0 {
		var action, stored string
		var response []byte
		var status int
		e = tx.QueryRow(ctx, `SELECT action,body_digest,response,status FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3`, project, state.actor, u.RequestID).Scan(&action, &stored, &response, &status)
		if e != nil {
			return nil, "", false, fault(503, "recovering")
		}
		if stored != digest || action != "content:write" {
			return nil, "", false, fault(409, "body-conflict")
		}
		if !validUploadReceipt(response, status, u.RequestID) {
			return nil, "", false, fault(503, "recovering")
		}
		if e = currentReceiptCharter(ctx, tx, state); e != nil {
			return nil, "", false, e
		}
		// No mutation is performed. Rollback releases current authority locks before IO.
		return response, state.incarnation, true, nil
	}
	var now time.Time
	if e = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); e != nil {
		return nil, "", false, e
	}
	if state.validUntil.IsZero() || !state.validUntil.After(now) || now.Unix() >= state.grant.Deadline {
		return nil, "", false, fault(403, "scope-rejected")
	}
	if u.ExpiresUnix <= now.Unix() || u.ExpiresUnix > now.Unix()+60 {
		return nil, "", false, fault(409, "expired-request")
	}
	if u.Incarnation != state.incarnation {
		return nil, "", false, fault(409, "stale-incarnation")
	}
	var limit, used, reserved int64
	e = tx.QueryRow(ctx, `SELECT limit_bytes,used_bytes,reserved_bytes FROM codevium.project_usage WHERE project_id=$1 FOR UPDATE`, project).Scan(&limit, &used, &reserved)
	if e != nil {
		return nil, "", false, e
	}
	var length int64
	var equal bool
	e = tx.QueryRow(ctx, "SELECT byte_length,body=$3 FROM codevium.blobs WHERE project_id=$1 AND id=$2", project, id, body).Scan(&length, &equal)
	if errors.Is(e, pgx.ErrNoRows) {
		if u.Length > limit-used-reserved {
			return nil, "", false, fault(413, "project-quota")
		}
		if _, e = tx.Exec(ctx, "INSERT INTO codevium.blobs VALUES($1,$2,$3,$4)", project, id, body, u.Length); e != nil {
			return nil, "", false, e
		}
		if _, e = tx.Exec(ctx, "UPDATE codevium.project_usage SET used_bytes=used_bytes+$2 WHERE project_id=$1", project, u.Length); e != nil {
			return nil, "", false, e
		}
	} else if e != nil {
		return nil, "", false, e
	} else if length != u.Length || !equal {
		return nil, "", false, fault(503, "recovering")
	}
	data, _ := source.Canonical(struct {
		ID     string `json:"id"`
		Length int64  `json:"byte_length"`
	}{id, u.Length})
	response, _ := source.Canonical(wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: u.RequestID, Incarnation: state.incarnation, Data: data})
	// Quota/content writes may have waited after the initial time check. Complete
	// the receipt only while BOTH this new request and current charter remain
	// valid; otherwise all staged bytes/quota/reservation roll back together.
	tag, e = tx.Exec(ctx, `UPDATE codevium.requests SET response=$4,status=200 WHERE project_id=$1 AND principal_id=$2 AND request_id=$3 AND to_timestamp($5::double precision)>clock_timestamp() AND to_timestamp($5::double precision)<=clock_timestamp()+interval '60 seconds' AND $6::timestamptz>clock_timestamp()`, project, state.actor, u.RequestID, response, u.ExpiresUnix, earlier(time.Unix(state.grant.Deadline, 0), state.validUntil))
	if e != nil {
		return nil, "", false, e
	}
	if tag.RowsAffected() != 1 {
		return nil, "", false, fault(409, "expired-authority")
	}
	// Even a transport error after a server-side COMMIT is unresolved. Never retry
	// here or tell a caller to manufacture another operation identity.
	if e = tx.Commit(ctx); e != nil {
		return nil, "", false, fault(503, "unresolved-request")
	}
	return response, state.incarnation, false, nil
}

// Shared authority locks prevent edits, not wall expiry during a database wait.
// Historical replay/query never rechecks the original mutation's expiry or
// incarnation, but still needs a current project charter and selected certificate chain at this observation.
func currentReceiptCharter(ctx context.Context, tx pgx.Tx, state session) error {
	var now time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return fault(503, "unavailable")
	}
	if state.validUntil.IsZero() || !state.validUntil.After(now) || now.Unix() >= state.grant.Deadline {
		return fault(403, "scope-rejected")
	}
	return nil
}
func validUploadReceipt(body []byte, status int, key string) bool {
	var response wire.Response
	var data struct {
		ID     string `json:"id"`
		Length int64  `json:"byte_length"`
	}
	return status == 200 && source.DecodeCanonical(body, &response) == nil && response.Schema == "codevium.responses/v1" && response.RequestID == key && response.Category == "ok" &&
		source.ValidID(response.Incarnation, 64) && source.DecodeCanonical(response.Data, &data) == nil && source.ValidID(data.ID, 64) && data.Length >= 0 && data.Length <= 32<<20
}

type receiptQuery struct {
	Schema    string          `json:"schema"`
	RequestID string          `json:"request_id"`
	State     string          `json:"state"`
	Response  json.RawMessage `json:"response"`
	Status    *int            `json:"status"`
}

func (s *Server) receipt(ctx context.Context, certs []*x509.Certificate, project, key string) ([]byte, string, error) {
	tx, state, e := s.authenticate(ctx, certs, project, "")
	if e != nil {
		return nil, "", e
	}
	return s.receiptTransaction(ctx, tx, state, project, key)
}

// The production caller supplies authenticate's current actor/project session.
func (s *Server) receiptTransaction(ctx context.Context, tx pgx.Tx, state session, project, key string) ([]byte, string, error) {
	defer rollback(tx)
	result := receiptQuery{Schema: "codevium.receipt-query/v1", RequestID: key, State: "unknown"}
	var action string
	var response []byte
	var status int
	e := tx.QueryRow(ctx, `SELECT action,response,status FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3`, project, state.actor, key).Scan(&action, &response, &status)
	if e == nil {
		if !slices.Contains(state.actions, action) {
			return nil, "", fault(403, "scope-rejected")
		}
		if !validCommandReceipt(action, response, status, key) {
			return nil, "", fault(503, "recovering")
		}
		result.State, result.Response, result.Status = "committed", response, &status
	} else if !errors.Is(e, pgx.ErrNoRows) {
		return nil, "", fault(503, "unavailable")
	}
	if action == workerArtifactAction || action == workerEnqueueAction {
		e = currentWorkerAuthority(ctx, tx, state)
	} else {
		e = currentReceiptCharter(ctx, tx, state)
	}
	if e != nil {
		return nil, "", e
	}
	if e = tx.Commit(ctx); e != nil {
		return nil, "", fault(503, "unavailable")
	}
	body, e := source.Canonical(result)
	return body, state.incarnation, e
}
