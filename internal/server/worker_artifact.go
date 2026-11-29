// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"slices"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/gonz0w/codevium/internal/worker"
	"github.com/jackc/pgx/v5"
)

const workerArtifactAction = "worker:artifact"

// This private application entry is not registered in the HTTP dispatcher. The
// profile must come from protected admission, never from candidate request data.
// It supplies no host allocation, guest execution or result-issuer authority.
type workerArtifactInput struct {
	BlobID      string     `json:"blob_id"`
	ExpiresUnix int64      `json:"expires_unix"`
	Incarnation string     `json:"incarnation"`
	Job         worker.Job `json:"job"`
	RequestID   string     `json:"request_id"`
	SHA256      string     `json:"sha256"`
}
type workerArtifactRecord = wire.WorkerArtifactRecord

func (a workerArtifactInput) digest() string {
	id, _ := source.ObjectID("worker-artifact-request", a)
	return id
}
func workerArtifactResponse(a workerArtifactInput, n int64) []byte {
	data, _ := source.Canonical(workerArtifactRecord{ArtifactBlob: a.BlobID, ArtifactSHA256: a.SHA256, ByteLength: n, JobDigest: a.Job.Digest(), ProfileID: a.Job.ProfileID})
	body, _ := source.Canonical(wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: a.RequestID, Incarnation: a.Incarnation, Data: data})
	return body
}
func validWorkerArtifactReceipt(body []byte, status int, key string) bool {
	var r wire.Response
	var a workerArtifactRecord
	return status == 200 && source.DecodeCanonical(body, &r) == nil && r.Schema == "codevium.responses/v1" && r.Category == "ok" && r.RequestID == key && source.ValidID(r.Incarnation, 64) && source.DecodeCanonical(r.Data, &a) == nil && a.Valid()
}
func (s *Server) storeWorkerArtifact(ctx context.Context, certs []*x509.Certificate, a workerArtifactInput, p worker.Profile, body []byte) ([]byte, string, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if a.Job.Check(p) != nil || len(body) < 1 || int64(len(body)) > p.Limits.ArtifactBytes || !source.ValidID(a.RequestID, 32) || !source.ValidID(a.Incarnation, 64) {
		return nil, "", false, fault(400, "invalid-envelope")
	}
	digest := sha256.Sum256(body)
	if source.ID("blob", body) != a.BlobID || hex.EncodeToString(digest[:]) != a.SHA256 {
		return nil, "", false, fault(400, "body-mismatch")
	}
	if !s.reserve(int64(len(body))) {
		return nil, "", false, fault(503, "content-unavailable")
	}
	defer s.unreserve(int64(len(body)))
	tx, state, e := s.authenticate(ctx, certs, a.Job.ProjectID, workerArtifactAction)
	if e != nil {
		return nil, "", false, e
	}
	response, inc, replayed, e := s.workerArtifactTransaction(ctx, tx, state, a, p, body)
	if e != nil {
		return nil, "", false, e
	}
	// A database COMMIT alone is not the host's custody acknowledgment. Read the
	// committed bytes through the existing independently authenticated content path.
	readback, readInc, e := s.content(ctx, certs, a.Job.ProjectID, a.BlobID)
	if e != nil {
		return nil, "", false, fault(503, "unresolved-request")
	}
	defer s.unreserve(int64(len(readback)))
	if readInc != inc || !bytes.Equal(readback, body) {
		return nil, "", false, fault(503, "unresolved-request")
	}
	// Readback IO may have waited since authentication. Reauthenticate current
	// worker authority after bytes arrive; it cannot resurrect the original
	// mutation or require its historical lease to remain live.
	confirm, current, e := s.authenticate(ctx, certs, a.Job.ProjectID, workerArtifactAction)
	if e != nil {
		return nil, "", false, fault(503, "unresolved-request")
	}
	defer rollback(confirm)
	if current.incarnation != inc || currentWorkerAuthority(ctx, confirm, current) != nil {
		return nil, "", false, fault(503, "unresolved-request")
	}
	return response, inc, replayed, nil
}
func (s *Server) workerArtifactTransaction(ctx context.Context, tx pgx.Tx, state session, a workerArtifactInput, p worker.Profile, body []byte) ([]byte, string, bool, error) {
	defer rollback(tx)
	j := a.Job
	project := j.ProjectID
	digest := sha256.Sum256(body)
	if j.Check(p) != nil || state.class != "runner" || state.actor != j.OwnerID || !source.ValidID(a.RequestID, 32) || !source.ValidID(a.Incarnation, 64) || !validRevisionGrant(state.grant) || !slices.Contains(state.actions, workerArtifactAction) || !slices.Contains(state.grant.Actions, workerArtifactAction) || len(body) < 1 || int64(len(body)) > p.Limits.ArtifactBytes || source.ID("blob", body) != a.BlobID || hex.EncodeToString(digest[:]) != a.SHA256 || state.validUntil.IsZero() {
		return nil, "", false, fault(403, "scope-rejected")
	}
	tag, e := tx.Exec(ctx, `INSERT INTO codevium.requests(project_id,principal_id,action,request_id,body_digest) VALUES($1,$2,'worker:artifact',$3,$4) ON CONFLICT DO NOTHING`, project, state.actor, a.RequestID, a.digest())
	if e != nil {
		return nil, "", false, e
	}
	if tag.RowsAffected() == 0 {
		var action, stored string
		var response []byte
		var status int
		e = tx.QueryRow(ctx, `SELECT action,body_digest,response,status FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3`, project, state.actor, a.RequestID).Scan(&action, &stored, &response, &status)
		if e != nil {
			return nil, "", false, fault(503, "recovering")
		}
		if action != workerArtifactAction || stored != a.digest() {
			return nil, "", false, fault(409, "body-conflict")
		}
		if !validWorkerArtifactReceipt(response, status, a.RequestID) || string(response) != string(workerArtifactResponse(a, int64(len(body)))) {
			return nil, "", false, fault(503, "recovering")
		}
		if e = currentWorkerAuthority(ctx, tx, state); e != nil {
			return nil, "", false, e
		}
		// Read-only replay can resolve the original receipt after its lease/request
		// expires or ownership changes. It cannot adopt another actor's private key.
		return response, state.incarnation, true, nil
	}
	if a.Incarnation != state.incarnation {
		return nil, "", false, fault(409, "stale-incarnation")
	}
	until, e := workerJobAuthority(ctx, tx, state, j, p, workerArtifactAction, false)
	if e != nil {
		return nil, "", false, e
	}
	var one int
	if e = tx.QueryRow(ctx, `SELECT 1 FROM codevium.project_usage WHERE project_id=$1 FOR UPDATE`, project).Scan(&one); e != nil {
		return nil, "", false, e
	}
	var now time.Time
	if e = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return nil, "", false, e
	}
	if !until.After(now) || a.ExpiresUnix <= now.Unix() || a.ExpiresUnix > now.Unix()+60 {
		return nil, "", false, fault(409, "expired-authority")
	}
	tag, e = tx.Exec(ctx, `INSERT INTO codevium.blobs(project_id,id,body,byte_length) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, project, a.BlobID, body, len(body))
	if e != nil {
		return nil, "", false, e
	}
	inserted := tag.RowsAffected() == 1
	var equal bool
	if e = tx.QueryRow(ctx, `SELECT body=$3 AND byte_length=$4 AND octet_length(body)=$4 FROM codevium.blobs WHERE project_id=$1 AND id=$2`, project, a.BlobID, body, len(body)).Scan(&equal); e != nil || !equal {
		return nil, "", false, fault(503, "recovering")
	}
	if inserted {
		tag, e = tx.Exec(ctx, `UPDATE codevium.project_usage SET used_bytes=used_bytes+$2 WHERE project_id=$1 AND $2<=limit_bytes-used_bytes-reserved_bytes`, project, len(body))
		if e != nil {
			return nil, "", false, e
		}
		if tag.RowsAffected() != 1 {
			return nil, "", false, fault(413, "project-quota")
		}
	}
	response := workerArtifactResponse(a, int64(len(body)))
	tag, e = tx.Exec(ctx, `UPDATE codevium.requests SET response=$4,status=200 WHERE project_id=$1 AND principal_id=$2 AND request_id=$3 AND to_timestamp($5::double precision)>clock_timestamp() AND to_timestamp($5::double precision)<=clock_timestamp()+interval '60 seconds' AND $6::timestamptz>clock_timestamp()`, project, state.actor, a.RequestID, response, a.ExpiresUnix, until)
	if e != nil {
		return nil, "", false, e
	}
	if tag.RowsAffected() != 1 {
		return nil, "", false, fault(409, "expired-authority")
	}
	if e = tx.Commit(ctx); e != nil {
		return nil, "", false, fault(503, "unresolved-request")
	}
	return response, state.incarnation, false, nil
}

// Artifact bytes remain available through the existing authenticated content read.
// Receipt bytes remain available through the existing actor/action-scoped query.
// Neither a historical custody receipt nor a blob read is governing acceptance.

func currentWorkerAuthority(ctx context.Context, tx pgx.Tx, state session) error {
	var now time.Time
	if e := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return e
	}
	if state.validUntil.IsZero() || !state.validUntil.After(now) || state.grant.Deadline <= now.Unix() {
		return fault(403, "scope-rejected")
	}
	return nil
}
func workerArtifactCustody(body []byte, key string) (worker.ArtifactCustody, error) {
	if !validWorkerArtifactReceipt(body, 200, key) {
		return worker.ArtifactCustody{}, fault(503, "recovering")
	}
	var response wire.Response
	var record workerArtifactRecord
	_ = source.DecodeCanonical(body, &response)
	_ = source.DecodeCanonical(response.Data, &record)
	return worker.ArtifactCustody{ArtifactBlob: record.ArtifactBlob, ArtifactSHA256: record.ArtifactSHA256, JobDigest: record.JobDigest, ProfileID: record.ProfileID, ReceiptID: source.ID("worker-artifact-receipt", body)}, nil
}
