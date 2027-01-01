// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Server struct {
	worker   bool // Set only by explicit OpenWorker; never HTTP/config activation.
	pool     *pgxpool.Pool
	nonce    string
	mu       sync.Mutex // Admission counts only; never held during SQL or request execution.
	active   int
	projects map[string]int
	reserved int64
}
type session struct {
	validUntil                time.Time
	actor, incarnation, class string
	now                       time.Time
	actions                   []string
	grant                     charter
}
type charter struct {
	Actions  []string `json:"actions"`
	Budget   int64    `json:"budget"`
	Deadline int64    `json:"deadline"`
	Paths    []string `json:"paths"`
}

func newServer(pool *pgxpool.Pool, nonce string) *Server {
	return &Server{pool: pool, nonce: nonce, projects: map[string]int{}}
}
func rollback(tx pgx.Tx) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = tx.Rollback(ctx)
}
func fault(status int, category string) error { return wire.Fail(status, category) }
func (s *Server) admit(project string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active >= 128 || project != "" && s.projects[project] >= 16 {
		return false
	}
	s.active++
	if project != "" {
		s.projects[project]++
	}
	return true
}
func (s *Server) release(project string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active--
	if project != "" {
		s.projects[project]--
		if s.projects[project] == 0 {
			delete(s.projects, project)
		}
	}
}
func (s *Server) reserve(n int64) bool {
	return s.reserveWithin(n, source.MaxSourceBytes)
}

func (s *Server) reserveWithin(n int64, limit int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n < 0 || n > int64(limit) || n*8 > int64(limit)*8-s.reserved {
		return false
	}
	s.reserved += n * 8
	return true
}
func (s *Server) unreserve(n int64) { s.mu.Lock(); defer s.mu.Unlock(); s.reserved -= n * 8 }

func (s *Server) authenticate(ctx context.Context, certs []*x509.Certificate, project, action string) (pgx.Tx, session, error) {
	var state session
	if len(certs) == 0 {
		return nil, state, fault(401, "identity-rejected")
	}
	actor, e := security.Identity(certs[0])
	if e != nil {
		return nil, state, fault(401, "identity-rejected")
	}
	tx, e := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if e != nil {
		return nil, state, fault(503, "unavailable")
	}
	valid := false
	defer func() {
		if !valid {
			rollback(tx)
		}
	}()
	if s.worker {
		if e = prepareWorkerRole(ctx, tx); e != nil {
			return nil, state, fault(503, "worker-unavailable")
		}
	}
	var nonce, anchorDigest, metaNonce, metaDigest, mode string
	var active bool
	var epoch, metaEpoch int64
	var schemaVersion int
	e = tx.QueryRow(ctx, "SELECT instance_nonce,security_epoch,COALESCE(snapshot_digest,''),active FROM codevium_anchor.runtime WHERE singleton FOR SHARE").Scan(&nonce, &epoch, &anchorDigest, &active)
	if e != nil || !active || nonce != s.nonce {
		return nil, state, fault(503, "recovering")
	}
	e = tx.QueryRow(ctx, "SELECT schema_version,activation_nonce,security_epoch,snapshot_digest,mode,resource_incarnation,clock_timestamp() FROM codevium.server_meta WHERE singleton FOR SHARE").Scan(&schemaVersion, &metaNonce, &metaEpoch, &metaDigest, &mode, &state.incarnation, &state.now)
	if e != nil || schemaVersion != 2 || metaNonce != nonce || metaEpoch != epoch || metaDigest != anchorDigest || mode != "active" || !source.ValidID(state.incarnation, 64) {
		return nil, state, fault(503, "recovering")
	}
	roots := x509.NewCertPool()
	rows, e := tx.Query(ctx, "SELECT certificate FROM codevium.trust_roots WHERE NOT revoked ORDER BY id LIMIT 1025")
	if e != nil {
		return nil, state, fault(503, "unavailable")
	}
	rootCount, total := 0, 0
	for rows.Next() {
		var der []byte
		if rows.Scan(&der) != nil {
			rows.Close()
			return nil, state, fault(503, "recovering")
		}
		rootCount++
		total += len(der)
		if rootCount > 1024 || len(der) > 16384 || total > 16<<20 {
			rows.Close()
			return nil, state, fault(503, "recovering")
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil || !cert.IsCA {
			rows.Close()
			return nil, state, fault(503, "recovering")
		}
		roots.AddCert(cert)
	}
	rows.Close()
	if rows.Err() != nil {
		return nil, state, fault(503, "unavailable")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	if _, e = certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: state.now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
		return nil, state, fault(401, "identity-rejected")
	}
	_, e = tx.Exec(ctx, "SELECT set_config('codevium.actor',$1,true),set_config('codevium.project','',true)", actor)
	if e != nil {
		return nil, state, fault(503, "unavailable")
	}
	var fingerprint string
	var der []byte
	var revoked bool
	var notAfter time.Time
	var credentialEpoch int64
	e = tx.QueryRow(ctx, "SELECT cert_sha256,certificate,credential_epoch,revoked,not_after,class FROM codevium.principals WHERE id=$1 FOR SHARE", actor).Scan(&fingerprint, &der, &credentialEpoch, &revoked, &notAfter, &state.class)
	if e != nil || revoked || credentialEpoch < 1 || !notAfter.Equal(certs[0].NotAfter) || !notAfter.After(state.now) || fingerprint != security.Fingerprint(certs[0].Raw) || !bytes.Equal(der, certs[0].Raw) {
		return nil, state, fault(401, "identity-rejected")
	}
	state.actor = actor
	if project != "" {
		var actions []string
		var membershipEpoch int64
		e = tx.QueryRow(ctx, "SELECT actions,epoch,revoked FROM codevium.memberships WHERE project_id=$1 AND principal_id=$2 FOR SHARE", project, actor).Scan(&actions, &membershipEpoch, &revoked)
		if e != nil || revoked || membershipEpoch < 1 || action != "" && !slices.Contains(actions, action) {
			return nil, state, fault(403, "scope-rejected")
		}
		_, e = tx.Exec(ctx, "SELECT set_config('codevium.project',$1,true)", project)
		if e != nil {
			return nil, state, fault(503, "unavailable")
		}
		var body []byte
		var policy string
		e = tx.QueryRow(ctx, `SELECT policy.id,policy.body FROM codevium.project_authority pa JOIN codevium.policies policy ON policy.project_id=pa.project_id AND policy.id=pa.charter_id WHERE pa.project_id=$1 FOR SHARE OF pa`, project).Scan(&policy, &body)
		if e != nil {
			return nil, state, fault(403, "scope-rejected")
		}
		if e = checkCharter(policy, body, state.now, action); e != nil {
			return nil, state, e
		}
		var grant charter
		if source.DecodeCanonical(body, &grant) != nil {
			return nil, state, fault(503, "recovering")
		}
		state.grant = grant
		for _, a := range actions {
			if slices.Contains(grant.Actions, a) {
				state.actions = append(state.actions, a)
			}
		}
		if len(state.actions) == 0 {
			return nil, state, fault(403, "scope-rejected")
		}
	}
	if e = refreshAuthentication(ctx, tx, &state, certs[0], roots, intermediates, project != ""); e != nil {
		return nil, state, e
	}
	valid = true
	return tx, state, nil
}

// Principal/membership/charter locks may wait after the initial certificate
// verification. Complete authentication against fresh database time, including
// every certificate in the selected current chain. This does not replace the
// command's later effect-time authority checks.
func refreshAuthentication(ctx context.Context, tx pgx.Tx, state *session, leaf *x509.Certificate, roots, intermediates *x509.CertPool, projectScoped bool) error {
	var now time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return fault(503, "unavailable")
	}
	if !leaf.NotAfter.After(now) {
		return fault(401, "identity-rejected")
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return fault(401, "identity-rejected")
	}
	if projectScoped && now.Unix() >= state.grant.Deadline {
		return fault(403, "scope-rejected")
	}
	state.validUntil = leaf.NotAfter
	for _, certificate := range chains[0] {
		state.validUntil = earlier(state.validUntil, certificate.NotAfter)
	}
	state.now = now
	return nil
}

func checkCharter(id string, body []byte, now time.Time, action string) error {
	var grant charter
	if source.ID("policy", body) != id || source.DecodeCanonical(body, &grant) != nil || grant.Budget < 0 || grant.Deadline < 1 || grant.Actions == nil || grant.Paths == nil || !slices.IsSorted(grant.Actions) || len(slices.Compact(slices.Clone(grant.Actions))) != len(grant.Actions) {
		return fault(503, "recovering")
	}
	if action != "" && !slices.Contains(grant.Actions, action) || now.Unix() >= grant.Deadline {
		return fault(403, "scope-rejected")
	}
	return nil
}

type projectEntry struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	SourceProfile string `json:"source_profile"`
}
type projectPage struct {
	Schema     string         `json:"schema"`
	Projects   []projectEntry `json:"projects"`
	NextCursor *string        `json:"next_cursor"`
}

func (s *Server) discover(ctx context.Context, certs []*x509.Certificate, r *http.Request) ([]byte, string, error) {
	q, e := url.ParseQuery(r.URL.RawQuery)
	if e != nil {
		return nil, "", fault(400, "invalid-envelope")
	}
	if len(q) > 2 {
		return nil, "", fault(400, "invalid-envelope")
	}
	limit := 16
	after := ""
	for key, values := range q {
		if len(values) != 1 {
			return nil, "", fault(400, "invalid-envelope")
		}
		switch key {
		case "limit":
			limit, e = strconv.Atoi(values[0])
			if e != nil || limit < 1 || limit > 32 {
				return nil, "", fault(400, "invalid-envelope")
			}
		case "after":
			after = values[0]
			if !source.ValidID(after, 32) {
				return nil, "", fault(400, "invalid-envelope")
			}
		default:
			return nil, "", fault(400, "invalid-envelope")
		}
	}
	tx, state, e := s.authenticate(ctx, certs, "", "")
	if e != nil {
		return nil, "", e
	}
	return s.discoverTransaction(ctx, tx, state, after, limit)
}

// Production supplies authenticate's current discovery transaction/session.
func (s *Server) discoverTransaction(ctx context.Context, tx pgx.Tx, state session, after string, limit int) ([]byte, string, error) {
	defer rollback(tx)
	// RLS grants discovery only current own-membership charters. SQL filters expiry
	// before pagination; Go still verifies actual canonical bytes and policy IDs.
	rows, e := tx.Query(ctx, `SELECT p.id,p.name,p.source_profile,policy.id,policy.body FROM codevium.projects p JOIN codevium.memberships m ON m.project_id=p.id JOIN codevium.project_authority pa ON pa.project_id=p.id JOIN codevium.policies policy ON policy.project_id=p.id AND policy.id=pa.charter_id WHERE m.principal_id=$1 AND NOT m.revoked AND 'project:discover'=ANY(m.actions) AND p.id>$2 AND (convert_from(policy.body,'UTF8')::jsonb->'actions') ? 'project:discover' AND (convert_from(policy.body,'UTF8')::jsonb->>'deadline')::bigint>$3 ORDER BY p.id LIMIT $4`, state.actor, after, state.now.Unix(), limit+1)
	if e != nil {
		return nil, "", fault(503, "recovering")
	}
	page := projectPage{Schema: "codevium.projects/v1", Projects: []projectEntry{}}
	until := state.validUntil
	for rows.Next() {
		var entry projectEntry
		var policy string
		var body []byte
		if rows.Scan(&entry.ID, &entry.Name, &entry.SourceProfile, &policy, &body) != nil {
			rows.Close()
			return nil, "", fault(503, "recovering")
		}
		if e = checkCharter(policy, body, state.now, "project:discover"); e != nil {
			rows.Close()
			return nil, "", e
		}
		if !source.ValidID(entry.ID, 32) || entry.SourceProfile != source.ServerSourceProfile {
			rows.Close()
			return nil, "", fault(503, "recovering")
		}
		// Keep the earliest deadline from every validated row, including lookahead.
		var grant charter
		if source.DecodeCanonical(body, &grant) != nil {
			rows.Close()
			return nil, "", fault(503, "recovering")
		}
		until = earlier(until, time.Unix(grant.Deadline, 0))
		page.Projects = append(page.Projects, entry)
	}
	rows.Close()
	if rows.Err() != nil {
		return nil, "", fault(503, "recovering")
	}
	// The query/row reads may have waited after authentication. Observe time
	// only after all rows are consumed/closed, and deny the whole page on expiry.
	var now time.Time
	if e = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); e != nil {
		return nil, "", fault(503, "unavailable")
	}
	if state.validUntil.IsZero() || !until.After(now) {
		return nil, "", fault(403, "scope-rejected")
	}
	if len(page.Projects) > limit {
		page.Projects = page.Projects[:limit]
		last := page.Projects[limit-1].ID
		page.NextCursor = &last
	}
	if e = tx.Commit(ctx); e != nil {
		return nil, "", fault(503, "unavailable")
	}
	body, e := source.Canonical(page)
	return body, state.incarnation, e
}
func (s *Server) content(ctx context.Context, certs []*x509.Certificate, project, id string) ([]byte, string, error) {
	tx, state, e := s.authenticate(ctx, certs, project, "content:read")
	if e != nil {
		return nil, "", e
	}
	return s.contentTransaction(ctx, tx, state, project, id)
}

// Production supplies authenticate's current content:read transaction/session.
// On success the caller retains the reservation through its bounded write.
func (s *Server) contentTransaction(ctx context.Context, tx pgx.Tx, state session, project, id string) ([]byte, string, error) {
	defer rollback(tx)
	var length int64
	e := tx.QueryRow(ctx, "SELECT byte_length FROM codevium.blobs WHERE project_id=$1 AND id=$2", project, id).Scan(&length)
	if errors.Is(e, pgx.ErrNoRows) {
		// Absence is also a lookup result. The query may have waited past
		// the client chain or charter deadline after authentication.
		if e = currentReceiptCharter(ctx, tx, state); e != nil {
			return nil, "", e
		}
		return nil, "", fault(404, "not-found")
	}
	if e != nil {
		return nil, "", fault(503, "unavailable")
	}
	if !s.reserve(length) {
		return nil, "", fault(503, "content-unavailable")
	}
	// Reservation is released by the caller after its bounded network write.
	var body []byte
	e = tx.QueryRow(ctx, "SELECT body FROM codevium.blobs WHERE project_id=$1 AND id=$2 AND byte_length=$3", project, id, length).Scan(&body)
	if e != nil || int64(len(body)) != length || source.ID("blob", body) != id {
		s.unreserve(length)
		return nil, "", fault(503, "recovering")
	}
	if e = currentReceiptCharter(ctx, tx, state); e != nil {
		s.unreserve(length)
		return nil, "", e
	}
	if e = tx.Commit(ctx); e != nil {
		s.unreserve(length)
		return nil, "", fault(503, "unavailable")
	}
	return body, state.incarnation, nil
}
func writeFault(w http.ResponseWriter, e error) {
	var f *wire.Fault
	if !errors.As(e, &f) {
		f = &wire.Fault{Status: 503, Category: "unavailable"}
	}
	if f.Status == 429 || f.Status == 503 {
		w.Header().Set("Retry-After", "1")
	}
	w.Header().Set("Content-Type", "application/json")
	body, _ := source.Canonical(wire.Response{Schema: "codevium.responses/v1", Category: f.Category})
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(f.Status)
	_, _ = w.Write(body)
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The production command route never selects pilot governance or worker dispatch.
	s.serveHTTP(w, r, s.command)
}
func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request, command func(context.Context, *http.Request, string) ([]byte, string, bool, error)) {
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.PeerCertificates) == 0 {
		writeFault(w, fault(401, "identity-rejected"))
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPut && r.Method != http.MethodPost {
		writeFault(w, fault(405, "unsupported-action"))
		return
	}
	if r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path || strings.Contains(r.URL.Path, "//") || strings.Contains(r.URL.Path, "/./") || strings.Contains(r.URL.Path, "/../") {
		writeFault(w, fault(400, "invalid-envelope"))
		return
	}
	if r.Method == http.MethodGet && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
		writeFault(w, fault(400, "invalid-envelope"))
		return
	}
	project, id, route := "", "", ""
	discovery := r.URL.Path == "/v1/projects" && r.Method == http.MethodGet
	if !discovery {
		parts := strings.Split(r.URL.Path, "/")
		if (len(parts) != 5 && len(parts) != 6) || parts[1] != "v1" || parts[2] != "projects" || !source.ValidID(parts[3], 32) || r.URL.RawQuery != "" {
			writeFault(w, fault(404, "not-found"))
			return
		}
		project, route = parts[3], parts[4]
		if len(parts) == 6 {
			id = parts[5]
		}
		if !(len(parts) == 5 && route == "commands" && r.Method == http.MethodPost || len(parts) == 6 && (route == "content" && (r.Method == http.MethodGet || r.Method == http.MethodPut) && source.ValidID(id, 64) || route == "receipts" && r.Method == http.MethodGet && source.ValidID(id, 32))) {
			writeFault(w, fault(404, "not-found"))
			return
		}
	}
	if !s.admit(project) {
		writeFault(w, fault(429, "overloaded"))
		return
	}
	defer s.release(project)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(5 * time.Second))
	var body []byte
	var incarnation string
	var e error
	if discovery {
		body, incarnation, e = s.discover(ctx, r.TLS.PeerCertificates, r)
	} else if route == "receipts" {
		body, incarnation, e = s.receipt(ctx, r.TLS.PeerCertificates, project, id)
	} else if route == "commands" {
		var replayed bool
		body, incarnation, replayed, e = command(ctx, r, project)
		if e == nil {
			w.Header().Set("Codevium-Replayed", strconv.FormatBool(replayed))
		}
	} else if r.Method == http.MethodPut {
		var replayed bool
		body, incarnation, replayed, e = s.putContent(ctx, r, project, id)
		if e == nil {
			w.Header().Set("Codevium-Replayed", strconv.FormatBool(replayed))
		}
	} else {
		body, incarnation, e = s.content(ctx, r.TLS.PeerCertificates, project, id)
		if e == nil {
			defer s.unreserve(int64(len(body)))
		}
	}
	if e != nil {
		writeFault(w, e)
		return
	}
	w.Header().Set("Codevium-Incarnation", incarnation)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("Cache-Control", "no-store")
	if discovery || route == "receipts" || route == "commands" || r.Method == http.MethodPut {
		w.Header().Set("Content-Type", "application/json")
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("ETag", `"`+id+`"`)
	}
	_, _ = w.Write(body)
}

func (s *Server) reserveRevision(ctx context.Context) (release func(), ok bool) {
	limit := deploymentSourceBounds(ctx).SourceBytes
	n := int64(limit)
	if !s.reserveWithin(n, limit) {
		return nil, false
	}
	return func() { s.unreserve(n) }, true
}
