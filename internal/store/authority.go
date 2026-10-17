// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
	"github.com/gonz0w/codevium/internal/wire"
)

type Authority struct {
	Incarnation string `json:"incarnation"`
	LogicalTime int64  `json:"logical_time"`
	Mode        string `json:"mode"`
	ObjectiveID string `json:"objective_id"`
}

func (s *Store) securityDir() string { return filepath.Join(s.root, "security") }
func (s *Store) loadSecurity() (security.Journal, error) {
	j, e := security.Load(s.securityDir())
	if e != nil {
		return j, e
	}
	if j.AuthorityID != s.objective {
		return j, errors.New("foreign security journal")
	}
	for _, name := range []string{"ca.crt", "ca.key", "server.crt", "server.key", "contract.json", "evidence.key", "controller.json", "agent-a.json", "agent-b.json", "agent-c.json", "runner.json", "verifier.json"} {
		if e = security.Private(filepath.Join(s.securityDir(), name), false); e != nil {
			return j, e
		}
	}
	// Every currently usable registry identity needs its current private credential,
	// independently retained outside the DB. Removed/old files cannot revive it.
	entries, e := os.ReadDir(s.securityDir())
	if e != nil {
		return j, e
	}
	if len(entries) > 32 {
		return j, errors.New("security entry limit")
	}
	available := map[string]bool{}
	for _, entry := range entries {
		if entry.Name() == "current.json" || entry.Name() == "contract.json" || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		fingerprint, e := s.credentialFingerprint(filepath.Join(s.securityDir(), entry.Name()))
		if e != nil {
			return j, e
		}
		available[fingerprint] = true
	}
	for _, p := range j.Principals {
		if !p.Revoked && !available[p.CertSHA256] {
			return j, errors.New("current credential missing")
		}
	}
	marker := filepath.Join(s.securityDir(), "infrastructure.configured")
	if _, err := os.Lstat(marker); err == nil {
		digest, e := security.ReadPrivate(marker, 128)
		if e != nil {
			return j, e
		}
		body, e := security.ReadPrivate(filepath.Join(s.securityDir(), "infrastructure.manifest"), 65536)
		if e != nil {
			return j, e
		}
		var m infrastructureManifest
		if e = source.DecodeCanonical(body, &m); e != nil {
			return j, e
		}
		if string(digest) != source.ID("policy", body) || !slices.Contains(j.Governed, string(digest)) || m.Schema != "codevium.infrastructure-authority/v1" || m.Grant.Owner != s.objective {
			return j, errors.New("governed infrastructure manifest mismatch")
		}
		initialized, e := security.ReadPrivate(filepath.Join(s.securityDir(), "infrastructure.initialized"), 128)
		if e != nil {
			return j, errors.New("provider initialization marker unavailable")
		}
		if string(initialized) != s.objective && string(initialized) != "new:"+s.objective {
			return j, errors.New("invalid provider initialization marker")
		}

	} else if !os.IsNotExist(err) {
		return j, err
	}

	if s.validationConfigured() {
		if _, err := validation.SessionStarts(s.root); err != nil {
			return j, err
		}
		m, err := s.validationManifest(j)
		if err != nil {
			return j, err
		}
		k, err := evidenceKey(s.securityDir())
		if err != nil {
			return j, err
		}
		if string(k.Public().(ed25519.PublicKey)) != string(m.PublicKey) {
			return j, errors.New("fixture issuer key mismatch")
		}
	} else if _, err := os.Lstat(filepath.Join(s.securityDir(), "validation.manifest")); err == nil {
		return j, errors.New("validation initialization metadata unavailable")
	}
	return j, nil
}
func (s *Store) Protect(now time.Time) (map[string]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	j, paths, e := security.Setup(s.securityDir(), s.objective, wire.Actions, now)
	if e != nil {
		return nil, e
	}
	e = s.transaction(func(tx *sql.Tx) error {
		var accepted sql.NullString
		if e := tx.QueryRow("SELECT accepted_revision FROM objectives WHERE id=?", s.objective).Scan(&accepted); e != nil {
			return e
		}
		if !accepted.Valid {
			change, e := source.NewID()
			if e != nil {
				return e
			}
			if _, e = tx.Exec("INSERT INTO changes VALUES(?,?,'controller initialization: empty baseline')", change, s.objective); e != nil {
				return e
			}
			tree := source.Tree{}
			treeID, e := insertTree(tx, tree, map[string][]byte{})
			if e != nil {
				return e
			}
			deps, e := source.NewDependencies(tree, tree, nil, nil)
			if e != nil {
				return e
			}
			r := source.Revision{ChangeID: change, Dependencies: deps, ParentID: nil, TreeID: treeID}
			id, e := source.ObjectID("revision", r)
			if e != nil {
				return e
			}
			body, e := source.Canonical(deps)
			if e != nil {
				return e
			}
			if _, e = tx.Exec("INSERT INTO revisions VALUES(?,?,?,?,?)", id, change, treeID, nil, body); e != nil {
				return e
			}
			if _, e = tx.Exec("UPDATE objectives SET accepted_revision=? WHERE id=?", id, s.objective); e != nil {
				return e
			}
		}
		return s.mirrorSecurity(tx, j)
	})
	return paths, e
}
func (s *Store) mirrorSecurity(tx *sql.Tx, j security.Journal) error {
	var oldPolicy, oldTrust, oldLogical int64
	if e := tx.QueryRow("SELECT policy_epoch,trust_epoch,logical_time FROM store_meta WHERE singleton=1").Scan(&oldPolicy, &oldTrust, &oldLogical); e != nil {
		return e
	}
	if j.PolicyEpoch < oldPolicy || j.TrustEpoch < oldTrust || j.LogicalTime < oldLogical {
		return errors.New("security journal rolled back")
	}
	var previous []byte
	e := tx.QueryRow("SELECT body FROM events WHERE kind='security-mirror' ORDER BY sequence DESC LIMIT 1").Scan(&previous)
	if e == nil {
		var old security.Journal
		if e = source.DecodeCanonical(previous, &old); e != nil {
			return e
		}
		if j.Generation < old.Generation || j.Generation == old.Generation && !security.Equal(old, j) {
			return errors.New("security journal generation rolled back or reused")
		}
	} else if !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	contract, e := security.ReadPrivate(filepath.Join(s.securityDir(), "contract.json"), 65536)
	if e != nil {
		return e
	}
	if source.ID("policy", contract) != j.Charter.Contract {
		return errors.New("governing contract mismatch")
	}
	charter, e := source.Canonical(j.Charter)
	if e != nil {
		return e
	}
	charterID := source.ID("policy", charter)
	if !slices.Contains(j.Governed, charterID) || !slices.Contains(j.Governed, j.Charter.Contract) {
		return errors.New("unregistered governed inputs")
	}
	if _, e = tx.Exec("INSERT INTO policies VALUES(?,?) ON CONFLICT(digest) DO NOTHING", j.Charter.Contract, contract); e != nil {
		return e
	}
	if _, e = tx.Exec("INSERT INTO policies VALUES(?,?) ON CONFLICT(digest) DO NOTHING", charterID, charter); e != nil {
		return e
	}
	// A journal removal is revocation, never resurrection from a restored registry.
	if _, e = tx.Exec("UPDATE principals SET revoked=1"); e != nil {
		return e
	}
	for _, p := range j.Principals {
		if _, e = tx.Exec(`INSERT INTO principals VALUES(?,?,?,?,?,?,NULL,?) ON CONFLICT(id) DO UPDATE SET class=excluded.class,cert_sha256=excluded.cert_sha256,credential_epoch=excluded.credential_epoch,revoked=excluded.revoked,not_after=excluded.not_after`, p.ID, p.Class, p.CertSHA256, p.Epoch, p.Revoked, p.NotAfter, []byte("[]")); e != nil {
			return e
		}
	}
	if s.validationConfigured() {
		m, err := s.validationManifest(j)
		if err != nil {
			return err
		}
		classes, _ := source.Canonical([]string{validation.Class})
		if _, err = tx.Exec("UPDATE principals SET evidence_key=?,evidence_classes=? WHERE id=? AND class='verifier'", m.PublicKey, classes, m.Issuer); err != nil {
			return err
		}
	}
	if _, e = tx.Exec("UPDATE objectives SET charter_digest=? WHERE id=?", charterID, s.objective); e != nil {
		return e
	}
	if _, e = tx.Exec("UPDATE store_meta SET policy_epoch=?,trust_epoch=?,logical_time=? WHERE singleton=1", j.PolicyEpoch, j.TrustEpoch, j.LogicalTime); e != nil {
		return e
	}
	body, e := source.Canonical(j)
	if e != nil {
		return e
	}
	_, e = tx.Exec("INSERT INTO events(objective_id,kind,body,created) VALUES(?,'security-mirror',?,?)", s.objective, body, j.LogicalTime)
	return e
}
func securityMatches(tx *sql.Tx, j security.Journal) error {
	var p, t, logical int64
	if e := tx.QueryRow("SELECT policy_epoch,trust_epoch,logical_time FROM store_meta WHERE singleton=1").Scan(&p, &t, &logical); e != nil {
		return e
	}
	if p != j.PolicyEpoch || t != j.TrustEpoch || logical != j.LogicalTime {
		return wire.Fail(503, "recovering")
	}
	var b []byte
	if e := tx.QueryRow("SELECT body FROM events WHERE kind='security-mirror' ORDER BY sequence DESC LIMIT 1").Scan(&b); e != nil {
		return wire.Fail(503, "recovering")
	}
	canonical, e := source.Canonical(j)
	if e != nil {
		return e
	}
	if string(b) != string(canonical) {
		return wire.Fail(503, "recovering")
	}
	return nil
}
func (s *Store) Current() (Authority, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current(s.db)
}
func (s *Store) current(q queryer) (Authority, error) {
	a := Authority{ObjectiveID: s.objective}
	e := q.QueryRow("SELECT incarnation,logical_time,mode FROM store_meta WHERE singleton=1").Scan(&a.Incarnation, &a.LogicalTime, &a.Mode)
	return a, e
}

// Activate installs a fresh incarnation before any configured provider recovery.
// Missing or unreconciled provider state leaves the authority recovering.
func (s *Store) Activate() (Authority, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var a Authority
	if e := s.validationMetadata(s.db); e != nil {
		return a, e
	}
	j, e := s.loadSecurity()
	if e != nil {
		return a, e
	}
	one, e := source.NewID()
	if e != nil {
		return a, e
	}
	two, e := source.NewID()
	if e != nil {
		return a, e
	}
	e = s.transaction(func(tx *sql.Tx) error {
		if e := s.workIntegrity(tx); e != nil {
			return e
		}
		if e := s.mirrorSecurity(tx, j); e != nil {
			return e
		}
		if _, e := tx.Exec("UPDATE tasks SET owner=NULL,owner_epoch=owner_epoch+1,version=version+1,lease_deadline=0,state=CASE WHEN state='owned' THEN 'ready' ELSE state END"); e != nil {
			return e
		}
		if _, e := tx.Exec("UPDATE operations SET state='unknown' WHERE state='dispatched'"); e != nil {
			return e
		}
		var effects int
		var accounted int64
		if e := tx.QueryRow("SELECT budget_spent+budget_reserved FROM objectives WHERE id=?", s.objective).Scan(&accounted); e != nil {
			return e
		}
		if e := tx.QueryRow("SELECT (SELECT count(*) FROM operations)+(SELECT count(*) FROM bindings)+(SELECT count(*) FROM plans)+(SELECT count(*) FROM evidence)").Scan(&effects); e != nil {
			return e
		}
		providers, e := os.ReadDir(filepath.Join(s.root, "providers"))
		if e != nil {
			return e
		}
		mode := "active"
		if effects > 0 || len(providers) > 0 || accounted > 0 {
			mode = "recovering"
		}
		previous, e := s.objectiveState(tx)
		if e != nil {
			return e
		}
		if mode == "recovering" {
			if previous.State != "blocked" {
				if e = s.event(tx, "infrastructure-resume", struct {
					State string `json:"state"`
				}{previous.State}, j.LogicalTime); e != nil {
					return e
				}
			}
			if _, e = tx.Exec("UPDATE objectives SET state=CASE WHEN state IN ('complete','cancelled') THEN state ELSE 'blocked' END,block_reason='provider-recovery-unavailable',version=version+1 WHERE id=?", s.objective); e != nil {
				return e
			}
		}
		if _, e = tx.Exec("UPDATE store_meta SET incarnation=?,mode=? WHERE singleton=1", one+two, mode); e != nil {
			return e
		}
		return s.event(tx, "authority-activation", struct {
			Incarnation   string `json:"incarnation"`
			Mode          string `json:"mode"`
			PreviousState string `json:"previous_state"`
		}{one + two, mode, previous.State}, j.LogicalTime)
	})
	if e != nil {
		return a, e
	}
	if len(s.providers) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if recoveryErr := s.recoverInfrastructure(ctx); recoveryErr != nil {
			if e = s.blockInfrastructureRecovery(recoveryErr); e != nil {
				return a, e
			}
		}
	}
	return s.current(s.db)
}

// ChangeCredential is owner administration, never an agent command. The journal
// is durable before DB synchronization; old identity/work cannot survive a gap.
func (s *Store) ChangeCredential(id string, revoke bool, now time.Time) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, e := s.loadSecurity()
	if e != nil {
		return "", e
	}
	index := -1
	for i, p := range j.Principals {
		if p.ID == id {
			index = i
		}
	}
	if index < 0 {
		return "", errors.New("unknown principal")
	}
	path := ""
	if revoke {
		j.Principals[index].Revoked = true
	} else {
		caBytes, e := security.ReadPrivate(filepath.Join(s.securityDir(), "ca.crt"), 16384)
		if e != nil {
			return "", e
		}
		b, _ := pem.Decode(caBytes)
		if b == nil {
			return "", errors.New("invalid CA")
		}
		ca, e := x509.ParseCertificate(b.Bytes)
		if e != nil {
			return "", e
		}
		keyBytes, e := security.ReadPrivate(filepath.Join(s.securityDir(), "ca.key"), 16384)
		if e != nil {
			return "", e
		}
		b, _ = pem.Decode(keyBytes)
		if b == nil {
			return "", errors.New("invalid CA key")
		}
		pk, e := x509.ParsePKCS8PrivateKey(b.Bytes)
		if e != nil {
			return "", e
		}
		key, ok := pk.(ed25519.PrivateKey)
		if !ok {
			return "", errors.New("wrong CA key")
		}
		cert, keyBytes, e := security.Issue(ca, key, id, false, now)
		if e != nil {
			return "", e
		}
		b, _ = pem.Decode(cert)
		leaf, e := x509.ParseCertificate(b.Bytes)
		if e != nil {
			return "", e
		}
		serverBytes, e := security.ReadPrivate(filepath.Join(s.securityDir(), "server.crt"), 16384)
		if e != nil {
			return "", e
		}
		server, _ := pem.Decode(serverBytes)
		if server == nil {
			return "", errors.New("invalid server certificate")
		}
		body, e := source.Canonical(security.Credential{CA: caBytes, Certificate: cert, Key: keyBytes, PrincipalID: id, ServerSHA256: security.Fingerprint(server.Bytes)})
		if e != nil {
			return "", e
		}
		path = filepath.Join(s.securityDir(), "rotated-"+id+".json")
		if e = security.Atomic(path, body); e != nil {
			return "", e
		}
		p := &j.Principals[index]
		p.CertSHA256 = security.Fingerprint(leaf.Raw)
		p.NotAfter = leaf.NotAfter.Unix()
		p.Epoch++
		p.Revoked = false
	}
	j.TrustEpoch++
	j.Generation++
	if e = security.Save(s.securityDir(), j); e != nil {
		return "", e
	}
	if s.afterJournal != nil {
		s.afterJournal()
	}
	e = s.transaction(func(tx *sql.Tx) error {
		if e := s.mirrorSecurity(tx, j); e != nil {
			return e
		}
		_, e := tx.Exec("UPDATE tasks SET owner=NULL,owner_epoch=owner_epoch+1,version=version+1,lease_deadline=0,state=CASE WHEN state='owned' THEN 'ready' ELSE state END WHERE owner=?", id)
		return e
	})
	return path, e
}
func (s *Store) ServerIdentity() ([]byte, []byte, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, e := s.loadSecurity(); e != nil {
		return nil, nil, nil, e
	}
	read := func(name string) ([]byte, error) {
		return security.ReadPrivate(filepath.Join(s.securityDir(), name), 16384)
	}
	ca, e := read("ca.crt")
	if e != nil {
		return nil, nil, nil, e
	}
	cert, e := read("server.crt")
	if e != nil {
		return nil, nil, nil, e
	}
	key, e := read("server.key")
	return ca, cert, key, e
}

// credentialFingerprint re-reads and hashes all current private bytes before reuse.
// Only successful immutable derivations are retained; no authority or key is cached.
func (s *Store) credentialFingerprint(path string) (string, error) {
	raw, err := security.ReadPrivate(path, 65536)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	s.credentialProofMu.Lock()
	fingerprint, ok := s.credentialProofs[digest]
	s.credentialProofMu.Unlock()
	if ok {
		return fingerprint, nil
	}
	var credential security.Credential
	if err = source.DecodeCanonical(raw, &credential); err != nil {
		return "", err
	}
	pair, err := tls.X509KeyPair(credential.Certificate, credential.Key)
	if err != nil {
		return "", err
	}
	fingerprint = security.Fingerprint(pair.Certificate[0])
	s.credentialProofMu.Lock()
	if len(s.credentialProofs) >= 32 {
		s.credentialProofs = nil
	}
	if s.credentialProofs == nil {
		s.credentialProofs = make(map[[32]byte]string)
	}
	s.credentialProofs[digest] = fingerprint
	s.credentialProofMu.Unlock()
	return fingerprint, nil
}
