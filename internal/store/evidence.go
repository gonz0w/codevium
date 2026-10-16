// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"crypto/ed25519"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/gonz0w/codevium/internal/infra"
	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
	"github.com/gonz0w/codevium/internal/wire"
)

func (s *Store) validationManifest(j security.Journal) (validation.Manifest, error) {
	var m validation.Manifest
	b, e := security.ReadPrivate(filepath.Join(s.securityDir(), "validation.manifest"), 65536)
	if e != nil {
		return m, e
	}
	marker, e := security.ReadPrivate(filepath.Join(s.securityDir(), "validation.configured"), 128)
	if e != nil {
		return m, e
	}
	if e = source.DecodeCanonical(b, &m); e != nil {
		return m, e
	}
	if string(marker) != m.ID() || !slices.Contains(j.Governed, m.ID()) || m.Scope != s.objective {
		return m, errors.New("governed fixture mismatch")
	}
	return m, m.Check()
}
func evidenceKey(dir string) (ed25519.PrivateKey, error) {
	b, e := security.ReadPrivate(filepath.Join(dir, "evidence.key"), 16384)
	if e != nil {
		return nil, e
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("invalid evidence key")
	}
	key, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return nil, e
	}
	k, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("invalid evidence key type")
	}
	return k, nil
}

// ConfigureValidation is initialization, not a work approval. Only these exact
// fixture trees/tool/oracle and this independent issuer become executable trust.
func (s *Store) ConfigureValidation(binary string) error {
	return s.ConfigureValidationProfile(binary, "")
}

// ConfigureValidationProfile selects only an admitted, fixed owner-local profile.
func (s *Store) ConfigureValidationProfile(binary, profile string) error {
	if profile != "" && profile != validation.WorkloadProfile {
		return errors.New("unknown governed validation profile")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	j, e := s.loadSecurity()
	if e != nil {
		return e
	}
	o, e := s.objectiveState(s.db)
	if e != nil {
		return e
	}
	if o.State != "proposed" {
		return errors.New("fixture setup is initialization only")
	}
	var count int
	if e = s.db.QueryRow("SELECT count(*) FROM events WHERE kind='validation-configuration'").Scan(&count); e != nil {
		return e
	}
	if count != 0 {
		return errors.New("fixture already configured")
	}
	im, e := s.infrastructureManifest()
	if e != nil {
		return e
	}
	tool, e := validation.PinTool(binary)
	if e != nil {
		return e
	}
	key, e := evidenceKey(s.securityDir())
	if e != nil {
		return e
	}
	issuer := ""
	for _, p := range j.Principals {
		if p.Class == "verifier" && !p.Revoked {
			issuer = p.ID
		}
	}
	caps := []string{}
	for _, a := range im.Grant.Adapters {
		id, _ := source.ObjectID("capability", infra.Capabilities(a))
		caps = append(caps, id)
	}
	slices.Sort(caps)
	m := validation.NewManifest(tool, issuer, s.objective, key.Public().(ed25519.PublicKey), caps)
	if profile == validation.WorkloadProfile {
		m = validation.NewWorkloadManifest(tool, issuer, s.objective, key.Public().(ed25519.PublicKey), caps)
	}
	if e = m.Check(); e != nil {
		return e
	}
	b, e := source.Canonical(m)
	if e != nil {
		return e
	}
	if e = security.Atomic(filepath.Join(s.securityDir(), "validation.manifest"), b); e != nil {
		return e
	}
	if e = security.Atomic(filepath.Join(s.securityDir(), "validation.starts"), []byte("0")); e != nil {
		return e
	}
	if e = security.Atomic(filepath.Join(s.securityDir(), "validation.configured"), []byte(m.ID())); e != nil {
		return e
	}
	j.Governed = append(j.Governed, m.ID())
	slices.Sort(j.Governed)
	j.Generation++
	j.PolicyEpoch++
	j.TrustEpoch++
	if e = security.Save(s.securityDir(), j); e != nil {
		return e
	}
	return s.transaction(func(tx *sql.Tx) error {
		if e := s.mirrorSecurity(tx, j); e != nil {
			return e
		}
		if _, e := tx.Exec("INSERT INTO policies VALUES(?,?) ON CONFLICT(digest) DO NOTHING", m.ID(), b); e != nil {
			return e
		}
		tree, blobs := validation.Variant(false, false, false, false)
		if profile == validation.WorkloadProfile {
			tree, blobs = validation.WorkloadVariant(0, false)
		}
		base, e := loadRevision(tx, *o.AcceptedRevision, s.objective)
		if e != nil {
			return e
		}
		before, _, e := loadTree(tx, base.TreeID)
		if e != nil {
			return e
		}
		deps, e := source.NewDependencies(before, tree, nil, nil)
		if e != nil {
			return e
		}
		change, e := source.NewID()
		if e != nil {
			return e
		}
		if _, e = tx.Exec("INSERT INTO changes VALUES(?,?,'governed fixture initialization')", change, s.objective); e != nil {
			return e
		}
		treeID, e := insertTree(tx, tree, blobs)
		if e != nil {
			return e
		}
		published, e := s.publish(tx, Proposal{Revision: source.Revision{ChangeID: change, Dependencies: deps, ParentID: o.AcceptedRevision, TreeID: treeID}, Tree: tree})
		if e != nil {
			return e
		}
		if e = s.advanceHead(tx, o.AcceptedRevision, published.RevisionID); e != nil {
			return e
		}
		return s.event(tx, "validation-configuration", struct {
			ManifestID string `json:"manifest_id"`
		}{m.ID()}, j.LogicalTime)
	})
}
func loadComposition(q queryer, id, objective string) (source.Composition, error) {
	var c source.Composition
	var members []byte
	var full int
	if !source.ValidID(id, 64) {
		return c, errors.New("invalid composition ID")
	}
	if e := q.QueryRow("SELECT objective_id,base_revision,tree_id,members,full_validation FROM compositions WHERE id=?", id).Scan(&c.ObjectiveID, &c.BaseRevision, &c.TreeID, &members, &full); e != nil {
		return c, e
	}
	if e := source.DecodeCanonical(members, &c.Members); e != nil {
		return c, e
	}
	actual, e := source.ObjectID("composition", c)
	if e != nil || actual != id || full != 1 || c.ObjectiveID != objective || len(c.Members) < 1 || len(c.Members) > 8 || !slices.IsSorted(c.Members) {
		return c, errors.New("invalid composition")
	}
	return c, nil
}

type ValidationJob struct {
	Authority Authority `json:"authority"`
	// Verified bytes remain available to internal mechanism fixtures. Public jobs
	// carry immutable metadata; source transfers use authenticated blob chunks.
	Blobs         map[string][]byte   `json:"-"`
	Composition   source.Composition  `json:"composition"`
	CompositionID string              `json:"composition_id"`
	IssuerEpoch   int64               `json:"issuer_epoch"`
	Manifest      validation.Manifest `json:"manifest"`
	Objective     Objective           `json:"objective"`
	PolicyEpoch   int64               `json:"policy_epoch"`
	Tree          source.Tree         `json:"tree"`
	TrustEpoch    int64               `json:"trust_epoch"`
}

func (s *Store) validationJob(q queryer, j security.Journal) (*ValidationJob, error) {
	o, e := s.objectiveState(q)
	if e != nil {
		return nil, e
	}
	if o.State != "validating" {
		return nil, nil
	}
	var body []byte
	if e = q.QueryRow("SELECT body FROM events WHERE kind='validation-ready' ORDER BY sequence DESC LIMIT 1").Scan(&body); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, e
	}
	var record struct {
		CompositionID string `json:"composition_id"`
	}
	if e = source.DecodeCanonical(body, &record); e != nil {
		return nil, e
	}
	m, e := s.validationManifest(j)
	if e != nil {
		return nil, e
	}
	p, ok := j.Principal(m.Issuer)
	if !ok || p.Revoked || p.Class != "verifier" {
		return nil, wire.Fail(403, "scope-rejected")
	}
	c, e := loadComposition(q, record.CompositionID, s.objective)
	if e != nil {
		return nil, e
	}
	if o.AcceptedRevision == nil || c.BaseRevision != *o.AcceptedRevision {
		return nil, ErrConflict
	}
	tree, blobs, e := loadTree(q, c.TreeID)
	if e != nil {
		return nil, e
	}
	a, e := s.current(q)
	if e != nil {
		return nil, e
	}
	return &ValidationJob{a, blobs, c, record.CompositionID, p.Epoch, m, o, j.PolicyEpoch, tree, j.TrustEpoch}, nil
}
func (s *Store) prepareValidation(tx *sql.Tx, j security.Journal, o Objective) error {
	m, e := s.validationManifest(j)
	if e != nil {
		return e
	}
	tasks, e := s.taskList(tx)
	if e != nil {
		return e
	}
	members := []string{}
	latestRepair := ""
	_ = tx.QueryRow("SELECT id FROM tasks WHERE json_extract((SELECT bytes FROM blobs WHERE digest=checkpoint_digest),'$.role')='repair' ORDER BY rowid DESC LIMIT 1").Scan(&latestRepair)
	for _, t := range tasks {
		if t.State != "complete" {
			continue
		}
		if latestRepair != "" && t.ID != latestRepair {
			continue
		}
		if t.Checkpoint.Candidate == nil {
			return errors.New("complete task missing candidate")
		}
		members = append(members, *t.Checkpoint.Candidate)
	}
	id, e := s.compose(tx, *o.AcceptedRevision, members)
	if e != nil {
		return e
	}
	c, e := loadComposition(tx, id, s.objective)
	if e != nil {
		return e
	}
	if !slices.Contains(m.TargetTrees, c.TreeID) {
		_, e = tx.Exec("UPDATE objectives SET state='blocked',block_reason='fixture-not-allowlisted',version=version+1 WHERE id=?", s.objective)
		return e
	}
	if _, e = tx.Exec("UPDATE objectives SET state='validating',block_reason='independent-validation-required',version=version+1 WHERE id=?", s.objective); e != nil {
		return e
	}
	return s.event(tx, "validation-ready", struct {
		CompositionID string `json:"composition_id"`
	}{id}, j.LogicalTime)
}
func (s *Store) evidenceAction(tx *sql.Tx, command wire.Command, p security.Principal, j security.Journal, o Objective, a Authority, views []infra.View) (any, error) {
	if p.Class != "verifier" || command.TaskID != nil || o.State != "validating" {
		return nil, wire.Fail(403, "scope-rejected")
	}
	envelope, e := wire.Payload[validation.Envelope](command)
	if e != nil {
		return nil, e
	}
	job, e := s.validationJob(tx, j)
	if e != nil || job == nil {
		if e == nil {
			e = errors.New("no validation job")
		}
		return nil, e
	}
	for _, member := range job.Composition.Members {
		revision, err := loadRevision(tx, member, s.objective)
		if err != nil {
			return nil, err
		}
		for _, path := range revision.Dependencies.Writes {
			if !pathAllowed(j.Charter.Paths, path) {
				return nil, wire.Fail(403, "scope-rejected")
			}
		}
	}
	if p.ID != job.Manifest.Issuer {
		return nil, wire.Fail(403, "scope-rejected")
	}
	predicate, e := envelope.Decode(job.Manifest.PublicKey)
	if e != nil {
		return nil, wire.Fail(403, "scope-rejected")
	}
	if !s.blobVisible(tx, predicate.ArtifactBlob, p.ID) {
		return nil, wire.Fail(403, "scope-rejected")
	}
	artifact, e := loadBlob(tx, predicate.ArtifactBlob)
	if e != nil {
		return nil, e
	}
	predicate, e = validation.Verify(envelope, job.Manifest, job.Composition, job.CompositionID, artifact, j.Charter.Contract, j.PolicyEpoch, j.TrustEpoch, p.Epoch, a.LogicalTime)
	if e != nil {
		return nil, wire.Fail(403, "scope-rejected")
	}
	if s.verifierFailed() && predicate.Purpose != "fixture-cleanup-debt" {
		return nil, wire.Fail(503, "unavailable")
	}
	var key, classes []byte
	if e = tx.QueryRow("SELECT evidence_key,evidence_classes FROM principals WHERE id=?", p.ID).Scan(&key, &classes); e != nil {
		return nil, e
	}
	expectedClasses, _ := source.Canonical([]string{validation.Class})
	if string(key) != string(job.Manifest.PublicKey) || string(classes) != string(expectedClasses) {
		return nil, wire.Fail(403, "scope-rejected")
	}
	body, e := source.Canonical(envelope)
	if e != nil {
		return nil, e
	}
	id := source.ID("evidence", body)
	if _, e = tx.Exec("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?,?,?,?)", id, job.CompositionID, predicate.ArtifactBlob, p.ID, p.Epoch, j.PolicyEpoch, j.TrustEpoch, predicate.Issued, predicate.Expires, envelope.Payload, envelope.Signature); e != nil {
		return nil, e
	}
	if predicate.Purpose != "governing-acceptance" {
		if _, e = tx.Exec("UPDATE objectives SET state='blocked',block_reason=?,version=version+1 WHERE id=?", predicate.Purpose, s.objective); e != nil {
			return nil, e
		}
		return s.objectiveState(tx)
	}
	if !predicate.Passed {
		context, e := source.Canonical(struct {
			CompositionID string   `json:"composition_id"`
			Failures      []string `json:"failures"`
		}{job.CompositionID, predicate.Failures})
		if e != nil {
			return nil, e
		}
		// Earlier completed repairs remain history; the newest repair replaces their
		// proposal set and is the only active task. Bound repeated failures by budget.
		var repairs int
		if e = tx.QueryRow("SELECT count(*) FROM tasks WHERE json_extract((SELECT bytes FROM blobs WHERE digest=checkpoint_digest),'$.role')='repair'").Scan(&repairs); e != nil {
			return nil, e
		}
		if repairs >= 3 {
			if _, e = tx.Exec("UPDATE objectives SET state='blocked',block_reason='repair-attempts-exhausted',version=version+1 WHERE id=?", s.objective); e != nil {
				return nil, e
			}
		} else {
			cp := Checkpoint{Context: context, Grant: Grant{Actions: slices.Clone(j.Charter.Actions), Budget: o.BudgetLimit - o.BudgetSpent - o.BudgetReserved, Deadline: o.Deadline, Paths: slices.Clone(j.Charter.Paths)}, Reads: []source.Read{}, Role: "repair", Schema: "codevium.checkpoint/v1"}
			repair, e := s.createTask(tx, nil, o.AcceptedRevision, cp)
			if e != nil {
				return nil, e
			}
			binding := RepairBinding{CompositionID: job.CompositionID, EvidenceID: id, Failures: slices.Clone(predicate.Failures), ManifestID: job.Manifest.ID(), Schema: "codevium.repair-binding/v1"}
			body, e := source.Canonical(binding)
			if e != nil {
				return nil, e
			}
			digest := source.ID("blob", body)
			if _, e = tx.Exec("INSERT INTO blobs VALUES(?,?) ON CONFLICT(digest) DO NOTHING", digest, body); e != nil {
				return nil, e
			}
			if _, e = tx.Exec("UPDATE tasks SET fixture_digest=? WHERE id=?", digest, repair.ID); e != nil {
				return nil, e
			}
			if _, e = tx.Exec("UPDATE objectives SET state='running',block_reason='independent-validation-failed',version=version+1 WHERE id=?", s.objective); e != nil {
				return nil, e
			}
		}
		return s.objectiveState(tx)
	}
	actualCaps := []string{}
	for _, view := range views {
		id, _ := source.ObjectID("capability", view.Capability)
		actualCaps = append(actualCaps, id)
	}
	slices.Sort(actualCaps)
	if !slices.Equal(actualCaps, job.Manifest.CapabilityIDs) {
		return nil, wire.Fail(403, "scope-rejected")
	}
	if len(views) != 2 {
		return nil, wire.Fail(503, "unavailable")
	}
	controller := ""
	for _, principal := range j.Principals {
		if principal.Class == "controller" && !principal.Revoked && slices.Contains(j.Charter.Principals, principal.ID) {
			controller = principal.ID
		}
	}
	if controller == "" {
		return nil, wire.Fail(403, "scope-rejected")
	}
	// The new immutable revision carries the exact validated tree and causal set.
	base, e := loadRevision(tx, job.Composition.BaseRevision, s.objective)
	if e != nil {
		return nil, e
	}
	before, _, e := loadTree(tx, base.TreeID)
	if e != nil {
		return nil, e
	}
	deps, e := source.NewDependencies(before, job.Tree, nil, job.Composition.Members)
	if e != nil {
		return nil, e
	}
	change, e := source.NewID()
	if e != nil {
		return nil, e
	}
	if _, e = tx.Exec("INSERT INTO changes VALUES(?,?,?)", change, s.objective, "independent acceptance "+job.CompositionID); e != nil {
		return nil, e
	}
	published, e := s.publish(tx, Proposal{Revision: source.Revision{ChangeID: change, Dependencies: deps, ParentID: o.AcceptedRevision, TreeID: job.Composition.TreeID}, Tree: job.Tree})
	if e != nil {
		return nil, e
	}
	if e = s.advanceHead(tx, o.AcceptedRevision, published.RevisionID); e != nil {
		return nil, e
	}
	if _, e = tx.Exec("UPDATE objectives SET state='deploying',block_reason=NULL WHERE id=?", s.objective); e != nil {
		return nil, e
	}
	im, e := s.infrastructureManifest()
	if e != nil {
		return nil, e
	}
	desired := validatedDesired(im.Grant, predicate.ArtifactSHA256)
	bindings, e := s.bindingList(tx)
	if e != nil {
		return nil, e
	}
	plan, e := infra.Build(desired, views, bindings, im.Grant, map[string]string{}, j.PolicyEpoch, j.TrustEpoch)
	if e != nil {
		return nil, e
	}

	if e = s.event(tx, "governing-acceptance", struct {
		Artifact      string `json:"artifact"`
		CompositionID string `json:"composition_id"`
		EvidenceID    string `json:"evidence_id"`
		RevisionID    string `json:"revision_id"`
	}{predicate.ArtifactSHA256, job.CompositionID, id, published.RevisionID}, a.LogicalTime); e != nil {
		return nil, e
	}
	if _, e = s.prepareInfrastructure(tx, plan, controller, nil); e != nil {
		return nil, e
	}
	return s.objectiveState(tx)
}
func validatedDesired(grant infra.Grant, artifact string) infra.Desired {
	resources := []infra.Resource{}
	for i, adapter := range grant.Adapters {
		size := int64(1)
		zone := "fixture"
		r := infra.Resource{AdapterID: adapter, DependsOn: []string{}, Inputs: []infra.Input{}, Kind: infra.Kind, LogicalID: "service", Owner: grant.Owner, Scope: grant.Scope, Properties: []infra.Value{{Name: "artifact", State: "known", String: &artifact, Type: "string"}, {Integer: &size, Name: "size", State: "known", Type: "integer"}, {Name: "zone", State: "known", String: &zone, Type: "string"}}}
		if i > 0 {
			r.DependsOn = []string{infra.Key(grant.Adapters[0], "service")}
			r.Inputs = []infra.Input{{Field: "endpoint", ResourceID: infra.Key(grant.Adapters[0], "service")}}
		}
		resources = append(resources, r)
	}
	return infra.Desired{Resources: resources, Schema: "codevium.resources/v1"}
}

func (s *Store) validationConfigured() bool {
	_, e := os.Lstat(filepath.Join(s.securityDir(), "validation.configured"))
	return e == nil
}
func (s *Store) facility() string {
	if s.validationConfigured() {
		return "native-source-and-work; independent trusted Go fixture validation; synthetic infrastructure"
	}
	return "native-source-and-work; optional synthetic infrastructure; no source execution"
}

// The immutable DB configuration catches deletion of both external manifest
// markers. The journal still supplies current authority; neither alone grants it.
func (s *Store) validationMetadata(q queryer) error {
	var count int
	if e := q.QueryRow("SELECT count(*) FROM policies WHERE json_extract(body,'$.schema') IN ('codevium.validation-fixture/v1','codevium.validation-fixture/v2')").Scan(&count); e != nil {
		return e
	}
	if count > 0 && !s.validationConfigured() {
		return errors.New("governed validation metadata missing")
	}
	return nil
}
func (s *Store) evidenceIntegrity(q queryer) error {
	list, e := ids(q, "SELECT id FROM evidence ORDER BY id")
	if e != nil {
		return e
	}
	for _, id := range list {
		var composition, artifact, issuer string
		var ie, pe, te, issued, expires int64
		var payload, signature []byte
		if e = q.QueryRow("SELECT composition_id,artifact_digest,issuer,issuer_epoch,policy_epoch,trust_epoch,issued,expires,payload,signature FROM evidence WHERE id=?", id).Scan(&composition, &artifact, &issuer, &ie, &pe, &te, &issued, &expires, &payload, &signature); e != nil {
			return e
		}
		envelope := validation.Envelope{Payload: payload, PayloadType: validation.PayloadType, Signature: signature}
		body, _ := source.Canonical(envelope)
		if source.ID("evidence", body) != id {
			return errors.New("evidence identity mismatch")
		}
		var p validation.Predicate
		if e = source.DecodeCanonical(payload, &p); e != nil {
			return e
		}
		var manifestBody []byte
		if e = q.QueryRow("SELECT body FROM policies WHERE digest=?", p.ManifestID).Scan(&manifestBody); e != nil {
			return e
		}
		var m validation.Manifest
		if e = source.DecodeCanonical(manifestBody, &m); e != nil {
			return e
		}
		if m.ID() != p.ManifestID {
			return errors.New("evidence manifest mismatch")
		}
		if e = m.Check(); e != nil {
			return e
		}
		c, e := loadComposition(q, composition, s.objective)
		if e != nil {
			return e
		}
		b, e := loadBlob(q, artifact)
		if e != nil {
			return e
		}
		if _, e = validation.Verify(envelope, m, c, composition, b, p.PolicyID, pe, te, ie, issued); e != nil {
			return e
		}
		if p.ArtifactBlob != artifact || p.Issuer != issuer || p.Issued != issued || p.Expires != expires {
			return errors.New("evidence registry mismatch")
		}
	}
	return nil
}
func (s *Store) desiredEvidence(q queryer, d infra.Desired) error {
	if !s.validationConfigured() || len(d.Resources) == 0 {
		return nil
	}
	var body []byte
	if e := q.QueryRow("SELECT body FROM events WHERE kind='governing-acceptance' ORDER BY sequence DESC LIMIT 1").Scan(&body); e != nil {
		return e
	}
	var record struct {
		Artifact      string `json:"artifact"`
		CompositionID string `json:"composition_id"`
		EvidenceID    string `json:"evidence_id"`
		RevisionID    string `json:"revision_id"`
	}
	if e := source.DecodeCanonical(body, &record); e != nil {
		return e
	}
	o, e := s.objectiveState(q)
	if e != nil {
		return e
	}
	if o.AcceptedRevision == nil || *o.AcceptedRevision != record.RevisionID {
		return errors.New("desired source not accepted")
	}
	for _, r := range d.Resources {
		p, e := r.Parameters()
		if e != nil {
			return e
		}
		if p.Artifact != record.Artifact {
			return errors.New("desired artifact lacks governing acceptance")
		}
	}
	return nil
}

type EvidenceRecord struct {
	Envelope validation.Envelope `json:"envelope"`
	ID       string              `json:"id"`
}

func (s *Store) evidenceList(q queryer) ([]EvidenceRecord, error) {
	list, e := ids(q, "SELECT id FROM evidence ORDER BY issued,id LIMIT 100")
	if e != nil {
		return nil, e
	}
	out := []EvidenceRecord{}
	for _, id := range list {
		record := EvidenceRecord{ID: id, Envelope: validation.Envelope{PayloadType: validation.PayloadType}}
		if e = q.QueryRow("SELECT payload,signature FROM evidence WHERE id=?", id).Scan(&record.Envelope.Payload, &record.Envelope.Signature); e != nil {
			return nil, e
		}
		out = append(out, record)
	}
	return out, nil
}

// RepairBinding is authoritative task input. Agent checkpoint context is separate
// and may change without weakening or losing the failed governing contract.
type RepairBinding struct {
	CompositionID string   `json:"composition_id"`
	EvidenceID    string   `json:"evidence_id"`
	Failures      []string `json:"failures"`
	ManifestID    string   `json:"manifest_id"`
	Schema        string   `json:"schema"`
}

func (s *Store) repairIntegrity(q queryer, t Task) error {
	if t.Checkpoint.Role != "repair" {
		if t.FixtureDigest != nil {
			return errors.New("unexpected task fixture binding")
		}
		return nil
	}
	if t.FixtureDigest == nil {
		return errors.New("repair binding missing")
	}
	b, e := loadBlob(q, *t.FixtureDigest)
	if e != nil {
		return e
	}
	var binding RepairBinding
	if e = source.DecodeCanonical(b, &binding); e != nil {
		return e
	}
	if binding.Schema != "codevium.repair-binding/v1" {
		return errors.New("invalid repair binding")
	}
	var payload []byte
	var composition string
	if e = q.QueryRow("SELECT payload,composition_id FROM evidence WHERE id=?", binding.EvidenceID).Scan(&payload, &composition); e != nil {
		return e
	}
	var p validation.Predicate
	if e = source.DecodeCanonical(payload, &p); e != nil {
		return e
	}
	c, e := loadComposition(q, composition, s.objective)
	if e != nil {
		return e
	}
	if composition != binding.CompositionID || p.Passed || p.Purpose != "governing-acceptance" || p.ManifestID != binding.ManifestID || !slices.Equal(p.Failures, binding.Failures) || t.SourceRevision == nil || *t.SourceRevision != c.BaseRevision {
		return errors.New("repair binding differs from failed governing evidence")
	}
	return nil
}
