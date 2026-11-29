// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

// These are the production recovery registry records, not the simplified
// research witness. The fresh installer accepts only an epoch-1 standing root;
// subsequent security mutation and restore remain separate maintenance work.
type controllerCharter struct {
	Deadline               int64    `json:"deadline"`
	DelegableGlobalActions []string `json:"delegable_global_actions"`
	MaxProjectQuotaBytes   int64    `json:"max_project_quota_bytes"`
	MaxTotalProjects       int64    `json:"max_total_projects"`
	ProjectActions         []string `json:"project_actions"`
	Schema                 string   `json:"schema"`
}
type registryPrincipal struct {
	CertificatePEM    string             `json:"certificate_pem"`
	Class             string             `json:"class"`
	ControllerCharter *controllerCharter `json:"controller_charter"`
	CredentialEpoch   int64              `json:"credential_epoch"`
	EvidencePublicKey []byte             `json:"evidence_public_key"`
	Fingerprint       string             `json:"fingerprint"`
	GlobalActions     []string           `json:"global_actions"`
	NotAfter          int64              `json:"not_after"`
	PrincipalID       string             `json:"principal_id"`
	Revoked           bool               `json:"revoked"`
}
type registryRoot struct {
	CertificatePEM string `json:"certificate_pem"`
	Fingerprint    string `json:"fingerprint"`
	Revoked        bool   `json:"revoked"`
	RootEpoch      int64  `json:"root_epoch"`
	RootID         string `json:"root_id"`
}
type registryProject struct {
	AuthorityVersion int64   `json:"authority_version"`
	Charter          charter `json:"charter"`
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	PolicyEpoch      int64   `json:"policy_epoch"`
	QuotaBytes       int64   `json:"quota_bytes"`
	SourceProfile    string  `json:"source_profile"`
}
type registryMembership struct {
	Actions     []string `json:"actions"`
	Epoch       int64    `json:"epoch"`
	PrincipalID string   `json:"principal_id"`
	ProjectID   string   `json:"project_id"`
	Revoked     bool     `json:"revoked"`
}
type securityRegistry struct {
	Memberships []registryMembership `json:"memberships"`
	Principals  []registryPrincipal  `json:"principals"`
	Projects    []registryProject    `json:"projects"`
	Roots       []registryRoot       `json:"roots"`
	Schema      string               `json:"schema"`
}
type securitySnapshot struct {
	BodyDigest   string           `json:"body_digest"`
	ControllerID string           `json:"controller_id"`
	Epoch        int64            `json:"epoch"`
	OperationID  string           `json:"operation_id"`
	Previous     string           `json:"previous"`
	Registry     securityRegistry `json:"registry"`
}
type securityEnvelope struct {
	Schema    string           `json:"schema"`
	Signature []byte           `json:"signature"`
	Snapshot  securitySnapshot `json:"snapshot"`
}

func sha256Hex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func knownActions(actions []string, globals bool) bool {
	if actions == nil || len(actions) > 32 || !slices.IsSorted(actions) || len(slices.Compact(slices.Clone(actions))) != len(actions) {
		return false
	}
	for _, action := range actions {
		if globals {
			if !slices.Contains([]string{"server:principals:manage", "server:projects:create", "server:recover", "server:trust:manage"}, action) {
				return false
			}
		} else if !slices.Contains(wire.Actions, action) && !slices.Contains([]string{"content:read", "content:write", "heartbeat", "project:authority", "project:discover", workerArtifactAction, workerExecuteAction, workerEnqueueAction}, action) {
			return false
		}
	}
	return true
}
func subsetActions(child, parent []string) bool {
	for _, action := range child {
		if !slices.Contains(parent, action) {
			return false
		}
	}
	return true
}
func validControllerCharter(c *controllerCharter, actions []string, now time.Time) bool {
	return c != nil && c.Schema == "codevium.controller-charter/v1" && c.Deadline > now.Unix() &&
		c.MaxProjectQuotaBytes > 0 && c.MaxTotalProjects > 0 && knownActions(c.ProjectActions, false) &&
		knownActions(c.DelegableGlobalActions, true) && subsetActions(c.DelegableGlobalActions, actions)
}
func publicCertificate(text string) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(text))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || len(block.Bytes) > 16384 {
		return nil, errors.New("invalid public certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

func verifyInitialEnvelope(raw, issuer []byte, operation, bodyDigest string) (securityEnvelope, error) {
	var e securityEnvelope
	deny := errors.New("invalid initial security witness")
	// Use a private bound here: public command/source decoders retain their caps.
	if len(raw) == 0 || len(raw) > 16<<20 || !utf8.Valid(raw) || len(issuer) != ed25519.PublicKeySize {
		return e, deny
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&e) != nil {
		return e, deny
	}
	canonical, err := source.Canonical(e)
	if err != nil || !bytes.Equal(raw, canonical) {
		return e, deny
	}
	s := e.Snapshot
	if e.Schema != "codevium.security-witness/v1" || s.Epoch != 1 || s.Previous != "" ||
		!source.ValidID(operation, 32) || s.OperationID != operation || !source.ValidID(bodyDigest, 64) || s.BodyDigest != bodyDigest || !source.ValidID(s.ControllerID, 32) {
		return e, deny
	}
	signed, err := source.Canonical(s)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(issuer), signed, e.Signature) {
		return e, deny
	}
	return e, nil
}

func verifyInitialRegistry(raw, issuer []byte, operation, bodyDigest string, now time.Time) (securityEnvelope, error) {
	e, err := verifyInitialEnvelope(raw, issuer, operation, bodyDigest)
	if err != nil {
		return e, err
	}
	deny := errors.New("invalid initial security registry")
	s := e.Snapshot
	r := s.Registry
	if r.Schema != "codevium.security-registry/v1" || len(r.Roots) < 1 || len(r.Roots) > 8 || len(r.Principals) < 1 || len(r.Principals) > 32 || len(r.Projects) < 1 || len(r.Projects) > 32 || len(r.Memberships) < 1 || len(r.Memberships) > 1024 {
		return e, deny
	}
	roots := x509.NewCertPool()
	last := ""
	for _, root := range r.Roots {
		cert, err := publicCertificate(root.CertificatePEM)
		if err != nil || root.RootID <= last || root.RootID != root.Fingerprint || security.Fingerprint(cert.Raw) != root.RootID || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 || root.Revoked || root.RootEpoch != 1 || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return e, deny
		}
		roots.AddCert(cert)
		last = root.RootID
	}
	principals := map[string]registryPrincipal{}
	fingerprints := map[string]bool{}
	var controller registryPrincipal
	controllers := 0
	last = ""
	for _, p := range r.Principals {
		cert, err := publicCertificate(p.CertificatePEM)
		if err != nil || !source.ValidID(p.PrincipalID, 32) || p.PrincipalID <= last || p.CredentialEpoch != 1 || p.Revoked || security.Fingerprint(cert.Raw) != p.Fingerprint || fingerprints[p.Fingerprint] || cert.NotAfter.Unix() != p.NotAfter || !knownActions(p.GlobalActions, true) {
			return e, deny
		}
		identity, err := security.Identity(cert)
		if err != nil || identity != p.PrincipalID {
			return e, deny
		}
		if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			return e, deny
		}
		if p.EvidencePublicKey != nil {
			key, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok || len(p.EvidencePublicKey) != 32 || !bytes.Equal(key, p.EvidencePublicKey) {
				return e, deny
			}
		}
		if !slices.Contains([]string{"agent", "controller", "runner", "verifier"}, p.Class) {
			return e, deny
		}
		if p.Class == "controller" {
			if !validControllerCharter(p.ControllerCharter, p.GlobalActions, now) || p.PrincipalID != s.ControllerID || !slices.Contains(p.GlobalActions, "server:recover") {
				return e, deny
			}
			controller = p
			controllers++
		} else if p.ControllerCharter != nil || len(p.GlobalActions) != 0 {
			return e, deny
		}
		principals[p.PrincipalID] = p
		fingerprints[p.Fingerprint] = true
		last = p.PrincipalID
	}
	if controllers != 1 || int64(len(r.Projects)) > controller.ControllerCharter.MaxTotalProjects {
		return e, deny
	}
	projects := map[string]registryProject{}
	last = ""
	for _, p := range r.Projects {
		if !source.ValidID(p.ID, 32) || p.ID <= last || p.SourceProfile != source.ServerSourceProfile || len(p.Name) < 1 || len(p.Name) > 128 || strings.ContainsRune(p.Name, 0) || p.AuthorityVersion != 1 || p.PolicyEpoch != 1 || p.QuotaBytes <= 0 || p.QuotaBytes > controller.ControllerCharter.MaxProjectQuotaBytes || !validRevisionGrant(p.Charter) || !installCharterBound(p.Charter) || !knownActions(p.Charter.Actions, false) || p.Charter.Deadline <= now.Unix() || p.Charter.Deadline > controller.ControllerCharter.Deadline || !subsetActions(p.Charter.Actions, controller.ControllerCharter.ProjectActions) {
			return e, deny
		}
		projects[p.ID] = p
		last = p.ID
	}
	counts := map[string]int{}
	controllerMember := map[string]bool{}
	last = ""
	for _, m := range r.Memberships {
		project, exists := projects[m.ProjectID]
		_, principalExists := principals[m.PrincipalID]
		key := m.ProjectID + "/" + m.PrincipalID
		if !exists || !principalExists || key <= last || m.Epoch != 1 || m.Revoked || len(m.Actions) == 0 || !knownActions(m.Actions, false) || !subsetActions(m.Actions, project.Charter.Actions) {
			return e, deny
		}
		counts[m.ProjectID]++
		controllerMember[m.ProjectID] = controllerMember[m.ProjectID] || m.PrincipalID == controller.PrincipalID
		last = key
	}
	for id := range projects {
		if counts[id] == 0 || counts[id] > 32 || !controllerMember[id] {
			return e, deny
		}
	}
	return e, nil
}

func installCharterBound(c charter) bool {
	body, err := source.Canonical(c)
	return err == nil && len(body) <= 65536
}
