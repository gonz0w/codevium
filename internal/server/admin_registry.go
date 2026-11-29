// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
)

const principalAdminRoute = "/v1/admin/principals"

type adminPrincipalRequest struct {
	CertificatePEM          string             `json:"certificate_pem"`
	Class                   string             `json:"class"`
	ControllerCharter       *controllerCharter `json:"controller_charter"`
	EvidencePublicKey       []byte             `json:"evidence_public_key"`
	ExpectedCredentialEpoch int64              `json:"expected_credential_epoch"`
	ExpectedSecurityEpoch   int64              `json:"expected_security_epoch"`
	ExpiresUnix             int64              `json:"expires_unix"`
	GlobalActions           []string           `json:"global_actions"`
	PrincipalID             string             `json:"principal_id"`
	RequestID               string             `json:"request_id"`
	Revoked                 bool               `json:"revoked"`
	Schema                  string             `json:"schema"`
}

// Registry snapshots have a separate private 16-MiB cap. Public source/command
// decoders retain their smaller limits. Exact canonical encoding checks fields,
// nulls, duplicate keys, UTF-8, ordering and trailing input.
func decodeSecurityObject(raw []byte, dst any) error {
	if len(raw) == 0 || len(raw) > 16<<20 || !utf8.Valid(raw) {
		return errors.New("invalid security object bound")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	b, err := source.Canonical(dst)
	if err != nil || !bytes.Equal(b, raw) {
		return errors.New("noncanonical security object")
	}
	return nil
}

func verifySecurityEnvelope(raw, issuer []byte, floor int64) (securityEnvelope, error) {
	var e securityEnvelope
	if len(issuer) != ed25519.PublicKeySize || floor < 1 || decodeSecurityObject(raw, &e) != nil {
		return e, errors.New("invalid security witness")
	}
	s := e.Snapshot
	if e.Schema != "codevium.security-witness/v1" || s.Epoch < floor || !source.ValidID(s.OperationID, 32) || !source.ValidID(s.ControllerID, 32) || !source.ValidID(s.BodyDigest, 64) || (s.Epoch == 1 && s.Previous != "") || (s.Epoch > 1 && !source.ValidID(s.Previous, 64)) {
		return e, errors.New("invalid security witness identity")
	}
	b, err := source.Canonical(s)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(issuer), b, e.Signature) {
		return e, errors.New("security witness signature rejected")
	}
	return e, nil
}

func decodeAdminPrincipal(raw []byte) (adminPrincipalRequest, error) {
	var r adminPrincipalRequest
	if len(raw) > 65536 || decodeSecurityObject(raw, &r) != nil || r.Schema != "codevium.admin.principal/v1" || !source.ValidID(r.RequestID, 32) || !source.ValidID(r.PrincipalID, 32) || r.ExpectedSecurityEpoch < 1 || r.ExpectedSecurityEpoch == math.MaxInt64 || r.ExpectedCredentialEpoch < 0 || r.ExpectedCredentialEpoch == math.MaxInt64 || r.ExpiresUnix <= 0 || !slices.Contains([]string{"agent", "runner", "verifier"}, r.Class) || r.ControllerCharter != nil || r.GlobalActions == nil || len(r.GlobalActions) != 0 {
		return r, errors.New("unsupported or invalid principal mutation")
	}
	return r, nil
}

func principalAdminDigest(actor string, raw []byte) string {
	b, _ := source.Canonical(struct {
		Body      []byte `json:"body"`
		Method    string `json:"method"`
		Principal string `json:"principal"`
		Route     string `json:"route"`
	}{raw, "POST", actor, principalAdminRoute})
	return sha256Hex(b)
}

// Only the selected principal is changed; no membership is inferred or erased.
func replaceAdminPrincipal(r securityRegistry, p registryPrincipal, expected int64) (securityRegistry, error) {
	i := slices.IndexFunc(r.Principals, func(x registryPrincipal) bool { return x.PrincipalID == p.PrincipalID })
	if expected < 0 || expected == math.MaxInt64 || p.CredentialEpoch != expected+1 || p.Class == "controller" {
		return r, errors.New("invalid principal epoch or class")
	}
	if i < 0 && expected != 0 || i >= 0 && (expected == 0 || r.Principals[i].CredentialEpoch != expected || r.Principals[i].Class != p.Class) {
		return r, errors.New("stale principal binding")
	}
	if i >= 0 && r.Principals[i].Fingerprint == p.Fingerprint && r.Principals[i].Revoked == p.Revoked {
		return r, errors.New("principal mutation changes no credential or revocation")
	}
	r.Principals = slices.Clone(r.Principals)
	if i < 0 {
		r.Principals = append(r.Principals, p)
	} else {
		r.Principals[i] = p
	}
	slices.SortFunc(r.Principals, func(a, b registryPrincipal) int {
		if a.PrincipalID < b.PrincipalID {
			return -1
		}
		if a.PrincipalID > b.PrincipalID {
			return 1
		}
		return 0
	})
	return r, nil
}

func adminRoots(r securityRegistry, now time.Time) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	count := 0
	last := ""
	for _, root := range r.Roots {
		cert, err := publicCertificate(root.CertificatePEM)
		if err != nil || root.RootID <= last || root.RootID != root.Fingerprint || security.Fingerprint(cert.Raw) != root.RootID || root.RootEpoch < 1 || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, errors.New("invalid current trust root")
		}
		last = root.RootID
		if !root.Revoked {
			if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				return nil, errors.New("expired current trust root")
			}
			pool.AddCert(cert)
			count++
		}
	}
	if count == 0 {
		return nil, errors.New("no current trust root")
	}
	return pool, nil
}

func validateAdminPrincipal(p registryPrincipal, roots *x509.CertPool, now time.Time) error {
	cert, err := publicCertificate(p.CertificatePEM)
	if err != nil || cert.IsCA || p.CredentialEpoch < 1 || !source.ValidID(p.PrincipalID, 32) || p.Fingerprint != security.Fingerprint(cert.Raw) || p.NotAfter != cert.NotAfter.Unix() || !knownActions(p.GlobalActions, true) {
		return errors.New("invalid principal binding")
	}
	id, err := security.Identity(cert)
	if err != nil || id != p.PrincipalID {
		return errors.New("principal certificate identity rejected")
	}
	// Revoked public records remain in history even after certificate expiry.
	if !p.Revoked {
		if _, err = cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			return errors.New("principal current trust rejected")
		}
	}
	if p.EvidencePublicKey != nil {
		key, ok := cert.PublicKey.(ed25519.PublicKey)
		if !ok || len(p.EvidencePublicKey) != 32 || !bytes.Equal(key, p.EvidencePublicKey) {
			return errors.New("evidence public key rejected")
		}
	}
	if p.Class == "controller" {
		if !validControllerCharter(p.ControllerCharter, p.GlobalActions, now) {
			return errors.New("controller standing authority rejected")
		}
	} else if !slices.Contains([]string{"agent", "runner", "verifier"}, p.Class) || p.ControllerCharter != nil || len(p.GlobalActions) != 0 {
		return errors.New("principal class rejected")
	}
	return nil
}

func planAdminPrincipal(current securityEnvelope, r adminPrincipalRequest, actor string, raw []byte, now time.Time) (securitySnapshot, error) {
	s := current.Snapshot
	if r.ExpiresUnix <= now.Unix() || r.ExpectedSecurityEpoch != s.Epoch || s.Epoch == math.MaxInt64 {
		return s, errors.New("expired request or stale security epoch")
	}
	roots, err := adminRoots(s.Registry, now)
	if err != nil {
		return s, err
	}
	cert, err := publicCertificate(r.CertificatePEM)
	if err != nil {
		return s, err
	}
	p := registryPrincipal{CertificatePEM: r.CertificatePEM, Class: r.Class, CredentialEpoch: r.ExpectedCredentialEpoch + 1, EvidencePublicKey: r.EvidencePublicKey, Fingerprint: security.Fingerprint(cert.Raw), GlobalActions: r.GlobalActions, NotAfter: cert.NotAfter.Unix(), PrincipalID: r.PrincipalID, Revoked: r.Revoked}
	// A mutation always supplies a current certificate, even for revocation.
	check := p
	check.Revoked = false
	if err = validateAdminPrincipal(check, roots, now); err != nil {
		return s, err
	}
	for _, old := range s.Registry.Principals {
		if old.PrincipalID != p.PrincipalID && old.Fingerprint == p.Fingerprint {
			return s, errors.New("certificate already bound")
		}
	}
	s.Registry, err = replaceAdminPrincipal(s.Registry, p, r.ExpectedCredentialEpoch)
	if err != nil {
		return s, err
	}
	parent, _ := source.Canonical(current)
	s.Previous = sha256Hex(parent)
	s.Epoch++
	s.OperationID = r.RequestID
	s.ControllerID = actor
	s.BodyDigest = principalAdminDigest(actor, raw)
	// Reserve the exact envelope/signature overhead before committing debt.
	// This is a size placeholder, never a signing key or accepted signature.
	b, err := source.Canonical(securityEnvelope{Schema: "codevium.security-witness/v1", Signature: make([]byte, 64), Snapshot: s})
	if err != nil || len(b) > 16<<20 {
		return s, errors.New("planned snapshot bound exceeded")
	}
	return s, nil
}
