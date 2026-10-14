// SPDX-License-Identifier: BSD-3-Clause
// Package security owns disposable proof credentials and the independent journal.
package security

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

type Principal struct {
	CertSHA256 string `json:"cert_sha256"`
	Class      string `json:"class"`
	Epoch      int64  `json:"epoch"`
	ID         string `json:"id"`
	NotAfter   int64  `json:"not_after"`
	Revoked    bool   `json:"revoked"`
}
type Charter struct {
	Actions    []string `json:"actions"`
	Contract   string   `json:"contract"`
	Paths      []string `json:"paths"`
	Principals []string `json:"principals"`
	Schema     string   `json:"schema"`
}
type Journal struct {
	AuthorityID string      `json:"authority_id"`
	Charter     Charter     `json:"charter"`
	Generation  int64       `json:"generation"`
	Governed    []string    `json:"governed"`
	LogicalTime int64       `json:"logical_time"`
	PolicyEpoch int64       `json:"policy_epoch"`
	Principals  []Principal `json:"principals"`
	Schema      string      `json:"schema"`
	TrustEpoch  int64       `json:"trust_epoch"`
}
type Credential struct {
	CA           []byte `json:"ca"`
	Certificate  []byte `json:"certificate"`
	Key          []byte `json:"key"`
	PrincipalID  string `json:"principal_id"`
	ServerSHA256 string `json:"server_sha256"`
}

func Fingerprint(der []byte) string { s := sha256.Sum256(der); return hex.EncodeToString(s[:]) }
func Private(path string, dir bool) error {
	i, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if i.IsDir() != dir || i.Mode()&os.ModeSymlink != 0 || !dir && !i.Mode().IsRegular() || i.Mode().Perm()&0077 != 0 {
		return errors.New("unsafe security path")
	}
	stat, ok := i.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return errors.New("foreign security owner")
	}
	return nil
}
func ReadPrivate(path string, limit int64) ([]byte, error) {
	if e := Private(path, false); e != nil {
		return nil, e
	}
	i, e := os.Stat(path)
	if e != nil {
		return nil, e
	}
	if i.Size() > limit {
		return nil, errors.New("security input size limit")
	}
	return os.ReadFile(path)
}
func Atomic(path string, b []byte) error {
	dir := filepath.Dir(path)
	if e := Private(dir, true); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".security-")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	if e = os.Rename(name, path); e != nil {
		return e
	}
	parent, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer parent.Close()
	return parent.Sync()
}
func Save(dir string, j Journal) error {
	b, e := source.Canonical(j)
	if e != nil {
		return e
	}
	if len(b) > source.MaxManifestBytes {
		return errors.New("journal size limit")
	}
	return Atomic(filepath.Join(dir, "current.json"), b)
}
func Load(dir string) (Journal, error) {
	var j Journal
	if e := Private(dir, true); e != nil {
		return j, e
	}
	b, e := ReadPrivate(filepath.Join(dir, "current.json"), source.MaxManifestBytes)
	if e != nil {
		return j, e
	}
	if e = source.DecodeCanonical(b, &j); e != nil {
		return j, e
	}
	if j.Schema != "codevium.security/v1" || !source.ValidID(j.AuthorityID, 32) || j.Generation < 1 || j.LogicalTime < 0 || j.PolicyEpoch < 1 || j.TrustEpoch < 1 || len(j.Principals) < 1 || len(j.Principals) > 16 || j.Governed == nil || !slices.IsSorted(j.Governed) {
		return j, errors.New("invalid journal")
	}
	previous := ""
	fingerprints := map[string]bool{}
	for _, p := range j.Principals {
		if p.ID <= previous || !source.ValidID(p.ID, 32) || !source.ValidID(p.CertSHA256, 64) || p.Epoch < 1 || fingerprints[p.CertSHA256] || !slices.Contains([]string{"controller", "agent", "runner", "verifier"}, p.Class) {
			return j, errors.New("invalid principal registry")
		}
		previous = p.ID
		fingerprints[p.CertSHA256] = true
	}
	if j.Charter.Schema != "codevium.charter/v1" || !source.ValidID(j.Charter.Contract, 64) || len(j.Charter.Paths) == 0 || j.Charter.Actions == nil || j.Charter.Principals == nil {
		return j, errors.New("invalid charter")
	}
	for _, list := range [][]string{j.Charter.Actions, j.Charter.Paths, j.Charter.Principals} {
		if !slices.IsSorted(list) || len(slices.Compact(slices.Clone(list))) != len(list) {
			return j, errors.New("noncanonical grants")
		}
	}
	for _, p := range j.Charter.Paths {
		if p != "." && !source.ValidPath(p) {
			return j, errors.New("invalid path scope")
		}
	}
	return j, nil
}
func (j Journal) Principal(id string) (Principal, bool) {
	for _, p := range j.Principals {
		if p.ID == id {
			return p, true
		}
	}
	return Principal{}, false
}
func Identity(cert *x509.Certificate) (string, error) {
	if cert.IsCA {
		return "", errors.New("client CA identity rejected")
	}
	found := false
	for _, extension := range cert.Extensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			var names []asn1.RawValue
			rest, e := asn1.Unmarshal(extension.Value, &names)
			if e != nil || len(rest) != 0 || len(names) != 1 || names[0].Tag != 6 || names[0].Class != 2 || names[0].IsCompound {
				return "", errors.New("one URI SAN required")
			}
			found = true
		}
	}
	if !found {
		return "", errors.New("missing URI SAN")
	}

	if len(cert.URIs) != 1 || len(cert.DNSNames) != 0 || len(cert.IPAddresses) != 0 || len(cert.EmailAddresses) != 0 {
		return "", errors.New("aliased identity")
	}
	const prefix = "urn:codevium:principal:"
	s := cert.URIs[0].String()
	if len(s) != len(prefix)+32 || s[:len(prefix)] != prefix || !source.ValidID(s[len(prefix):], 32) {
		return "", errors.New("invalid identity")
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		return "", errors.New("invalid client usage")
	}
	return s[len(prefix):], nil
}
func Issue(ca *x509.Certificate, key ed25519.PrivateKey, id string, server bool, now time.Time) ([]byte, []byte, error) {
	public, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return nil, nil, e
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return nil, nil, e
	}
	c := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Codevium disposable proof"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	if server {
		c.DNSNames = []string{"codevium.local"}
		c.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		u, _ := url.Parse("urn:codevium:principal:" + id)
		c.URIs = []*url.URL{u}
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, e := x509.CreateCertificate(rand.Reader, c, ca, public, key)
	if e != nil {
		return nil, nil, e
	}
	pk, e := x509.MarshalPKCS8PrivateKey(private)
	if e != nil {
		return nil, nil, e
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), nil
}
func Setup(dir, authority string, actions []string, now time.Time) (Journal, map[string]string, error) {
	var j Journal
	if _, e := os.Lstat(filepath.Join(dir, "current.json")); !os.IsNotExist(e) {
		return j, nil, errors.New("security already initialized")
	}
	public, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return j, nil, e
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return j, nil, e
	}
	ca := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Codevium disposable CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(2 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, public, key)
	if e != nil {
		return j, nil, e
	}
	ca, e = x509.ParseCertificate(der)
	if e != nil {
		return j, nil, e
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pk, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return j, nil, e
	}
	for name, b := range map[string][]byte{"ca.crt": caPEM, "ca.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})} {
		if e = Atomic(filepath.Join(dir, name), b); e != nil {
			return j, nil, e
		}
	}
	cert, serverKey, e := Issue(ca, key, "", true, now)
	if e != nil {
		return j, nil, e
	}
	for name, b := range map[string][]byte{"server.crt": cert, "server.key": serverKey} {
		if e = Atomic(filepath.Join(dir, name), b); e != nil {
			return j, nil, e
		}
	}
	block, _ := pem.Decode(cert)
	serverSHA := Fingerprint(block.Bytes)
	j = Journal{AuthorityID: authority, Generation: 1, Governed: []string{}, Principals: []Principal{}, Schema: "codevium.security/v1", PolicyEpoch: 1, TrustEpoch: 1}
	paths := map[string]string{}
	principals := []string{}
	for _, label := range []string{"controller", "agent-a", "agent-b", "agent-c", "runner", "verifier"} {
		id, e := source.NewID()
		if e != nil {
			return j, nil, e
		}
		cert, pk, e := Issue(ca, key, id, false, now)
		if e != nil {
			return j, nil, e
		}
		block, _ := pem.Decode(cert)
		leaf, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			return j, nil, e
		}
		class := label
		if len(label) > 6 && label[:6] == "agent-" {
			class = "agent"
		}
		j.Principals = append(j.Principals, Principal{Fingerprint(leaf.Raw), class, 1, id, leaf.NotAfter.Unix(), false})
		principals = append(principals, id)
		body, e := source.Canonical(Credential{caPEM, cert, pk, id, serverSHA})
		if e != nil {
			return j, nil, e
		}
		name := filepath.Join(dir, label+".json")
		if e = Atomic(name, body); e != nil {
			return j, nil, e
		}
		paths[label] = name
		if class == "verifier" {
			_, private, e := ed25519.GenerateKey(rand.Reader)
			if e != nil {
				return j, nil, e
			}
			key, e := x509.MarshalPKCS8PrivateKey(private)
			if e != nil {
				return j, nil, e
			}
			if e = Atomic(filepath.Join(dir, "evidence.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})); e != nil {
				return j, nil, e
			}
		}
	}
	slices.SortFunc(j.Principals, func(a, b Principal) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	slices.Sort(principals)
	actions = slices.Clone(actions)
	slices.Sort(actions)
	contract := []byte(`{"requirements":["CV-001","CV-004","CV-007","CV-011","CV-013"],"schema":"codevium.work-contract/v1"}`)
	if e = Atomic(filepath.Join(dir, "contract.json"), contract); e != nil {
		return j, nil, e
	}
	j.Charter = Charter{actions, source.ID("policy", contract), []string{"."}, principals, "codevium.charter/v1"}
	charterID, e := source.ObjectID("policy", j.Charter)
	if e != nil {
		return j, nil, e
	}
	j.Governed = []string{j.Charter.Contract, charterID}
	slices.Sort(j.Governed)
	if e = Save(dir, j); e != nil {
		return j, nil, e
	}
	return j, paths, nil
}
func LoadCredential(path string) (Credential, error) {
	var c Credential
	b, e := ReadPrivate(path, 65536)
	if e != nil {
		return c, e
	}
	if e = source.DecodeCanonical(b, &c); e != nil {
		return c, e
	}
	return c, nil
}
func (c Credential) TLS(now func() time.Time) (*tls.Config, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(c.CA) {
		return nil, errors.New("invalid pinned CA")
	}
	cert, e := tls.X509KeyPair(c.Certificate, c.Key)
	if e != nil {
		return nil, e
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{cert}, ServerName: "codevium.local", NextProtos: []string{"http/1.1"}, Time: now, VerifyConnection: func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 || Fingerprint(state.PeerCertificates[0].Raw) != c.ServerSHA256 {
			return errors.New("server pin mismatch")
		}
		return nil
	}}, nil
}

// Marshal is used only for secret-free current journal comparisons.
func Equal(a, b Journal) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
