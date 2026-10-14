// SPDX-License-Identifier: BSD-3-Clause
package security

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

func TestPrivateJournalAndDisposableCredentialBindings(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	authority, _ := source.NewID()
	j, paths, e := Setup(dir, authority, []string{"discover", "inspect"}, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	current, e := Load(dir)
	if e != nil || !Equal(j, current) {
		t.Fatal("journal round trip", e)
	}
	for label, path := range paths {
		credential, e := LoadCredential(path)
		if e != nil {
			t.Fatal(label, e)
		}
		pair, e := tls.X509KeyPair(credential.Certificate, credential.Key)
		if e != nil {
			t.Fatal(e)
		}
		fingerprint := Fingerprint(pair.Certificate[0])
		p, ok := j.Principal(credential.PrincipalID)
		if !ok || fingerprint != p.CertSHA256 {
			t.Fatal("credential/registry mismatch")
		}
		block, _ := pem.Decode(credential.Certificate)
		if block == nil {
			t.Fatal("certificate missing")
		}
	}
	if _, _, e = Setup(dir, authority, nil, time.Now()); e == nil {
		t.Fatal("existing current security replaced")
	}
	for _, path := range paths {
		if e = os.Chmod(path, 0644); e != nil {
			t.Fatal(e)
		}
		if _, e = LoadCredential(path); e == nil {
			t.Fatal("permissive credential accepted")
		}
		break
	}
	link := filepath.Join(t.TempDir(), "alias")
	if e = os.Symlink(dir, link); e != nil {
		t.Fatal(e)
	}
	if _, e = Load(link); e == nil {
		t.Fatal("symlink security root")
	}
}

func TestIgnoredSANAliasCannotBecomePrincipalIdentity(t *testing.T) {
	id, _ := source.NewID()
	uri, _ := url.Parse("urn:codevium:principal:" + id)
	names := []asn1.RawValue{{Class: 2, Tag: 6, Bytes: []byte(uri.String())}}
	encoded, e := asn1.Marshal(names)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{URIs: []*url.URL{uri}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, Extensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: encoded}}}
	if actual, e := Identity(cert); e != nil || actual != id {
		t.Fatal("one URI SAN denied", e)
	}
	names = append(names, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: []byte{0x30, 0}})
	encoded, e = asn1.Marshal(names)
	if e != nil {
		t.Fatal(e)
	}
	cert.Extensions[0].Value = encoded
	if _, e = Identity(cert); e == nil {
		t.Fatal("ignored SAN alias admitted")
	}
}
