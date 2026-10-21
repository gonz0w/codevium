// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// Ephemeral in-memory test certificates only; no real credential, file, socket
// or database. The scripted clock proves source behavior, not native SQL waits.
func freshnessChain(t *testing.T, now time.Time, leafUntil, intermediateUntil, rootUntil time.Time) (*x509.Certificate, *x509.CertPool, *x509.CertPool) {
	t.Helper()
	makeKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	rootKey, intermediateKey, leafKey := makeKey(), makeKey(), makeKey()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "disposable freshness root"}, NotBefore: now.Add(-time.Hour), NotAfter: rootUntil, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	intermediate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "disposable freshness intermediate"}, NotBefore: now.Add(-time.Hour), NotAfter: intermediateUntil, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "disposable freshness client"}, NotBefore: now.Add(-time.Hour), NotAfter: leafUntil, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	issue := func(template, parent *x509.Certificate, key, signer *ecdsa.PrivateKey) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	root = issue(root, root, rootKey, rootKey)
	intermediate = issue(intermediate, root, intermediateKey, rootKey)
	leaf = issue(leaf, intermediate, leafKey, intermediateKey)
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	intermediates.AddCert(intermediate)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal("fixture was not valid at initial authentication time", err)
	}
	return leaf, roots, intermediates
}

func TestAuthenticationRefreshRejectsExpiryAcrossAuthorizationWaits(t *testing.T) {
	f := publicationInput()
	deadline := f.now.Add(10 * time.Second)
	for _, which := range []string{"valid", "leaf-before", "leaf-at", "leaf-after", "intermediate-after", "root-after", "charter-before", "charter-at", "charter-after", "clock-error", "discovery"} {
		t.Run(which, func(t *testing.T) {
			leafUntil, intermediateUntil, rootUntil := deadline.Add(time.Hour), deadline.Add(time.Hour), deadline.Add(time.Hour)
			fresh := deadline
			category := ""
			scoped := true
			state := f.state
			state.grant.Deadline = deadline.Add(time.Hour).Unix()
			switch which {
			case "leaf-before":
				leafUntil, fresh = deadline, deadline.Add(-time.Nanosecond)
			case "leaf-at", "leaf-after":
				leafUntil, category = deadline, "identity-rejected"
				if which == "leaf-after" {
					fresh = deadline.Add(time.Nanosecond)
				}
			case "intermediate-after":
				intermediateUntil, fresh, category = deadline, deadline.Add(time.Nanosecond), "identity-rejected"
			case "root-after":
				rootUntil, fresh, category = deadline, deadline.Add(time.Nanosecond), "identity-rejected"
			case "charter-before", "charter-at", "charter-after":
				state.grant.Deadline = deadline.Unix()
				category = "scope-rejected"
				if which == "charter-before" {
					fresh, category = deadline.Add(-time.Nanosecond), ""
				} else if which == "charter-after" {
					fresh = deadline.Add(time.Nanosecond)
				}
			case "clock-error":
				category = "unavailable"
			case "discovery":
				scoped = false
				state.grant = charter{} // No project charter on project discovery.
			}
			leaf, roots, intermediates := freshnessChain(t, f.now, leafUntil, intermediateUntil, rootUntil)
			clock := revisionSQL{kind: "row", fragment: "SELECT clock_timestamp()", values: []any{fresh}}
			if which == "clock-error" {
				clock.err = context.DeadlineExceeded
			}
			tx := f.tx(t, []revisionSQL{clock})
			err := refreshAuthentication(context.Background(), tx, &state, leaf, roots, intermediates, scoped)
			if category == "" {
				if err != nil || !state.now.Equal(fresh) {
					t.Fatal("valid authentication did not retain fresh DB time", err)
				}
			} else {
				revisionFault(t, err, category)
				if !state.now.Equal(f.now) {
					t.Fatal("failed refresh changed authenticated session")
				}
			}
			if tx.commits != 0 || tx.rollbacks != 0 {
				t.Fatal("refresh finalized its caller's transaction")
			}
			tx.done()
		})
	}
}
