// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Give each issuer trial a private client trust path. The server and
// PostgreSQL keep their original, long-lived TLS credentials.
func issuerExpiryChain(t *testing.T, peer, role string) (tls.Certificate, *x509.Certificate, *x509.Certificate, time.Time) {
	t.Helper()
	now := time.Now()
	rootUntil, intermediateUntil := now.Add(time.Hour), now.Add(time.Hour)
	switch role {
	case "intermediate":
		intermediateUntil = now.Add(3 * time.Second)
	case "root":
		rootUntil = now.Add(3 * time.Second)
	default:
		t.Fatal("unknown issuer", role)
	}
	root, rootKey := issueTestCA(t, "client root", rootUntil, nil, nil)
	issuer, key := issueTestCA(t, "client intermediate", intermediateUntil, root, rootKey)
	pair, client, _, _ := leaf(t, issuer, key, peer, "")
	pair.Certificate = append(pair.Certificate, issuer.Raw)
	target, other := issuer, root
	if role == "root" {
		target, other = root, issuer
	}
	// Neither the leaf nor the other issuer may expire during the probe.
	margin := target.NotAfter.Add(time.Minute)
	if !other.NotAfter.After(margin) || !client.NotAfter.After(margin) {
		t.Fatal("overlapping certificate deadlines")
	}
	return pair, client, root, target.NotAfter
}

func TestIssuerExpiryChain(t *testing.T) {
	for _, role := range []string{"intermediate", "root"} {
		t.Run(role, func(t *testing.T) {
			pair, client, root, expiry := issuerExpiryChain(t, strings.Repeat("2", 32), role)
			if len(pair.Certificate) != 2 || !slices.Equal(pair.Certificate[0], client.Raw) {
				t.Fatal("expected the client leaf and one intermediate")
			}
			issuer, err := x509.ParseCertificate(pair.Certificate[1])
			if err != nil {
				t.Fatal(err)
			}
			target, other := issuer, root
			if role == "root" {
				target, other = root, issuer
			}
			after := expiry.Add(time.Minute)
			if !expiry.Equal(target.NotAfter) || !other.NotAfter.After(after) || !client.NotAfter.After(after) {
				t.Fatal("trial must isolate exactly one issuer deadline")
			}
			opts := x509.VerifyOptions{
				Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(),
				CurrentTime: expiry.Add(-time.Second),
				KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}
			opts.Roots.AddCert(root)
			opts.Intermediates.AddCert(issuer)
			if _, err := client.Verify(opts); err != nil {
				t.Fatal(err)
			}
			opts.CurrentTime = after
			if _, err := client.Verify(opts); err == nil {
				t.Fatal("expired issuer accepted")
			}
		})
	}
}

// A deliberately wrong digest distinguishes authentication failure from
// reaching body verification or a later authority check during publication.
func clientChainExpiry(t *testing.T, ctx context.Context, db *pgx.Conn, base *http.Client, endpoints [2]string, project, peer, inc, role string, expiry time.Time) {
	t.Helper()
	if endpoints[0] == endpoints[1] {
		t.Fatal("expected distinct API endpoints")
	}
	before := replayState(t, ctx, db)
	var clients [2]*http.Client
	probe := func(i int) uploadResult {
		return sendUpload(clients[i], endpoints[i], project, oracleBlobID([]byte("other")), strings.Repeat("b4", 16), inc, expiry.Unix()+30, []byte("probe"))
	}
	for i := range endpoints {
		clients[i] = singleConnection(t, base)
		if !exactUploadFault(probe(i), http.StatusBadRequest, "body-mismatch") {
			t.Fatalf("API %d did not reach digest verification", i)
		}
	}

	// Use the selected certificate deadline, never a later second.
	now := databaseClock(t, ctx, db)
	if pause := expiry.Sub(now) - 500*time.Millisecond; pause > 0 {
		time.Sleep(pause)
	}
	if deadline, _ := lockExpiryWindow(databaseClock(t, ctx, db)); deadline != expiry.Unix() {
		t.Fatal(role, "deadline outside lock window")
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	defer group.Wait()
	defer rollback(tx)
	tag, err := tx.Exec(ctx, "SELECT 1 FROM codevium.memberships WHERE project_id=$1 AND principal_id=$2 AND NOT revoked FOR UPDATE", project, peer)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("expected one live membership", err)
	}
	var replies [2]uploadResult
	for i := range endpoints {
		group.Go(func() { replies[i] = probe(i) })
	}
	waiting := waitForMembershipUploads(t, ctx, tx, len(endpoints))
	holdAcrossDeadline(t, ctx, tx, waiting[0], expiry.Unix())
	if !slices.Equal(waiting, waitForMembershipUploads(t, ctx, tx, len(endpoints))) {
		t.Fatal("membership waiters changed across client expiry")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	group.Wait()
	for i, reply := range replies {
		if !exactUploadFault(reply, http.StatusUnauthorized, "identity-rejected") {
			t.Fatalf("API %d returned %d after client expiry: %v", i, reply.status, reply.err)
		}
	}
	if len(before) != 34 || !maps.Equal(before, replayState(t, ctx, db)) {
		t.Fatal("application state changed during client expiry")
	}
	t.Logf("client %s expiry during authentication: warm connections %d, body-mismatch 400 controls %d, same membership waiters across DB deadline %d, identity-rejected 401 replies %d, matched tables %d", role, len(clients), len(endpoints), len(waiting), len(replies), len(before))
}
