// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/jackc/pgx/v5"
)

// Arrival index 8 selects the existing receipt-read route.
const receiptReadIndex = 8

// Scheduled fresh writes target project A. Block a distinct project B PUT
// on the original API and keep its commit impossible through process death.
func qualifyAPILoss(t *testing.T, ctx context.Context, db *pgx.Conn, p clientLossIntent, actor string, process *exec.Cmd, startAPI func(int) (string, *exec.Cmd), client *http.Client, targets []contentTarget) (time.Time, time.Time, string) {
	t.Helper()
	p.Request, p.Expires = turnID(1800004), time.Now().Unix()+40
	p.Body = bytes.Repeat([]byte{0x39}, 8192)
	before := p.usage(t, ctx, db)
	original := p.connect(t, p.Endpoint)
	defer original.Close()
	hold := p.lockQuota(t, ctx, db)
	defer rollback(hold)
	pending := make(chan error, 1)
	uploadCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	go func() {
		_, err := original.PutBlob(uploadCtx, p.Project, p.Request, p.Incarnation, p.Expires, p.Body)
		pending <- err
	}()
	xid := blockedUploadXID(t, ctx, hold)
	killed := time.Now()
	if err := killContractAPI(process); err != nil {
		t.Fatal(err)
	}
	if process.Wait() == nil || process.ProcessState == nil || process.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("original API did not die by SIGKILL")
	}
	var unresolved *serverclient.UploadUnresolved
	if err := <-pending; !errors.As(err, &unresolved) || unresolved.RequestID != p.Request || uploadCtx.Err() != nil {
		t.Fatal("lost API did not leave original PUT unresolved", err)
	}
	confirmUploadRollback(t, ctx, hold, xid, p, actor, oracleBlobID(p.Body), before)
	replacement, _ := startAPI(3)
	c := p.connect(t, replacement)
	defer c.Close()
	p.verifyRecovery(t, ctx, db, c, actor, before, true)
	for _, target := range targets {
		if target.request(client, replacement, receiptReadIndex) != "receipt" {
			t.Fatal("replacement lost acknowledged seed")
		}
	}
	recovered := time.Now()
	if recovered.Sub(killed) > 30*time.Second {
		t.Fatal("API recovery exceeded 30 seconds")
	}
	t.Logf("API killed at quota wait: unresolved PUT, zero effects, replacement committed once and verified both seeds in %d us", recovered.Sub(killed).Microseconds())
	return killed, recovered, replacement
}

// After drain both live APIs must reproduce each original PUT reply,
// including those returned by the process that was killed.
func verifyScheduledWrites(t *testing.T, client *http.Client, first, second, replacement string, target contentTarget) {
	t.Helper()
	var origins strings.Builder
	for n, ack := range target.acknowledgments {
		switch ack.address {
		case first:
			origins.WriteByte('S')
		case second:
			origins.WriteByte('K')
		case replacement:
			origins.WriteByte('R')
		default:
			t.Fatalf("missing write origin for operation %d", 500*n)
		}
		target.key, target.response = turnID(100000+500*n), ack.body
		for _, endpoint := range []string{first, replacement} {
			if len(ack.body) == 0 || target.request(client, endpoint, receiptReadIndex) != "receipt" {
				t.Fatalf("peer receipt mismatch for operation %d", 500*n)
			}
		}
	}
	trace := origins.String()
	if !strings.Contains(trace, "K") || !strings.Contains(trace, "R") || !strings.Contains(trace, "S") {
		t.Fatal("missing acknowledged write route", trace)
	}
	t.Logf("survivor and replacement verified %d scheduled write acknowledgments, origins by key: %s", len(target.acknowledgments), trace)
}
