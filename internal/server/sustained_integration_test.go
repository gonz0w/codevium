// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"math/rand/v2"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
)

func TestPostgresLoadPreflightAPI(t *testing.T) { runPostgresContract(t, loadPreflight) }
func TestPostgresSustainedAPI(t *testing.T)     { runPostgresContract(t, sustainedLoad) }

const (
	loadIdentities    = 2000
	cycleArrivals     = 165000 // 270 s at 500/s and 30 s at 1,000/s
	sustainedArrivals = 6 * cycleArrivals
)

type loadIdentity struct {
	client  *http.Client
	address string
	target  contentTarget
}

func TestSustainedArrivalBudget(t *testing.T) {
	for i := range sustainedArrivals {
		step := 2 * time.Millisecond
		if j := i % cycleArrivals; j >= 15000 && j < 45000 {
			step = time.Millisecond
		}
		if scheduledOffset(i+1)-scheduledOffset(i) != step {
			t.Fatal("pacing", i)
		}
	}
	if scheduledOffset(sustainedArrivals) != 1800*time.Second || sustainedArrivals != 990000 {
		t.Fatal("duration or request count")
	}
}

// Use the production content and receipt routes only. Clients are independently
// credentialed, with a fixed shuffle of phases and one outstanding request each.
// No worker execution, agent leases or validation/delivery rates are implied.
func runContentWindow(t *testing.T, ctx context.Context, db *pgx.Conn, ca *x509.Certificate, key *ecdsa.PrivateKey, makeClient func(tls.Certificate) *http.Client, first, second, inc string, total int) loadIdentity {
	t.Helper()
	grant := charter{Actions: []string{"content:read", "content:write"}, Budget: 100, Deadline: time.Now().Unix() + 2200, Paths: []string{"."}}
	policy, _ := source.Canonical(grant)
	policyID := source.ID("policy", policy)
	clients := make([]loadIdentity, loadIdentities)
	phases := rand.New(rand.NewPCG(51, 17)).Perm(loadIdentities)
	batch := &pgx.Batch{}
	for i, phase := range phases {
		project := turnID(1 + i/10)
		if i%10 == 0 {
			batch.Queue("INSERT INTO codevium.projects VALUES($1,$1,$2)", project, source.ServerSourceProfile)
			batch.Queue("INSERT INTO codevium.policies VALUES($1,$2,$3)", project, policyID, policy)
			batch.Queue("INSERT INTO codevium.project_authority(project_id,version,policy_epoch,charter_id) VALUES($1,1,1,$2)", project, policyID)
			batch.Queue("INSERT INTO codevium.project_usage(project_id,limit_bytes,used_bytes) VALUES($1,536870912,0)", project)
		}
		actor := turnID(i + 10000)
		pair, cert, _, _ := labLeaf(t, ca, key, actor, "", 35*time.Minute)
		batch.Queue("INSERT INTO codevium.principals(id,class,cert_sha256,certificate,credential_epoch,revoked,not_after) VALUES($1,'agent',$2,$3,1,false,$4)", actor, security.Fingerprint(cert.Raw), cert.Raw, cert.NotAfter)
		batch.Queue("INSERT INTO codevium.memberships(project_id,principal_id,epoch,revoked,actions) VALUES($1,$2,1,false,$3)", project, actor, grant.Actions)
		body := bytes.Repeat([]byte{byte(i / 10)}, 8192)
		clients[phase] = loadIdentity{client: makeClient(pair), address: []string{first, second}[i%2], target: contentTarget{project: project, inc: inc, id: oracleBlobID(body), body: body, key: turnID(i + 20000)}}
	}
	if err := db.SendBatch(ctx, batch).Close(); err != nil {
		t.Fatal("credential setup", err)
	}
	// Seed one replayable receipt per identity over mTLS outside the measured window.
	var group sync.WaitGroup
	for lane := range 12 {
		group.Go(func() {
			for j := lane; j < len(clients); j += 12 {
				c := &clients[j]
				x := &c.target
				x.expiry = time.Now().Unix() + 45
				r := sendUpload(c.client, c.address, x.project, x.id, x.key, inc, x.expiry, x.body)
				if r.err != nil || r.status != 200 || r.replayed != "false" || r.incarnation != inc {
					t.Errorf("load setup client %d: %d", j, r.status)
					return
				}
				x.response = r.body
			}
		})
	}
	group.Wait()
	if t.Failed() {
		t.FailNow()
	}
	if total == arrivalCount {
		readWave(t, ctx, db, clients, first, false)
	}
	probes := make([]sendProbe, loadIdentities)
	for lane, c := range clients {
		probes[lane].base = c.client.Transport
		c.client.Transport = serverclient.BoundDispatch(&probes[lane])
	}
	if total == arrivalCount {
		readWave(t, ctx, db, clients, first, true)
	}
	results := make([]arrivalResult, total)
	waits := make([]time.Duration, total)
	samples := make([]databaseSample, scheduledOffset(total)/(30*time.Second))
	done := make(chan struct{})
	var observer sync.WaitGroup
	start := time.Now()
	observer.Go(func() { observeLoad(t, ctx, db, start, samples, done) })
	for lane, c := range clients {
		group.Go(func() {
			for i := lane; i < total; i += loadIdentities {
				if ctx.Err() != nil {
					return
				}
				at := start.Add(scheduledOffset(i))
				time.Sleep(time.Until(at))
				ready := time.Now()
				probes[lane].sent = time.Time{}
				// Rotate the write marker between clients instead of selecting the
				// same four principals on every pass through the arrival schedule.
				outcome := c.target.request(c.client, c.address, i+i/loadIdentities)
				results[i] = arrivalResult{time.Since(at), ready.Sub(at), outcome}
				if sent := probes[lane].sent; !sent.IsZero() {
					waits[i] = sent.Sub(ready)
				} else {
					t.Error("scheduled request did not reach transport", i)
				}
			}
		})
	}
	group.Wait()
	close(done)
	observer.Wait()
	for i, window := 0, 0; i < total; window++ {
		n := 15000
		if i%cycleArrivals == 15000 {
			n = 30000
		}
		checkWindow(t, results[i:i+n], i)
		logLoad(t, i, results[i:i+n], waits[i:i+n], samples[window])
		i += n
	}
	writes := 0
	for _, r := range results {
		if r.outcome == "write" {
			writes++
		}
	}
	var receipts, actors, projects, charged int
	err := db.QueryRow(ctx, `SELECT count(*), count(DISTINCT principal_id),count(DISTINCT project_id),
   (SELECT count(*) FROM codevium.project_usage WHERE used_bytes=8192 AND reserved_bytes=0)
   FROM codevium.requests WHERE status=200 AND action='content:write'`).Scan(&receipts, &actors, &projects, &charged)
	if err != nil || actors != 2000 || projects != 200 || charged != 200 || receipts != loadIdentities+writes {
		t.Fatal("unexpected durable HTTP counts", err, actors, projects, charged, receipts, writes)
	}
	t.Logf("durable receipts %d including %d measured new writes, charged projects %d", receipts, writes, charged)
	if !t.Failed() {
		t.Logf("verified %d scheduled HTTP outcomes, %d identities, %d projects, %d receipts in %s", total, actors, projects, receipts, time.Since(start))
	}
	return clients[0]
}

func recheckLoadReceipt(t *testing.T, c loadIdentity, address string) {
	t.Helper()
	if got := c.target.request(c.client, address, 8); got != "receipt" {
		t.Fatalf("replacement receipt: %s", got)
	}
}
