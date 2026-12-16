// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
)

// In a separate fault phase, publish 16 distinct changes to the same two
// files via the ordinary API. Publication is immutable. Conflict belongs to
// composition, not publication. No retry or extra call enters the steady mix.
func (l *workerLane) contend(t *testing.T, ctx context.Context, db *pgx.Conn, ca *x509.Certificate, key *ecdsa.PrivateKey, cpID string) {
	t.Helper()
	p, obj := turnID(1), turnID(65000)
	h := loadHistory()
	exec := func(query string, args ...any) {
		if _, e := db.Exec(ctx, query, args...); e != nil {
			t.Fatal(e)
		}
	}
	exec(`INSERT INTO codevium.objectives(project_id,id,version,state,charter_id,budget_limit,deadline)
 VALUES($1,$2,1,'running',$3,100000,clock_timestamp()+interval '1 minute')`, p, obj, l.policy)
	var agents [16]leaseAgent
	for i := range agents {
		actor := turnID(62000 + i)
		_, cert, pem, priv := labLeaf(t, ca, key, actor, "", 5*time.Minute)
		client, e := (laneConfig{Root: ca.Raw, Cert: pem, Key: priv}).client()
		if e != nil {
			t.Fatal(e)
		}
		defer client.CloseIdleConnections()
		exec(`INSERT INTO codevium.principals(id,class,cert_sha256,certificate,credential_epoch,revoked,not_after)
 VALUES($1,'agent',$2,$3,1,false,$4)`, actor, security.Fingerprint(cert.Raw), cert.Raw, cert.NotAfter)
		exec("INSERT INTO codevium.memberships(project_id,principal_id,epoch,revoked,actions) VALUES($1,$2,1,false,$3)", p, actor, []string{"content:write", "publish-revision"})
		agents[i] = leaseAgent{client: client, endpoint: l.config.Endpoints[i%2], inc: l.config.Incarnation, actor: actor, project: p, objective: obj, task: turnID(63000 + i), baseline: &h, version: 1, cycle: -1}
	}
	// The regular leases are installed only after this setup phase ends.
	exec("UPDATE codevium.project_queue SET active=16 WHERE project_id=$1", p)
	for i, a := range agents {
		exec(`INSERT INTO codevium.tasks(project_id,id,objective_id,kind,state,owner,owner_epoch,version,lease_until,source_revision,checkpoint_id,attempts)
 VALUES($1,$2,$3,'agent','owned',$4,1,1,clock_timestamp()+interval '30 seconds',$5,$6,1)`, p, a.task, obj, a.actor, h.tip, cpID)
		for j := range 2 {
			if code := agents[i].call(scheduledCall{1200000 + i*3 + j, opUpload, 200000 + i}); code != 200 {
				t.Fatal("contended upload", i, code)
			}
		}
	}
	gate := make(chan struct{})
	var group sync.WaitGroup
	var codes [16]int
	var elapsed [16]time.Duration
	for i := range agents {
		group.Go(func() {
			<-gate
			start := time.Now()
			codes[i] = agents[i].call(scheduledCall{1200000 + i*3 + 2, opPublish, 200000 + i})
			elapsed[i] = time.Since(start)
		})
	}
	close(gate)
	group.Wait()
	t.Log("16 same-base owners HTTP", codes, "latencies", elapsed)
	for i, code := range codes {
		if code != 200 {
			t.Fatal("contended publication", i, code)
		}
	}
	var members []source.CompositionMember
	for i := range agents {
		var id string
		var revision, tree []byte
		e := db.QueryRow(ctx, `SELECT r.id,r.body,t.body FROM codevium.revisions r JOIN codevium.trees t ON t.project_id=r.project_id AND t.id=r.tree_id
 WHERE r.project_id=$1 AND r.change_id=$2 AND r.parent_id=$3`, p, turnID(2200002+i*3), h.tip).Scan(&id, &revision, &tree)
		m := source.CompositionMember{ID: id}
		if e != nil || source.DecodeCanonical(revision, &m.Revision) != nil || source.DecodeCanonical(tree, &m.Tree) != nil || fixtureID("revision", revision) != id || fixtureID("tree", tree) != m.Revision.TreeID {
			t.Fatal("contended revision", i, e)
		}
		for _, other := range members {
			_, _, e = source.ComposeSameBase(obj, h.tip, h.tree, []source.CompositionMember{m, other})
			if !errors.Is(e, source.ErrOverlappingWrites) {
				t.Fatal("missed overlapping writes", id, other.ID, e)
			}
		}
		members = append(members, m)
		t.Logf("contender %d base %s revision %s tree %s", i, h.tip, id, m.Revision.TreeID)
	}
	var receipts int
	if e := db.QueryRow(ctx, "SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND principal_id BETWEEN $2 AND $3 AND status=200", p, turnID(62000), turnID(62015)).Scan(&receipts); e != nil || receipts != 48 {
		t.Fatal("contender receipts", receipts, e)
	}
	exec("UPDATE codevium.tasks SET state='cancelled',cancelled=true WHERE project_id=$1 AND objective_id=$2", p, obj)
	exec("UPDATE codevium.objectives SET state='blocked',block_reason='overlapping writes' WHERE project_id=$1 AND id=$2 AND accepted_id IS NULL", p, obj)
	exec("UPDATE codevium.project_queue SET active=10 WHERE project_id=$1", p)
	t.Log("16 distinct same-base publications, 120 overlapping pairs rejected, 48 durable receipts")
}
