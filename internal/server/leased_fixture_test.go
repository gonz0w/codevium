// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
)

const fleetSQL = `CREATE TEMP TABLE fleet AS SELECT i, lpad(to_hex(i),32,'0') AS project,lpad(to_hex(29999+i),32,'0') AS objective FROM generate_series(1,200) i`

// Setup is outside throughput. Use a dedicated fixture connection, never a
// client credential, to provision the same initial repository in each tenant.
func seedLeased(t *testing.T, ctx context.Context, db *pgx.Conn, ca *x509.Certificate, key *ecdsa.PrivateKey, inc, first, second string, total int, lane *workerLane) [agentProcesses]agentConfig {
	t.Helper()
	sql := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, q, args...); err != nil {
			t.Fatal("lease fixture", err)
		}
	}
	var configs [agentProcesses]agentConfig
	h := initialHistory()
	grant := charter{Actions: []string{"checkpoint", "content:write", "heartbeat", "inspect", "project:discover", "publish-revision"}, Budget: 100000, Deadline: time.Now().Unix() + 2200, Paths: []string{"."}}
	agentActions := grant.Actions
	if lane != nil {
		grant.Actions = []string{"checkpoint", "claim", "content:read", "content:write", "heartbeat", "inspect", "project:discover", "publish-evidence", "publish-revision", workerEnqueueAction, workerExecuteAction}
	}
	policy := fixtureJSON(grant)
	policyID := fixtureID("policy", policy)
	cp := fixtureJSON(revisionCheckpoint{Context: []byte("{}"), Grant: grant, Reads: []source.Read{}, Role: "agent", Schema: "codevium.checkpoint/v1"})
	cpID := fixtureID("blob", cp)
	h.blobs[cpID] = cp
	sql(fleetSQL)
	sql(`INSERT INTO codevium.projects SELECT project,project,'codevium.server-source/v1' FROM fleet`)
	sql("INSERT INTO codevium.policies SELECT project,$1,$2 FROM fleet", policyID, policy)
	sql("INSERT INTO codevium.project_authority(project_id,version,policy_epoch,charter_id) SELECT project,1,1,$1 FROM fleet", policyID)
	sql("INSERT INTO codevium.objectives(project_id,id,version,state,charter_id,budget_limit,deadline) SELECT project,objective,1,'running',$1,100000,to_timestamp($2) FROM fleet", policyID, grant.Deadline)
	sql("INSERT INTO codevium.project_queue(project_id,active,active_limit) SELECT project,10,16 FROM fleet")
	batch := &pgx.Batch{}
	charge := len(policy)
	for id, body := range h.blobs {
		batch.Queue("INSERT INTO codevium.blobs SELECT project,$1,$2,$3 FROM fleet", id, body, len(body))
		charge += len(body)
	}
	for id, body := range h.trees {
		batch.Queue("INSERT INTO codevium.trees SELECT project,$1,$2 FROM fleet", id, body)
		batch.Queue(`INSERT INTO codevium.tree_entries SELECT project,$1,path,kind,mode,blob
   FROM fleet CROSS JOIN jsonb_to_recordset($2::jsonb) AS entry(path text,kind text,mode integer,blob text)`, id, string(body))
		charge += len(body)
	}
	for j, body := range h.revisions {
		r := h.entries[len(h.entries)-1-j]
		batch.Queue("INSERT INTO codevium.changes SELECT project,$1,objective,'Seed history' FROM fleet", r.Change)
		batch.Queue("INSERT INTO codevium.revisions SELECT project,$1,$2,$3,$4,$5 FROM fleet", r.Revision, r.Change, r.Tree, r.Parent, body)
		batch.Queue("INSERT INTO codevium.change_heads SELECT project,$1,$2,1 FROM fleet", r.Change, r.Revision)
		charge += len(body)
	}
	if err := db.SendBatch(ctx, batch).Close(); err != nil {
		t.Fatal("seed repository", err)
	}
	sql("INSERT INTO codevium.project_usage(project_id,limit_bytes,used_bytes) SELECT project,536870912,$1 FROM fleet", charge)
	for j := range configs {
		configs[j] = agentConfig{Root: ca.Raw, Endpoints: [2]string{first, second}, Incarnation: inc, Grant: policy, Total: total}
	}
	batch = &pgx.Batch{}
	for i := range loadIdentities {
		actor := turnID(10000 + i)
		_, cert, pem, private := labLeaf(t, ca, key, actor, "", 35*time.Minute)
		cfg := &configs[i%agentProcesses]
		cfg.Clients = append(cfg.Clients, leaseCredential{i, pem, private})
		batch.Queue("INSERT INTO codevium.principals(id,class,cert_sha256,certificate,credential_epoch,revoked,not_after) VALUES($1,'agent',$2,$3,1,false,$4)", actor, security.Fingerprint(cert.Raw), cert.Raw, cert.NotAfter)
		batch.Queue("INSERT INTO codevium.memberships(project_id,principal_id,epoch,revoked,actions) VALUES($1,$2,1,false,$3)", turnID(1+i/10), actor, agentActions)
	}
	if err := db.SendBatch(ctx, batch).Close(); err != nil {
		t.Fatal("seed principals", err)
	}
	if lane != nil {
		if lane.saturation {
			sql("UPDATE codevium.project_queue SET active=0 WHERE project_id IN (SELECT project FROM fleet)")
		}
		lane.setup(t, ctx, db, ca, key, configs[0])
		if lane.saturation {
			return configs
		}
		lane.contend(t, ctx, db, ca, key, cpID)
	}
	// Pre-owned tasks do not consume ready slots or count as measured claims.
	sql(`INSERT INTO codevium.tasks(project_id,id,objective_id,kind,state,owner,owner_epoch,version,lease_until,source_revision,checkpoint_id,attempts)
 SELECT project,lpad(to_hex(20000+n),32,'0'),objective,'agent','owned',lpad(to_hex(10000+n),32,'0'),1,1,
 clock_timestamp()+interval '30 seconds',$1,$2,1 FROM fleet CROSS JOIN LATERAL generate_series((i-1)*10,i*10-1) n`, h.tip, cpID)
	return configs
}

// Offline totals are read only, after all scheduled arrivals and the database
// sampler have drained. The live APIs keep their own five-second deadlines.
func checkLeasedSQL(t *testing.T, ctx context.Context, db pgx.Tx, total int) {
	t.Helper()
	var live, version, repos, charges int
	err := db.QueryRow(ctx, `SELECT count(*),sum(t.version),count(distinct t.project_id),
  count(distinct u.project_id) FILTER (WHERE u.used_bytes>0 AND u.reserved_bytes=0 AND u.used_bytes<=u.limit_bytes)
 FROM codevium.tasks t JOIN fleet f ON t.project_id=f.project
 JOIN codevium.project_usage u ON u.project_id=f.project
 WHERE t.kind='agent' AND t.state='owned' AND t.owner_epoch=1 AND t.lease_until>clock_timestamp() AND t.attempts=1 AND NOT cancelled`).Scan(&live, &version, &repos, &charges)
	if err != nil {
		t.Fatal("live lease audit", err)
	}
	t.Logf("lease census live %d versions %d", live, version)
	var counts [4]int
	var revisions, owners, receipts int
	err = db.QueryRow(ctx, `SELECT sum(receipts),count(*),sum(heartbeat),sum(checkpoint),sum(upload),sum(publish)
 FROM (SELECT principal_id,count(*) receipts,count(*) FILTER(WHERE action='heartbeat') heartbeat,
 count(*) FILTER(WHERE action='checkpoint') checkpoint,count(*) FILTER(WHERE action='content:write') upload,
 count(*) FILTER(WHERE action='publish-revision') publish FROM codevium.requests
 WHERE status=200 AND response IS NOT NULL AND principal_id BETWEEN $1 AND $2 GROUP BY principal_id) per_owner`, turnID(10000), turnID(10000+loadIdentities-1)).Scan(&receipts, &owners, &counts[0], &counts[1], &counts[2], &counts[3])
	if err != nil {
		t.Fatal("receipt audit", err)
	}
	t.Logf("receipt census %d owners %d", receipts, owners)
	if err = db.QueryRow(ctx, "SELECT count(*) FROM codevium.revisions r JOIN codevium.changes c ON c.project_id=r.project_id AND c.id=r.change_id JOIN fleet f ON f.project=r.project_id AND f.objective=c.objective_id").Scan(&revisions); err != nil {
		t.Fatal("revision audit", err)
	}
	seconds := int(leasedOffset(total) / time.Second)
	proposals := (total - 200*seconds) / 12
	t.Logf("SQL live leases %d agents %d projects %d charged %d versions %d receipts %d [heartbeat checkpoint upload publish] %v revisions %d", live, owners, repos, charges, version, receipts, counts, revisions)
	if live != 2000 || owners != 2000 || repos != 200 || charges != 200 || version != 4000+2*proposals || revisions != 20000+proposals ||
		counts != [4]int{200 * seconds, 2000 + 2*proposals, 2 * proposals, proposals} || receipts != 200*seconds+2000+5*proposals {
		t.Error("durable leased workload mismatch")
	}
}
