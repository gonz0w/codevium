// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type leaseCredential struct {
	Index     int
	Cert, Key []byte
}
type agentConfig struct {
	Root        []byte
	Clients     []leaseCredential
	Endpoints   [2]string
	Incarnation string
	Grant       []byte
	Total       int
}
type leaseAgent struct {
	client                                         *http.Client
	endpoint, inc, actor, project, objective, task string
	version                                        int64
	ownerLease                                     int64
	checkpointID                                   string
	grant                                          charter
	baseline                                       *leaseHistory
	original                                       wire.Command
	receipt                                        []byte
	files                                          [2]string
	cycle                                          int
}
type agentObservation struct {
	Index         int
	Code          int
	Duration, Lag time.Duration
}
type agentReport struct {
	PID          int
	Peak         int64
	Observations []agentObservation
}

func (a *leaseAgent) expect(request *http.Request, limit int64, replayed bool) ([]byte, int) {
	resp, err := a.client.Do(request)
	if err != nil {
		return nil, 0
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if resp.StatusCode != 200 {
		return nil, resp.StatusCode
	}
	if err != nil || int64(len(raw)) > limit || resp.Header.Get("Codevium-Incarnation") != a.inc || (request.Method != "GET" && resp.Header.Get("Codevium-Replayed") != strconv.FormatBool(replayed)) {
		return nil, -1
	}
	return raw, 200
}
func (a *leaseAgent) call(item scheduledCall) int {
	id := turnID(1000000 + item.index)
	project := a.endpoint + "/v1/projects/" + a.project
	now := time.Now().Unix()
	limit := int64(2048)
	c := wire.Command{Action: "inspect", Schema: "codevium.commands/v1", ObjectiveID: &a.objective, RequestID: id, Incarnation: &a.inc, ExpiresUnix: now + 45}
	var expected any
	switch item.kind {
	case opDiscover:
		req, _ := http.NewRequest("GET", a.endpoint+"/v1/projects?limit=1", nil)
		raw, code := a.expect(req, limit, false)
		if code != 200 {
			return code
		}
		if !bytes.Equal(raw, fixtureJSON(projectPage{Schema: "codevium.projects/v1", Projects: []projectEntry{{a.project, a.project, source.ServerSourceProfile}}})) {
			return -2
		}
		return 200
	case opRenew:
		limit = 1024
		c.Action = "heartbeat"
		c.Payload = []byte("{}")
		c.TaskID = &a.task
		c.WorkerEpoch = 1
		c.ObjectiveID = nil
	case opReplay:
		c = a.original
	case opCheckpoint:
		c.Action = "checkpoint"
		c.TaskID = &a.task
		c.ExpectedVersion = a.version
		c.WorkerEpoch = 1
		c.BaseRevision = &a.baseline.tip
		payload := fixtureJSON(id + strings.Repeat("p", 8190-len(id)))
		c.Payload = fixtureJSON(summaryCheckpoint{Context: payload, Summary: true})
		cp := revisionCheckpoint{Context: payload, Grant: a.grant, Reads: []source.Read{}, Role: "agent", Schema: "codevium.checkpoint/v1"}
		cpID := fixtureID("blob", fixtureJSON(cp))
		expected = taskSummary{cpID, a.ownerLease, &a.actor, 1, "owned", a.task, a.version + 1}
	case opInspect:
		c.Payload = fixtureJSON(workflowInspectPayload{ID: &a.task, Kind: "task-summary"})
		expected = taskSummary{a.checkpointID, a.ownerLease, &a.actor, 1, "owned", a.task, a.version}
	case opHistory:
		limit = 16384
		c.Payload = fixtureJSON(workflowInspectPayload{ID: &a.baseline.tip, Kind: "history"})
		expected = a.baseline.entries[:8]
	case opStatus:
		c.Payload = fixtureJSON(workflowInspectPayload{ID: &a.objective, Kind: "delivery-status"})
		expected = deliveryStatus{}
	case opUpload:
		which := 0
		if a.cycle == item.cycle {
			which = 1
		} else {
			a.cycle = item.cycle
			a.files = [2]string{}
		}
		body := fixtureFile(a.baseline.tree[120+which].Path, 1000000+item.cycle*2+which)
		digest := fixtureID("blob", body)
		r := sendUpload(a.client, a.endpoint, a.project, digest, id, a.inc, now+45, body)
		if r.err != nil {
			return 0
		}
		if r.status != 200 {
			return r.status
		}
		var response wire.Response
		var data struct {
			ID     string `json:"id"`
			Length int    `json:"byte_length"`
		}
		if r.incarnation != a.inc || r.replayed != "false" || len(r.body) > 2048 || source.DecodeCanonical(r.body, &response) != nil || response.RequestID != id || response.Incarnation != a.inc || response.Category != "ok" || json.Unmarshal(response.Data, &data) != nil || data.ID != digest || data.Length != 8192 {
			return -3
		}
		a.files[which] = digest
		return 200
	case opPublish:
		tree := slices.Clone(a.baseline.tree)
		for j := range a.files {
			tree[120+j].Blob = &a.files[j]
		}
		manifest := fixtureJSON(tree)
		treeID := fixtureID("tree", manifest)
		deps, err := source.NewDependencies(a.baseline.tree, tree, nil, nil)
		if err != nil || len(deps.Writes) != 2 {
			return -4
		}
		c.Action = "publish-revision"
		c.BaseRevision = &a.baseline.tip
		c.TaskID = &a.task
		c.WorkerEpoch = 1
		c.ExpectedVersion = a.version
		c.Payload = fixtureJSON(inlineRevision{id, fixtureJSON(deps), "Update two values", manifest, &a.baseline.tip, treeID})
		revision := fixtureJSON(source.Revision{ChangeID: id, Dependencies: deps, ParentID: &a.baseline.tip, TreeID: treeID})
		expected = publishedRevision{id, fixtureID("revision", revision), treeID}
	}
	req, _ := http.NewRequest("POST", project+"/commands", bytes.NewReader(fixtureJSON(c)))
	req.Header.Set("Content-Type", "application/json")
	body, code := a.expect(req, limit, item.kind == opReplay)
	if code != 200 {
		return code
	}
	if item.kind == opReplay {
		if !bytes.Equal(body, a.receipt) {
			return -5
		}
		return 200
	}
	var r wire.Response
	if source.DecodeCanonical(body, &r) != nil || r.Schema != "codevium.responses/v1" || r.Category != "ok" || r.Incarnation != a.inc || r.RequestID != id || r.NextAction != nil || r.Reason != nil {
		return -6
	}
	if item.kind == opRenew {
		var hb heartbeatResult
		if source.DecodeCanonical(r.Data, &hb) != nil || hb.TaskID != a.task || hb.OwnerEpoch != 1 || hb.LeaseUntilUnix <= a.ownerLease || hb.LeaseUntilUnix > time.Now().Unix()+31 || r.Versions.Task != a.version {
			return -7
		}
		a.ownerLease = hb.LeaseUntilUnix
		return 200
	}
	if r.Versions.Objective != 1 {
		return -8
	}
	if item.kind == opCheckpoint {
		cp := expected.(taskSummary)
		if item.index < 0 {
			var saved taskSummary
			if json.Unmarshal(r.Data, &saved) != nil || saved.Lease <= now {
				return -9
			}
			cp.Lease = saved.Lease
			a.ownerLease = saved.Lease
			a.original = c
			a.receipt = body
		}
		a.version++
		a.checkpointID = cp.Checkpoint
		expected = cp
	}
	if (item.kind == opCheckpoint || item.kind == opInspect || item.kind == opPublish) && r.Versions.Task != a.version {
		return -10
	}
	if !bytes.Equal(fixtureJSON(expected), r.Data) {
		return -11
	}
	return 200
}

// Independent OS process. The parent passes only the tenant client material
// for this shard, public CA, endpoints and workload configuration via a pipe.
func TestLeasedAgentProcess(t *testing.T) {
	if os.Getenv("CODEVIUM_LOAD_SHARD") != "owned" {
		t.Skip("owned leased-task driver only")
	}
	input := gob.NewDecoder(os.Stdin)
	output := gob.NewEncoder(os.Stdout)
	var cfg agentConfig
	if input.Decode(&cfg) != nil || len(cfg.Clients) != loadIdentities/agentProcesses || (cfg.Total != arrivalCount && cfg.Total != sustainedArrivals) {
		t.Fatal("invalid workload")
	}
	for _, endpoint := range cfg.Endpoints {
		if !regexp.MustCompile(`^https://127[.]0[.]0[.]1:[0-9]{1,5}$`).MatchString(endpoint) {
			t.Fatal("local test endpoint required")
		}
	}
	roots := x509.NewCertPool()
	root, err := x509.ParseCertificate(cfg.Root)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(root)
	h := initialHistory()
	agents := map[int]*leaseAgent{}
	var grant charter
	if json.Unmarshal(cfg.Grant, &grant) != nil {
		t.Fatal("grant")
	}
	for _, cred := range cfg.Clients {
		pair, err := tls.X509KeyPair(cred.Cert, cred.Key)
		if err != nil {
			t.Fatal(err)
		}
		tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{pair}}, MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: serverclient.BoundDispatch(tr), Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		i := cred.Index
		agents[i] = &leaseAgent{client: client, endpoint: cfg.Endpoints[(i/agentProcesses)%2], inc: cfg.Incarnation, grant: grant, baseline: &h, cycle: -1, version: 1, actor: turnID(10000 + i), project: turnID(1 + i/10), task: turnID(20000 + i), objective: turnID(30000 + i/10)}
	}
	plans := map[int][]scheduledCall{}
	leasedSchedule(cfg.Total, func(id int, c scheduledCall) {
		if agents[id] != nil {
			plans[id] = append(plans[id], c)
		}
	})
	var group sync.WaitGroup
	var setup atomic.Int64
	sem := make(chan struct{}, 3)
	for i, a := range agents {
		group.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			if code := a.call(scheduledCall{index: -1 - i, kind: opCheckpoint}); code != 200 {
				setup.CompareAndSwap(0, int64(code)-10000)
			}
		})
	}
	group.Wait()
	if failure := setup.Load(); failure != 0 {
		_ = output.Encode(int(failure))
		return
	}
	if output.Encode(os.Getpid()) != nil {
		t.Fatal("ready")
	}
	var startUnix int64
	if input.Decode(&startUnix) != nil {
		t.Fatal("start")
	}
	origin := time.Now()
	start := origin.Add(time.Duration(startUnix - origin.UnixNano()))
	records := make([][]agentObservation, loadIdentities)
	// Share each process's slice of the two 16-connection pools across
	// destinations. Charge waiting to the original scheduled arrival.
	pool := make(chan struct{}, 2*16/agentProcesses)
	for i, a := range agents {
		group.Go(func() {

			out := make([]agentObservation, len(plans[i]))
			for j, item := range plans[i] {
				at := start.Add(leasedOffset(item.index))
				time.Sleep(time.Until(at))
				pool <- struct{}{}
				lag := time.Since(at)
				code := a.call(item)
				<-pool
				out[j] = agentObservation{item.index, code, time.Since(at), lag}
			}
			records[i] = out
		})
	}
	group.Wait()
	report := agentReport{PID: os.Getpid(), Observations: slices.Concat(records...)}
	var usage syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) != nil {
		t.Fatal("agent RSS")
	}
	report.Peak = usage.Maxrss * 1024
	if err := output.Encode(report); err != nil {
		t.Fatal(fmt.Errorf("report: %w", err))
	}
}
