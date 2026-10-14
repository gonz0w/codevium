// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

type authLab struct {
	s     *Store
	paths map[string]string
	certs map[string]*x509.Certificate
	now   time.Time
}

func authorityLab(t *testing.T) *authLab {
	t.Helper()
	s := newStore(t)
	l := &authLab{s: s, certs: map[string]*x509.Certificate{}, now: time.Now()}
	var e error
	l.paths, e = s.Protect(l.now)
	if e != nil {
		t.Fatal(e)
	}
	for label, path := range l.paths {
		c, e := security.LoadCredential(path)
		if e != nil {
			t.Fatal(e)
		}
		block, _ := pem.Decode(c.Certificate)
		l.certs[label], e = x509.ParseCertificate(block.Bytes)
		if e != nil {
			t.Fatal(e)
		}
	}
	if _, e = s.Activate(); e != nil {
		t.Fatal(e)
	}
	return l
}
func (l *authLab) command(t *testing.T, action string, payload any, task *Task) wire.Command {
	t.Helper()
	id, e := source.NewID()
	if e != nil {
		t.Fatal(e)
	}
	body, e := source.Canonical(payload)
	if e != nil {
		t.Fatal(e)
	}
	c := wire.Command{Action: action, Payload: body, RequestID: id, Schema: "codevium.commands/v1", ExpiresUnix: l.now.Unix() + 60, ObjectiveID: &l.s.objective}
	if !readAction(action) {
		a, e := l.s.Current()
		if e != nil {
			t.Fatal(e)
		}
		o, e := l.s.objectiveState(l.s.db)
		if e != nil {
			t.Fatal(e)
		}
		c.Incarnation = &a.Incarnation
		c.ExpectedVersion = o.Version
		c.BaseRevision = o.AcceptedRevision
		if task != nil {
			c.TaskID = &task.ID
			c.ExpectedVersion = task.Version
			c.WorkerEpoch = task.OwnerEpoch
			c.BaseRevision = task.SourceRevision
		}
	}
	return c
}
func (l *authLab) do(label string, c wire.Command) (wire.Response, error) {
	b, e := source.Canonical(c)
	if e != nil {
		return wire.Response{}, e
	}
	parsed, e := wire.Parse(b)
	if e != nil {
		return wire.Response{}, e
	}
	return l.s.Execute(context.Background(), l.certs[label], parsed, func() time.Time { return l.now })
}
func (l *authLab) must(t *testing.T, label string, c wire.Command) wire.Response {
	t.Helper()
	r, e := l.do(label, c)
	if e != nil {
		t.Fatal(label, c.Action, e)
	}
	return r
}
func (l *authLab) create(t *testing.T) []Task {
	t.Helper()
	l.must(t, "controller", l.command(t, "create-objective", struct {
		Budget   int `json:"budget"`
		Deadline int `json:"deadline"`
	}{32, 120}, nil))
	tasks, e := l.s.taskList(l.s.db)
	if e != nil {
		t.Fatal(e)
	}
	return tasks
}
func (l *authLab) claim(t *testing.T, label string, task Task) Task {
	t.Helper()
	r := l.must(t, label, l.command(t, "claim", struct{}{}, &task))
	var out Task
	if e := json.Unmarshal(r.Data, &out); e != nil {
		t.Fatal(e)
	}
	return out
}
func expectFault(t *testing.T, e error, want string) {
	t.Helper()
	var fault *wire.Fault
	if !errors.As(e, &fault) || fault.Category != want {
		t.Fatalf("want %s got %v", want, e)
	}
}
func TestAtomicDuplicateRequestsAndCheckpointCommitFailure(t *testing.T) {
	l := authorityLab(t)
	tasks := l.create(t)
	c := l.command(t, "claim", struct{}{}, &tasks[0])
	receipts := scalar(t, l.s, "SELECT count(*) FROM requests")
	generation := scalar(t, l.s, "SELECT generation FROM store_meta")
	var wg sync.WaitGroup
	replies := make(chan wire.Response, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := l.do("agent-a", c)
			if e != nil {
				t.Error(e)
			} else {
				replies <- r
			}
		}()
	}
	wg.Wait()
	close(replies)
	var previous []byte
	for r := range replies {
		b, _ := source.Canonical(r)
		if previous != nil && !bytes.Equal(previous, b) {
			t.Fatal("duplicate receipt changed")
		}
		previous = b
	}
	task, e := l.s.task(l.s.db, tasks[0].ID)
	if e != nil {
		t.Fatal(e)
	}
	if task.Version != 2 || task.OwnerEpoch != 1 || scalar(t, l.s, "SELECT count(*) FROM requests") != receipts+1 || scalar(t, l.s, "SELECT generation FROM store_meta") != generation+1 {
		t.Fatal("duplicate mutated work/accounting")
	}
	changed := c
	changed.ExpiresUnix--
	_, e = l.do("agent-a", changed)
	expectFault(t, e, "request-reused")
	before := task.Checkpoint
	check := l.command(t, "checkpoint", struct {
		Context json.RawMessage `json:"context"`
	}{[]byte(`{"saved":"candidate-and-reads"}`)}, &task)
	l.s.beforeCommit = func(tx *sql.Tx) error {
		if _, e := tx.Exec("PRAGMA defer_foreign_keys=ON"); e != nil {
			return e
		}
		_, e := tx.Exec("INSERT INTO changes VALUES('failure','missing-objective','fail COMMIT')")
		return e
	}
	_, e = l.do("agent-a", check)
	expectFault(t, e, "unavailable")
	l.s.beforeCommit = nil
	after, e := l.s.task(l.s.db, task.ID)
	if e != nil {
		t.Fatal(e)
	}
	a, _ := source.Canonical(before)
	b, _ := source.Canonical(after.Checkpoint)
	if !bytes.Equal(a, b) || after.Version != task.Version || scalar(t, l.s, "SELECT count(*) FROM requests") != receipts+1 {
		t.Fatal("failed COMMIT leaked checkpoint or receipt")
	}
	l.must(t, "agent-a", check)
}
func TestLeaseReplacementAndRestartPreserveDurableContext(t *testing.T) {
	l := authorityLab(t)
	task := l.claim(t, "agent-a", l.create(t)[0])
	checkpoint := l.command(t, "checkpoint", struct {
		Context json.RawMessage `json:"context"`
	}{[]byte(`{"candidate":"pending","read_set":["absence:config"],"pending_effects":[]}`)}, &task)
	l.must(t, "agent-a", checkpoint)
	task, _ = l.s.task(l.s.db, task.ID)
	_, e := l.do("agent-b", l.command(t, "claim", struct{}{}, &task))
	expectFault(t, e, "stale-owner")
	l.must(t, "controller", l.command(t, "step", struct {
		Advance int `json:"advance"`
	}{5}, nil))
	taskB := l.claim(t, "agent-b", task)
	if taskB.OwnerEpoch != task.OwnerEpoch+1 || !bytes.Contains(taskB.Checkpoint.Context, []byte("absence:config")) {
		t.Fatal("replacement lost context")
	}
	forged := l.command(t, "checkpoint", struct {
		Context json.RawMessage `json:"context"`
	}{[]byte(`{}`)}, &taskB)
	_, e = l.do("agent-a", forged)
	expectFault(t, e, "stale-owner")
	oldInc, _ := l.s.Current()
	root := l.s.root
	if e = l.s.Close(); e != nil {
		t.Fatal(e)
	}
	l.s, e = Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer l.s.Close()
	a, e := l.s.Activate()
	if e != nil {
		t.Fatal(e)
	}
	if a.Incarnation == oldInc.Incarnation {
		t.Fatal("incarnation reused")
	}
	_, e = l.do("agent-b", forged)
	expectFault(t, e, "authority-changed")
	recovered, e := l.s.task(l.s.db, task.ID)
	if e != nil {
		t.Fatal(e)
	}
	if recovered.Owner != nil || recovered.OwnerEpoch <= taskB.OwnerEpoch || recovered.State != "ready" || !bytes.Equal(recovered.Checkpoint.Context, taskB.Checkpoint.Context) {
		t.Fatal("restart lost durable work/fence")
	}
	recovered = l.claim(t, "agent-c", recovered)
	if recovered.OwnerEpoch <= taskB.OwnerEpoch {
		t.Fatal("owner epoch reset")
	}
}
func TestDelegationNarrowingCancellationAndSharedLimits(t *testing.T) {
	l := authorityLab(t)
	parent := l.claim(t, "agent-a", l.create(t)[0])
	actions := []string{"cancel", "checkpoint", "claim", "delegate", "put-blob"}
	payload := struct {
		Actions  []string `json:"actions"`
		Budget   int64    `json:"budget"`
		Deadline int64    `json:"deadline"`
		Paths    []string `json:"paths"`
	}{actions, 8, 20, []string{"allowed"}}
	r := l.must(t, "agent-a", l.command(t, "delegate", payload, &parent))
	var child Task
	if e := json.Unmarshal(r.Data, &child); e != nil {
		t.Fatal(e)
	}
	child = l.claim(t, "agent-b", child)
	for _, bad := range []struct {
		Actions  []string `json:"actions"`
		Budget   int64    `json:"budget"`
		Deadline int64    `json:"deadline"`
		Paths    []string `json:"paths"`
	}{
		{actions, 9, 20, []string{"allowed"}}, {actions, 8, 21, []string{"allowed"}}, {actions, 8, 20, []string{"."}}, {[]string{"execute"}, 1, 10, []string{"allowed"}},
	} {
		_, e := l.do("agent-b", l.command(t, "delegate", bad, &child))
		expectFault(t, e, "scope-rejected")
	}
	contextOnly := l.command(t, "checkpoint", struct {
		Context json.RawMessage `json:"context"`
	}{[]byte(`{"grant":{"budget":999,"paths":["."]}}`)}, &child)
	l.must(t, "agent-b", contextOnly)
	child, _ = l.s.task(l.s.db, child.ID)
	if child.Checkpoint.Grant.Budget != 8 || !slices.Equal(child.Checkpoint.Grant.Paths, []string{"allowed"}) {
		t.Fatal("context became authority")
	}
	parent, _ = l.s.task(l.s.db, parent.ID)
	l.must(t, "agent-a", l.command(t, "cancel", struct{}{}, &parent))
	_, e := l.do("agent-b", l.command(t, "checkpoint", struct {
		Context json.RawMessage `json:"context"`
	}{[]byte(`{}`)}, &child))
	expectFault(t, e, "scope-rejected")
	for _, id := range []string{parent.ID, child.ID} {
		task, _ := l.s.task(l.s.db, id)
		if !task.Cancelled || task.Owner != nil {
			t.Fatal("descendant not fenced")
		}
	}
	o, _ := l.s.objectiveState(l.s.db)
	if o.BudgetSpent != 0 || o.BudgetReserved != 0 || o.BudgetLimit != 32 {
		t.Fatal("delegation reset shared budget")
	}
}
func TestCurrentSecurityRecheckRevocationGapAndRollback(t *testing.T) {
	l := authorityLab(t)
	task := l.claim(t, "agent-a", l.create(t)[0])
	c := l.command(t, "checkpoint", struct {
		Context json.RawMessage `json:"context"`
	}{[]byte(`{"must":"rollback"}`)}, &task)
	l.s.beforeCommit = func(*sql.Tx) error {
		j, e := security.Load(l.s.securityDir())
		if e != nil {
			return e
		}
		j.PolicyEpoch++
		j.Generation++
		return security.Save(l.s.securityDir(), j)
	}
	_, e := l.do("agent-a", c)
	expectFault(t, e, "recovering")
	l.s.beforeCommit = nil
	current, _ := l.s.task(l.s.db, task.ID)
	if current.Version != task.Version {
		t.Fatal("security change crossed commit")
	}
	if _, e = l.s.Activate(); e != nil {
		t.Fatal(e)
	}
	j, e := security.Load(l.s.securityDir())
	if e != nil {
		t.Fatal(e)
	}
	for i := range j.Principals {
		if j.Principals[i].CertSHA256 == security.Fingerprint(l.certs["agent-a"].Raw) {
			j.Principals[i].Revoked = true
		}
	}
	j.Generation++
	j.TrustEpoch++
	if e = security.Save(l.s.securityDir(), j); e != nil {
		t.Fatal(e)
	}
	_, e = l.do("agent-a", l.command(t, "discover", struct{}{}, nil))
	expectFault(t, e, "revoked")
	_, e = l.do("controller", l.command(t, "discover", struct{}{}, nil))
	expectFault(t, e, "recovering")
	if _, e = l.s.Activate(); e != nil {
		t.Fatal(e)
	}
	l.must(t, "controller", l.command(t, "discover", struct{}{}, nil))
	_, e = l.do("agent-a", l.command(t, "discover", struct{}{}, nil))
	expectFault(t, e, "revoked")
	j.Generation--
	if e = security.Save(l.s.securityDir(), j); e != nil {
		t.Fatal(e)
	}
	if _, e = l.s.Activate(); e == nil {
		t.Fatal("rolled-back journal activated")
	}
}
func TestRotationRequiresFreshClaimAndCurrentKeys(t *testing.T) {
	l := authorityLab(t)
	task := l.claim(t, "agent-a", l.create(t)[0])
	id, _ := security.Identity(l.certs["agent-a"])
	path, e := l.s.ChangeCredential(id, false, l.now)
	if e != nil {
		t.Fatal(e)
	}
	_, e = l.do("agent-a", l.command(t, "discover", struct{}{}, nil))
	expectFault(t, e, "identity-rejected")
	credential, e := security.LoadCredential(path)
	if e != nil {
		t.Fatal(e)
	}
	block, _ := pem.Decode(credential.Certificate)
	l.certs["agent-a"], e = x509.ParseCertificate(block.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	task, e = l.s.task(l.s.db, task.ID)
	if e != nil {
		t.Fatal(e)
	}
	_, e = l.do("agent-a", l.command(t, "checkpoint", struct {
		Context json.RawMessage `json:"context"`
	}{[]byte(`{}`)}, &task))
	expectFault(t, e, "stale-owner")
	task = l.claim(t, "agent-a", task)
	if task.Owner == nil {
		t.Fatal("fresh claim missing")
	}
}
func TestDeadlineBudgetAndProviderRecoveryAreExplicitBlocks(t *testing.T) {
	l := authorityLab(t)
	l.create(t)
	l.must(t, "controller", l.command(t, "step", struct {
		Advance int `json:"advance"`
	}{120}, nil))
	o, _ := l.s.objectiveState(l.s.db)
	if o.State != "blocked" || o.BlockReason == nil || *o.BlockReason != "objective-deadline" {
		t.Fatal("deadline did not persist a reason")
	}
	if scalar(t, l.s, "SELECT count(*) FROM events WHERE kind LIKE '%approval%'") != 0 {
		t.Fatal("human gate created")
	}
	if _, e := l.s.db.Exec("UPDATE objectives SET budget_reserved=1 WHERE id=?", l.s.objective); e != nil {
		t.Fatal(e)
	}
	a, e := l.s.Activate()
	if e != nil {
		t.Fatal(e)
	}
	if a.Mode != "recovering" {
		t.Fatal("unqualified accounting activated")
	}
	_, e = l.do("controller", l.command(t, "step", struct {
		Advance int `json:"advance"`
	}{0}, nil))
	expectFault(t, e, "recovering")
}
func TestAuthorityBackupRetainsCurrentRevocationsTimeAndWork(t *testing.T) {
	l := authorityLab(t)
	task := l.claim(t, "agent-a", l.create(t)[0])
	l.must(t, "agent-a", l.command(t, "checkpoint", struct {
		Context json.RawMessage `json:"context"`
	}{[]byte(`{"durable":"context-without-transcript"}`)}, &task))
	task, _ = l.s.task(l.s.db, task.ID)
	backup, e := l.s.BackupAuthority()
	if e != nil {
		t.Fatal(e)
	}
	old, _ := l.s.Current()
	id, _ := security.Identity(l.certs["agent-a"])
	if _, e = l.s.ChangeCredential(id, true, l.now); e != nil {
		t.Fatal(e)
	}
	l.must(t, "controller", l.command(t, "step", struct {
		Advance int `json:"advance"`
	}{5}, nil))
	restored, e := RestoreAuthority(filepath.Join(t.TempDir(), "restored"), backup, l.s.securityDir())
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	a, e := restored.Activate()
	if e != nil {
		t.Fatal(e)
	}
	if a.Incarnation == old.Incarnation || a.LogicalTime != 5 {
		t.Fatal("restore reset fence/time")
	}
	got, e := restored.task(restored.db, task.ID)
	if e != nil {
		t.Fatal(e)
	}
	if got.Owner != nil || got.OwnerEpoch <= task.OwnerEpoch || !bytes.Equal(got.Checkpoint.Context, task.Checkpoint.Context) {
		t.Fatal("restore lost context/fencing")
	}
	c := l.command(t, "discover", struct{}{}, nil)
	_, e = restored.Execute(context.Background(), l.certs["agent-a"], c, func() time.Time { return l.now })
	expectFault(t, e, "revoked")
	for _, name := range []string{"ca.key", "server.key", "evidence.key"} {
		secret, e := os.ReadFile(filepath.Join(l.s.securityDir(), name))
		if e != nil {
			t.Fatal(e)
		}
		database, e := os.ReadFile(filepath.Join(backup, "snapshot.db"))
		if e != nil {
			t.Fatal(e)
		}
		block, _ := pem.Decode(secret)
		if bytes.Contains(database, secret) || bytes.Contains(database, block.Bytes) {
			t.Fatal("private key in backup")
		}
	}
	if _, e = RestoreAuthority(filepath.Join(t.TempDir(), "missing-current"), backup, filepath.Join(t.TempDir(), "missing")); e == nil {
		t.Fatal("missing current security fell back to snapshot")
	}
}
func TestAuthorityKillHelper(t *testing.T) {
	root := os.Getenv("CODEVIUM_TEST_AUTH_ROOT")
	if root == "" {
		return
	}
	s, e := Open(root)
	if e != nil {
		t.Fatal(e)
	}
	switch os.Getenv("CODEVIUM_TEST_AUTH_FAULT") {
	case "journal":
		s.afterJournal = func() {
			fmt.Println("ready")
			for {
				time.Sleep(time.Second)
			}
		}
		c, e := security.LoadCredential(filepath.Join(root, "security", "agent-a.json"))
		if e != nil {
			t.Fatal(e)
		}
		_, _ = s.ChangeCredential(c.PrincipalID, true, time.Now())
	case "checkpoint-before", "checkpoint-after":
		if _, e = s.Activate(); e != nil {
			t.Fatal(e)
		}
		c, e := security.LoadCredential(filepath.Join(root, "security", "agent-a.json"))
		if e != nil {
			t.Fatal(e)
		}
		block, _ := pem.Decode(c.Certificate)
		cert, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			t.Fatal(e)
		}
		l := &authLab{s: s, now: time.Now(), certs: map[string]*x509.Certificate{"agent-a": cert}}
		tasks, e := s.taskList(s.db)
		if e != nil {
			t.Fatal(e)
		}
		task := l.claim(t, "agent-a", tasks[0])
		if os.Getenv("CODEVIUM_TEST_AUTH_FAULT") == "checkpoint-before" {
			s.beforeCommit = func(*sql.Tx) error {
				fmt.Println("ready")
				for {
					time.Sleep(time.Second)
				}
			}
		}
		l.must(t, "agent-a", l.command(t, "checkpoint", struct {
			Context json.RawMessage `json:"context"`
		}{[]byte(`{"boundary":"committed"}`)}, &task))
		fmt.Println("ready")
		for {
			time.Sleep(time.Second)
		}
	}
}
func TestKilledAuthorityJournalAndCheckpointBoundaries(t *testing.T) {
	for _, fault := range []string{"journal", "checkpoint-before", "checkpoint-after"} {
		t.Run(fault, func(t *testing.T) {
			l := authorityLab(t)
			tasks := l.create(t)
			root := l.s.root
			if e := l.s.Close(); e != nil {
				t.Fatal(e)
			}
			command := exec.Command(os.Args[0], "-test.run=^TestAuthorityKillHelper$")
			command.Env = append(os.Environ(), "CODEVIUM_TEST_AUTH_ROOT="+root, "CODEVIUM_TEST_AUTH_FAULT="+fault)
			pipe, e := command.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			var diagnostic bytes.Buffer
			command.Stderr = &diagnostic
			if e = command.Start(); e != nil {
				t.Fatal(e)
			}
			ready := make(chan error, 1)
			go func() {
				var b [6]byte
				_, e := io.ReadFull(pipe, b[:])
				if e == nil && string(b[:]) != "ready\n" {
					e = errors.New("unexpected helper output")
				}
				ready <- e
			}()
			select {
			case e = <-ready:
				if e != nil {
					_ = command.Process.Kill()
					_ = command.Wait()
					t.Fatal(e, diagnostic.String())
				}
			case <-time.After(5 * time.Second):
				_ = command.Process.Kill()
				_ = command.Wait()
				t.Fatal("fault boundary not reached", diagnostic.String())
			}
			_ = command.Process.Kill()
			_ = command.Wait()
			l.s, e = Open(root)
			if e != nil {
				t.Fatal(e)
			}
			defer l.s.Close()
			if _, e = l.s.Activate(); e != nil {
				t.Fatal(e)
			}
			if fault == "journal" {
				_, e = l.do("agent-a", l.command(t, "discover", struct{}{}, nil))
				expectFault(t, e, "revoked")
			} else {
				task, e := l.s.task(l.s.db, tasks[0].ID)
				if e != nil {
					t.Fatal(e)
				}
				has := bytes.Contains(task.Checkpoint.Context, []byte("committed"))
				if has != (fault == "checkpoint-after") {
					t.Fatal("wrong checkpoint boundary survived")
				}
			}
		})
	}
}
func TestMissingCorruptOrPermissiveSecurityBlocksActivation(t *testing.T) {
	for _, fault := range []string{"missing", "corrupt", "permissive", "key-missing"} {
		t.Run(fault, func(t *testing.T) {
			l := authorityLab(t)
			path := filepath.Join(l.s.securityDir(), "current.json")
			switch fault {
			case "missing":
				_ = os.Remove(path)
			case "corrupt":
				_ = os.WriteFile(path, []byte(`{`), 0600)
			case "permissive":
				_ = os.Chmod(path, 0644)
			case "key-missing":
				_ = os.Remove(filepath.Join(l.s.securityDir(), "server.key"))
			}
			if _, e := l.s.Activate(); e == nil {
				t.Fatal("unsafe current security activated")
			}
		})
	}
}

func TestWallExpiryAndCancelledContextCannotCrossCommit(t *testing.T) {
	for _, fault := range []string{"wall", "context"} {
		t.Run(fault, func(t *testing.T) {
			l := authorityLab(t)
			task := l.claim(t, "agent-a", l.create(t)[0])
			command := l.command(t, "checkpoint", struct {
				Context json.RawMessage `json:"context"`
			}{[]byte(`{"late":"denied"}`)}, &task)
			command.ExpiresUnix = l.now.Unix() + 1
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			l.s.beforeCommit = func(*sql.Tx) error {
				if fault == "wall" {
					l.now = l.now.Add(2 * time.Second)
				} else {
					cancel()
				}
				return nil
			}
			_, e := l.s.Execute(ctx, l.certs["agent-a"], command, func() time.Time { return l.now })
			if fault == "wall" {
				expectFault(t, e, "invalid-envelope")
			} else {
				expectFault(t, e, "unavailable")
			}
			l.s.beforeCommit = nil
			after, e := l.s.task(l.s.db, task.ID)
			if e != nil {
				t.Fatal(e)
			}
			if after.Version != task.Version || bytes.Contains(after.Checkpoint.Context, []byte("late")) {
				t.Fatal("expired/cancelled command committed")
			}
		})
	}
}
func TestCurrentCharterNarrowingDeniesHistoricalTaskReceipt(t *testing.T) {
	l := authorityLab(t)
	task := l.create(t)[0]
	claim := l.command(t, "claim", struct{}{}, &task)
	l.must(t, "agent-a", claim)
	j, e := security.Load(l.s.securityDir())
	if e != nil {
		t.Fatal(e)
	}
	j.Charter.Paths = []string{"allowed"}
	charterID, e := source.ObjectID("policy", j.Charter)
	if e != nil {
		t.Fatal(e)
	}
	j.Governed = []string{j.Charter.Contract, charterID}
	slices.Sort(j.Governed)
	j.Generation++
	j.PolicyEpoch++
	if e = security.Save(l.s.securityDir(), j); e != nil {
		t.Fatal(e)
	}
	if _, e = l.s.Activate(); e != nil {
		t.Fatal(e)
	}
	claim.Incarnation = nil
	a, _ := l.s.Current()
	claim.Incarnation = &a.Incarnation
	_, e = l.do("agent-a", claim)
	expectFault(t, e, "scope-rejected")
}

func TestAuthorityRestoreRejectsCorruptWorkReceiptsAndForeignKeys(t *testing.T) {
	l := authorityLab(t)
	tasks := l.create(t)
	backup, e := l.s.BackupAuthority()
	if e != nil {
		t.Fatal(e)
	}
	for _, fault := range []string{"receipt", "grant", "foreign-key", "schema"} {
		t.Run(fault, func(t *testing.T) {
			dir := t.TempDir()
			if e := os.Chmod(dir, 0700); e != nil {
				t.Fatal(e)
			}
			for _, name := range []string{"snapshot.db", "manifest.json"} {
				b, e := os.ReadFile(filepath.Join(backup, name))
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			path := filepath.Join(dir, "snapshot.db")
			db, e := database(path, false)
			if e != nil {
				t.Fatal(e)
			}
			switch fault {
			case "receipt":
				_, e = db.Exec("UPDATE requests SET response=?", []byte(`{"schema":"forged"}`))
			case "grant":
				task, e2 := l.s.task(l.s.db, tasks[0].ID)
				if e2 != nil {
					t.Fatal(e2)
				}
				task.Checkpoint.Grant.Budget = 99
				b, e2 := source.Canonical(task.Checkpoint)
				if e2 != nil {
					t.Fatal(e2)
				}
				id := source.ID("blob", b)
				_, e = db.Exec("INSERT INTO blobs VALUES(?,?)", id, b)
				if e == nil {
					_, e = db.Exec("UPDATE tasks SET checkpoint_digest=? WHERE id=?", id, task.ID)
				}
			case "foreign-key":
				_, e = db.Exec("PRAGMA foreign_keys=OFF")
				if e == nil {
					_, e = db.Exec("UPDATE objectives SET charter_digest=?", strings.Repeat("0", 64))
				}
			case "schema":
				_, e = db.Exec("PRAGMA user_version=2")
			}
			if e != nil {
				t.Fatal(e)
			}
			if e = db.Close(); e != nil {
				t.Fatal(e)
			}
			body, e := os.ReadFile(filepath.Join(dir, "manifest.json"))
			if e != nil {
				t.Fatal(e)
			}
			var m backupManifest
			if e = source.DecodeCanonical(body, &m); e != nil {
				t.Fatal(e)
			}
			m.SnapshotSHA256, e = fileSHA(path)
			if e != nil {
				t.Fatal(e)
			}
			body, e = source.Canonical(m)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(dir, "manifest.json"), body, 0600); e != nil {
				t.Fatal(e)
			}
			target := filepath.Join(t.TempDir(), "denied")
			if restored, e := RestoreAuthority(target, dir, l.s.securityDir()); e == nil {
				restored.Close()
				t.Fatal("corrupt authority restored")
			}
			if _, e = os.Stat(target); !os.IsNotExist(e) {
				t.Fatal("failed restore left an authority")
			}
		})
	}
}
