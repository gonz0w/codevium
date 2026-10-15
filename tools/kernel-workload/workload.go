// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/store"
	"github.com/gonz0w/codevium/internal/wire"
)

func percentile(values []float64, p float64) float64 {
	a := slices.Clone(values)
	slices.Sort(a)
	return a[max(0, int(math.Ceil(float64(len(a))*p))-1)]
}

// Parallel work starts at one barrier; returned slots retain builder identity.
func parallel(n int, fn func(int) error) error {
	var wg sync.WaitGroup
	barrier := make(chan struct{})
	errs := make([]error, n)
	for i := range n {
		wg.Go(func() { <-barrier; errs[i] = fn(i) })
	}
	close(barrier)
	wg.Wait()
	return errors.Join(errs...)
}

func fault(err error, category string) bool {
	var f *wire.Fault
	return errors.As(err, &f) && f.Category == category
}

func execute(ctx context.Context, binary, root, budgets string, r *report) (resultErr error) {
	body, err := os.ReadFile(budgets)
	if err != nil {
		return err
	}
	var p policy
	if err = json.Unmarshal(body, &p); err != nil {
		return err
	}
	// These fixture dimensions are admission constraints, not command-line tuning.
	if p.Agents != 3 || p.Active != 8 || p.Builders != 8 || p.Samples != 1000 || p.FileBytes != 65536 || p.Files != 50 || !slices.Equal(p.Seeds, []int64{17, 29, 43}) || p.AcceptanceRate != 10 || p.MaxRepairs != 1 {
		return errors.New("workload dimensions differ from admitted profile")
	}
	cmd := exec.CommandContext(ctx, binary, "init-authority", "--root", root)
	body, err = cmd.Output()
	if err != nil {
		return errors.New("workload authority initialization failed")
	}
	var setup struct {
		Credentials map[string]string `json:"credentials"`
		Objective   string            `json:"objective_id"`
	}
	if err = json.Unmarshal(body, &setup); err != nil {
		return err
	}
	a := authority{binary: binary, root: root, objective: setup.Objective, credentials: setup.Credentials}
	defer func() { resultErr = errors.Join(resultErr, a.stop(false)) }()
	if err = a.start(ctx); err != nil {
		return err
	}
	if _, err = a.mutate(ctx, "create-objective", struct {
		Budget   int `json:"budget"`
		Deadline int `json:"deadline"`
	}{32, 120}); err != nil {
		return err
	}
	view, err := a.read(ctx, "objective", nil)
	if err != nil {
		return err
	}
	var state struct {
		Tasks     []store.Task    `json:"tasks"`
		Objective store.Objective `json:"objective"`
	}
	if err = json.Unmarshal(view.Data, &state); err != nil {
		return err
	}
	base := *state.Objective.AcceptedRevision
	workers := make([]worker, p.Builders)
	for i := range 3 {
		client, e := a.client([]string{"agent-a", "agent-b", "agent-c"}[i])
		if e != nil {
			return e
		}
		workers[i] = worker{client: client, objective: a.objective, incarnation: view.Incarnation, task: state.Tasks[i], known: map[string]bool{}}
		receipt, e := workers[i].mutate(ctx, "claim", struct{}{})
		if e != nil {
			return e
		}
		if e = json.Unmarshal(receipt.Response.Data, &workers[i].task); e != nil {
			return e
		}
	}
	for i := 3; i < p.Builders; i++ {
		parent := &workers[i%3]
		g := parent.task.Checkpoint.Grant
		r, e := parent.mutate(ctx, "delegate", struct {
			Actions  []string `json:"actions"`
			Budget   int64    `json:"budget"`
			Deadline int64    `json:"deadline"`
			Paths    []string `json:"paths"`
		}{g.Actions, g.Budget, g.Deadline, g.Paths})
		if e != nil {
			return e
		}
		var task store.Task
		if e = json.Unmarshal(r.Response.Data, &task); e != nil {
			return e
		}
		client, e := a.client([]string{"agent-a", "agent-b", "agent-c"}[i%3])
		if e != nil {
			return e
		}
		workers[i] = worker{client: client, objective: a.objective, incarnation: view.Incarnation, task: task, known: map[string]bool{}}
		claimed, e := workers[i].mutate(ctx, "claim", struct{}{})
		if e != nil {
			return e
		}
		if e = json.Unmarshal(claimed.Response.Data, &workers[i].task); e != nil {
			return e
		}
	}
	// Eight live tasks / three enrolled profiles, 125 durable writes apiece.
	receipts := make([][]receipt, p.Builders)
	if err = parallel(p.Builders, func(i int) error {
		for sequence := range p.Samples / p.Builders {
			r, e := workers[i].mutate(ctx, "checkpoint", struct {
				Context any `json:"context"`
			}{struct {
				Builder  int `json:"builder"`
				Sequence int `json:"sequence"`
			}{i, sequence}})
			if e != nil {
				return fmt.Errorf("checkpoint builder %d sequence %d: %w", i, sequence, e)
			}
			receipts[i] = append(receipts[i], r)
		}
		return nil
	}); err != nil {
		return err
	}
	for i := range workers {
		for _, saved := range receipts[i] {
			r.CommandMS = append(r.CommandMS, saved.MS)
		}
		for _, saved := range []receipt{receipts[i][0], receipts[i][len(receipts[i])-1]} {
			reply, e := workers[i].client.Do(ctx, saved.Command)
			if e != nil || !reflect.DeepEqual(reply, saved.Response) {
				return errors.New("receipt replay changed committed response")
			}
			r.ReplayedReceipts++
			changed := saved.Command
			changed.Payload = json.RawMessage(`{"context":{"changed":true}}`)
			if _, e = workers[i].client.Do(ctx, changed); !fault(e, "request-reused") {
				return errors.New("changed request identity was not rejected")
			}
		}
	}
	r.CommandP50 = percentile(r.CommandMS, .5)
	r.CommandP95 = percentile(r.CommandMS, .95)
	r.CommandMax = percentile(r.CommandMS, 1)
	if r.CommandP95 > p.CommandP95 {
		r.Failures = append(r.Failures, "command receipt p95 exceeds admitted budget")
	}
	if err = a.stop(true); err != nil {
		return err
	}
	if r.DurableReceipts, err = checkReceipts(root, receipts); err != nil {
		return err
	}
	if err = a.start(ctx); err != nil {
		return err
	}
	view, err = a.read(ctx, "objective", nil)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(view.Data, &state); err != nil {
		return err
	}
	if *state.Objective.AcceptedRevision != base {
		return errors.New("checkpoint workload changed accepted source")
	}
	for i := range workers {
		w := &workers[i]
		w.client, err = a.client([]string{"agent-a", "agent-b", "agent-c"}[i%3])
		if err != nil {
			return err
		}
		last := receipts[i][len(receipts[i])-1]
		if _, err = w.client.Do(ctx, last.Command); !fault(err, "authority-changed") {
			return errors.New("stale incarnation survived workload restart")
		}
		r.StaleIncarnationsRejected++
		var restored store.Task
		for _, task := range state.Tasks {
			if task.ID == w.task.ID {
				restored = task
			}
		}
		var persisted struct {
			Builder  int `json:"builder"`
			Sequence int `json:"sequence"`
		}
		if json.Unmarshal(restored.Checkpoint.Context, &persisted) != nil || persisted.Builder != i || persisted.Sequence != 124 || restored.Owner != nil || restored.OwnerEpoch <= w.task.OwnerEpoch {
			return errors.New("restart lost checkpoint or revived ownership")
		}
		w.task, w.incarnation = restored, view.Incarnation
		claimed, e := w.mutate(ctx, "claim", struct{}{})
		if e != nil {
			return e
		}
		if e = json.Unmarshal(claimed.Response.Data, &w.task); e != nil {
			return e
		}
	}
	checks := map[string]map[string]string{}
	r.ProposalRateTargetMet = true
	for _, seed := range p.Seeds {
		for repetition := range 3 {
			for _, placement := range []string{"independent", "shared"} {
				sample, expected, e := compositionRound(ctx, &a, workers, base, p, seed, repetition, placement)
				r.Rounds = append(r.Rounds, sample)
				for id, want := range expected {
					checks[id] = want
				}
				if e != nil {
					return e
				}
				if sample.VerifiedEditsPerSecond < p.AcceptanceRate {
					r.ProposalRateTargetMet = false
				}
				for _, repairs := range sample.Repairs {
					if repairs > p.MaxRepairs {
						return errors.New("repair count exceeds admitted budget")
					}
				}
				if percentile(sample.QueueMS, .95) > p.CompositionP95 {
					r.Failures = append(r.Failures, fmt.Sprintf("composition p95 exceeded seed=%d repetition=%d placement=%s", seed, repetition, placement))
				}
			}
		}
	}
	if err = a.stop(false); err != nil {
		return err
	}
	if err = checkCompositions(root, checks); err != nil {
		return err
	}
	if r.ManagedBytes, err = managedBytes(root); err != nil {
		return err
	}
	if r.ManagedBytes > p.ManagedBytes {
		r.Failures = append(r.Failures, "managed project bytes exceed admitted budget")
	}
	return nil
}

func checkReceipts(root string, all [][]receipt) (int, error) {
	db, err := sql.Open("sqlite3", "file:"+filepath.ToSlash(filepath.Join(root, "state/store.db"))+"?mode=ro")
	if err != nil {
		return 0, err
	}
	defer db.Close()
	count := 0
	for _, list := range all {
		for _, saved := range list {
			var digest string
			var body []byte
			if err = db.QueryRow("SELECT body_digest,response FROM requests WHERE request_id=?", saved.Command.RequestID).Scan(&digest, &body); err != nil {
				return count, err
			}
			command, err := source.Canonical(saved.Command)
			if err != nil {
				return count, err
			}
			response, err := source.Canonical(saved.Response)
			if err != nil {
				return count, err
			}
			if digest != source.ID("request", command) || !bytes.Equal(body, response) {
				return count, errors.New("committed receipt differs after SIGKILL")
			}
			var events int
			if err = db.QueryRow("SELECT count(*) FROM events WHERE kind='checkpoint' AND json_extract(body,'$.request_id')=?", saved.Command.RequestID).Scan(&events); err != nil || events != 1 {
				return count, errors.New("checkpoint did not retain exactly one audit event")
			}
			count++
		}
	}
	return count, nil
}

func checkCompositions(root string, expected map[string]map[string]string) error {
	db, err := sql.Open("sqlite3", "file:"+filepath.ToSlash(filepath.Join(root, "state/store.db"))+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	for id, want := range expected {
		var composition source.Composition
		var body, members []byte
		if err = db.QueryRow("SELECT base_revision,tree_id,objective_id,members FROM compositions WHERE id=?", id).Scan(&composition.BaseRevision, &composition.TreeID, &composition.ObjectiveID, &members); err != nil {
			return err
		}
		if source.DecodeCanonical(members, &composition.Members) != nil {
			return errors.New("noncanonical composition members")
		}
		computed, err := source.ObjectID("composition", composition)
		if err != nil || computed != id {
			return errors.New("composition causal identity mismatch")
		}
		treeID := composition.TreeID
		if err = db.QueryRow("SELECT manifest FROM trees WHERE id=?", treeID).Scan(&body); err != nil {
			return err
		}
		var tree source.Tree
		if source.DecodeCanonical(body, &tree) != nil || source.ID("tree", body) != treeID || len(tree) != len(want) {
			return errors.New("composition manifest identity/count mismatch")
		}
		seen := map[string]bool{}
		for _, entry := range tree {
			if seen[entry.Path] || entry.Kind != "file" || entry.Mode != 0644 || entry.Blob == nil || want[entry.Path] != *entry.Blob {
				return errors.New("composition lost an independently specified edit")
			}
			seen[entry.Path] = true
			if err = db.QueryRow("SELECT bytes FROM blobs WHERE digest=?", *entry.Blob).Scan(&body); err != nil {
				return err
			}
			if len(body) != 65536 || source.ID("blob", body) != *entry.Blob {
				return errors.New("composition bytes differ from independent oracle")
			}
		}
	}
	return nil
}

func managedBytes(root string) (int64, error) {
	seen := map[[2]uint64]bool{}
	var size int64
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return errors.New("unexpected nonregular managed state")
		}
		stat := info.Sys().(*syscall.Stat_t)
		id := [2]uint64{uint64(stat.Dev), stat.Ino}
		if !seen[id] {
			size += info.Size()
			seen[id] = true
		}
		return nil
	})
	return size, err
}

// The oracle uses byte positions and exact full-file hashes specified separately
// from source.NewDependencies / store composition. It never executes proposal data.
func fileSet(p policy, seed int64, repetition int, builder int, shared bool) map[string][]byte {
	files := map[string][]byte{}
	for index := builder; index < p.Files; index += p.Builders {
		b := bytes.Repeat([]byte{byte(index + 32)}, p.FileBytes)
		b[64] = byte(seed)
		files[fmt.Sprintf("file-%02d.txt", index)] = b
	}
	if shared {
		b := bytes.Repeat([]byte{'_'}, p.FileBytes)
		b[builder*1024+int(seed)] = byte(65 + builder)
		// Replace one independent file so the final dataset is exactly 50 files.
		delete(files, "file-49.txt")
		files["shared.txt"] = b
	}
	return files
}

func compositionRound(ctx context.Context, a *authority, workers []worker, base string, p policy, seed int64, repetition int, placement string) (round, map[string]map[string]string, error) {
	sample := round{Seed: seed, Repetition: repetition, Placement: placement, ProposalIDs: make([]string, p.Builders), Repairs: make([]int, p.Builders), QueueMS: make([]float64, p.Builders), CompositionIDs: []string{}, RepairIDs: []string{}}
	checks := map[string]map[string]string{}
	shared := placement == "shared"
	files := make([]map[string][]byte, p.Builders)
	started := time.Now()
	err := parallel(p.Builders, func(i int) error {
		files[i] = fileSet(p, seed, repetition, i, shared)
		id, err := workers[i].publish(ctx, files[i])
		sample.ProposalIDs[i] = id
		return err
	})
	if err != nil {
		return sample, checks, err
	}
	// Published revisions make their blobs visible across principal profiles.
	for i := range workers {
		for _, set := range files {
			for _, b := range set {
				workers[i].known[source.ID("blob", b)] = true
			}
		}
	}
	rng := rand.New(rand.NewPCG(uint64(seed), uint64(repetition)))
	sample.Order = rng.Perm(p.Builders)
	compose := func(members []string) (string, error) {
		r, err := a.mutate(ctx, "compose", struct {
			Base    string   `json:"base"`
			Members []string `json:"members"`
		}{base, members})
		if err != nil {
			return "", err
		}
		var result struct {
			ID string `json:"composition_id"`
		}
		err = json.Unmarshal(r.Data, &result)
		return result.ID, err
	}
	union := map[string][]byte{}
	members := []string{}
	for step, i := range sample.Order {
		for path, b := range files[i] {
			if path != "shared.txt" {
				union[path] = b
			}
		}
		if shared {
			if step == 0 {
				union["shared.txt"] = slices.Clone(files[i]["shared.txt"])
			} else {
				if _, e := compose([]string{members[0], sample.ProposalIDs[i]}); !fault(e, "stale-base") {
					return sample, checks, errors.New("overlapping whole-path proposals were not rejected")
				}
				sample.Conflicts++
				sample.Repairs[i]++
				union["shared.txt"][i*1024+int(seed)] = byte(65 + i)
				repair, e := workers[i].publish(ctx, union)
				if e != nil {
					return sample, checks, e
				}
				sample.RepairIDs = append(sample.RepairIDs, repair)
				members = []string{repair}
			}
			if step == 0 {
				members = []string{sample.ProposalIDs[i]}
			}
		} else {
			members = append(members, sample.ProposalIDs[i])
		}
		id, e := compose(members)
		if e != nil {
			return sample, checks, e
		}
		sample.CompositionIDs = append(sample.CompositionIDs, id)
		checks[id] = expectedFiles(p, seed, repetition, sample.Order[:step+1], shared)
		sample.QueueMS[i] = float64(time.Since(started)) / float64(time.Millisecond)
	}
	if len(union) != p.Files {
		return sample, checks, errors.New("workload did not retain the declared 50 files")
	}
	if shared {
		for i := range p.Builders {
			if union["shared.txt"][i*1024+int(seed)] != byte(65+i) {
				return sample, checks, errors.New("shared-file oracle lost an edit")
			}
		}
		if sample.Conflicts != p.Builders-1 {
			return sample, checks, errors.New("unexpected shared-file conflict count")
		}
	}
	sample.ElapsedMS = float64(time.Since(started)) / float64(time.Millisecond)
	sample.VerifiedEditsPerSecond = float64(p.Builders) * 1000 / sample.ElapsedMS
	return sample, checks, nil
}

// Specify the result independently of proposal allocation and repair assembly.
func expectedFiles(p policy, seed int64, repetition int, prefix []int, shared bool) map[string]string {
	want := map[string]string{}
	for index := range p.Files {
		if !slices.Contains(prefix, index%p.Builders) || shared && index == 49 {
			continue
		}
		b := make([]byte, p.FileBytes)
		for position := range b {
			b[position] = byte(index + 32)
		}
		b[64] = byte(seed)
		want[fmt.Sprintf("file-%02d.txt", index)] = source.ID("blob", b)
	}
	if shared {
		b := bytes.Repeat([]byte{'_'}, p.FileBytes)
		for _, builder := range prefix {
			b[builder*1024+int(seed)] = byte(65 + builder)
		}
		want["shared.txt"] = source.ID("blob", b)
	}
	return want
}
