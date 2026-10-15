// SPDX-License-Identifier: BSD-3-Clause
// Command kernel-workload measures native machine-contract proposals, not promotion.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/store"
	"github.com/gonz0w/codevium/internal/transport"
	"github.com/gonz0w/codevium/internal/wire"
)

type policy struct {
	Agents         int     `json:"agents"`
	Active         int     `json:"max_active_work"`
	Samples        int     `json:"command_samples"`
	CommandP95     float64 `json:"command_receipt_p95_ms"`
	Builders       int     `json:"composition_agents"`
	FileBytes      int     `json:"composition_file_bytes"`
	Files          int     `json:"source_files"`
	CompositionP95 float64 `json:"composition_p95_ms"`
	ManagedBytes   int64   `json:"managed_state_bytes"`
	AcceptanceRate float64 `json:"accepted_changes_per_second_min"`
	MaxRepairs     int     `json:"disjoint_repairs_per_stale_proposal_max"`
	Seeds          []int64 `json:"seeds"`
}

type receipt struct {
	Command  wire.Command  `json:"command"`
	Response wire.Response `json:"response"`
	MS       float64       `json:"ms"`
}

type worker struct {
	client                 *transport.Client
	objective, incarnation string
	task                   store.Task
	known                  map[string]bool
}

func command(objective, action string, payload any) (wire.Command, error) {
	id, err := source.NewID()
	if err != nil {
		return wire.Command{}, err
	}
	body, err := source.Canonical(payload)
	return wire.Command{Action: action, ObjectiveID: &objective, Payload: body, RequestID: id,
		Schema: "codevium.commands/v1", ExpiresUnix: time.Now().Unix() + 60}, err
}

func (w *worker) mutate(ctx context.Context, action string, payload any) (receipt, error) {
	c, err := command(w.objective, action, payload)
	if err != nil {
		return receipt{}, err
	}
	c.TaskID, c.BaseRevision = &w.task.ID, w.task.SourceRevision
	c.Incarnation, c.ExpectedVersion, c.WorkerEpoch = &w.incarnation, w.task.Version, w.task.OwnerEpoch
	started := time.Now()
	r, err := w.client.Do(ctx, c)
	ms := float64(time.Since(started)) / float64(time.Millisecond)
	if err == nil {
		w.task.Version = r.Versions.Task
	}
	return receipt{c, r, ms}, err
}

func (w *worker) upload(ctx context.Context, b []byte) (string, error) {
	id := source.ID("blob", b)
	if w.known[id] {
		return id, nil
	}
	for offset := 0; offset < len(b); {
		end := min(offset+32768, len(b))
		_, err := w.mutate(ctx, "put-blob", store.Chunk{BlobID: id, Bytes: b[offset:end], Final: end == len(b), Offset: offset, TotalBytes: len(b)})
		if err != nil {
			return "", err
		}
		offset = end
	}
	if w.known == nil {
		w.known = map[string]bool{}
	}
	w.known[id] = true
	return id, nil
}

func (w *worker) publish(ctx context.Context, files map[string][]byte) (string, error) {
	tree := source.Tree{}
	paths := []string{}
	for path := range files {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	for _, path := range paths {
		id, err := w.upload(ctx, files[path])
		if err != nil {
			return "", err
		}
		tree = append(tree, source.Entry{Blob: &id, Kind: "file", Mode: 0644, Path: path})
	}
	deps, err := source.NewDependencies(source.Tree{}, tree, nil, nil)
	if err != nil {
		return "", err
	}
	manifest, err := source.Canonical(tree)
	if err != nil {
		return "", err
	}
	dependency, err := source.Canonical(deps)
	if err != nil {
		return "", err
	}
	manifestID, err := w.upload(ctx, manifest)
	if err != nil {
		return "", err
	}
	depsID, err := w.upload(ctx, dependency)
	if err != nil {
		return "", err
	}
	treeID, err := source.ObjectID("tree", tree)
	if err != nil {
		return "", err
	}
	change, err := source.NewID()
	if err != nil {
		return "", err
	}
	r, err := w.mutate(ctx, "publish-revision", struct {
		ChangeID         string  `json:"change_id"`
		DependenciesBlob string  `json:"dependencies_blob"`
		Intent           string  `json:"intent"`
		ManifestBlob     string  `json:"manifest_blob"`
		ParentID         *string `json:"parent_id"`
		TreeID           string  `json:"tree_id"`
	}{change, depsID, "nonexecuted workload proposal", manifestID, w.task.SourceRevision, treeID})
	if err != nil {
		return "", err
	}
	var result store.Published
	err = json.Unmarshal(r.Response.Data, &result)
	return result.RevisionID, err
}

type authority struct {
	binary, root, objective, endpoint string
	credentials                       map[string]string
	process                           *exec.Cmd
	clients                           []*transport.Client
	controller                        *transport.Client
	stderr                            bytes.Buffer
}

func (a *authority) start(ctx context.Context) error {
	a.stderr.Reset()
	a.process = exec.CommandContext(ctx, a.binary, "serve", "--root", a.root)
	a.process.Stderr = &a.stderr
	stdout, err := a.process.StdoutPipe()
	if err != nil {
		return err
	}
	if err = a.process.Start(); err != nil {
		return err
	}
	line := make(chan []byte, 1)
	go func() { b, _ := bufio.NewReader(stdout).ReadBytes('\n'); line <- b }()
	select {
	case b := <-line:
		var ready struct {
			Endpoint string `json:"endpoint"`
		}
		if err = json.Unmarshal(b, &ready); err != nil {
			return errors.New("workload authority readiness failed")
		}
		a.endpoint = ready.Endpoint
	case <-time.After(5 * time.Second):
		return errors.New("workload readiness timeout")
	case <-ctx.Done():
		return ctx.Err()
	}
	a.controller, err = a.client("controller")
	return err
}

func (a *authority) client(label string) (*transport.Client, error) {
	c, err := security.LoadCredential(a.credentials[label])
	if err != nil {
		return nil, err
	}
	client, err := transport.NewClient(a.endpoint, c, time.Now)
	if err == nil {
		a.clients = append(a.clients, client)
	}
	return client, err
}

func (a *authority) stop(kill bool) error {
	for _, c := range a.clients {
		c.Close()
	}
	a.clients = nil
	if a.process == nil || a.process.Process == nil {
		return nil
	}
	var err error
	if kill {
		err = a.process.Process.Kill()
	} else {
		err = a.process.Process.Signal(syscall.SIGTERM)
	}
	done := make(chan error, 1)
	go func() { done <- a.process.Wait() }()
	var waited error
	select {
	case waited = <-done:
	case <-time.After(5 * time.Second):
		_ = a.process.Process.Kill()
		<-done
		a.process = nil
		return errors.New("workload authority shutdown exceeded five seconds")
	}
	a.process = nil
	if err != nil {
		return err
	}
	if !kill {
		return waited
	}
	return nil
}

func (a *authority) read(ctx context.Context, kind string, id *string) (wire.Response, error) {
	c, err := command(a.objective, "inspect", struct {
		ID     *string `json:"id"`
		Kind   string  `json:"kind"`
		Offset int     `json:"offset"`
	}{id, kind, 0})
	if err != nil {
		return wire.Response{}, err
	}
	return a.controller.Do(ctx, c)
}

func (a *authority) mutate(ctx context.Context, action string, payload any) (wire.Response, error) {
	view, err := a.read(ctx, "objective", nil)
	if err != nil {
		return wire.Response{}, err
	}
	var state struct {
		Objective store.Objective `json:"objective"`
	}
	if err = json.Unmarshal(view.Data, &state); err != nil {
		return wire.Response{}, err
	}
	c, err := command(a.objective, action, payload)
	if err != nil {
		return wire.Response{}, err
	}
	c.Incarnation, c.ExpectedVersion, c.BaseRevision = &view.Incarnation, state.Objective.Version, state.Objective.AcceptedRevision
	return a.controller.Do(ctx, c)
}

type round struct {
	Seed                   int64     `json:"seed"`
	Repetition             int       `json:"repetition"`
	Placement              string    `json:"placement"`
	Order                  []int     `json:"repair_order"`
	ProposalIDs            []string  `json:"proposal_ids"`
	CompositionIDs         []string  `json:"composition_ids"`
	RepairIDs              []string  `json:"repair_ids"`
	QueueMS                []float64 `json:"queue_ms"`
	ElapsedMS              float64   `json:"elapsed_ms"`
	VerifiedEditsPerSecond float64   `json:"verified_proposal_edits_per_second"`
	Conflicts              int       `json:"conflicts"`
	Repairs                []int     `json:"repairs_per_proposal"`
}

type report struct {
	Schema                       string    `json:"schema"`
	CommandMS                    []float64 `json:"command_ms"`
	CommandP50                   float64   `json:"command_p50_ms"`
	CommandP95                   float64   `json:"command_p95_ms"`
	CommandMax                   float64   `json:"command_max_ms"`
	DurableReceipts              int       `json:"durable_receipts_after_sigkill"`
	ReplayedReceipts             int       `json:"receipts_replayed_before_sigkill"`
	StaleIncarnationsRejected    int       `json:"stale_incarnations_rejected"`
	Rounds                       []round   `json:"rounds"`
	ManagedBytes                 int64     `json:"managed_bytes_after_shutdown"`
	ProposalRateTargetMet        bool      `json:"all_proposal_rounds_reached_acceptance_rate_target"`
	Passed                       bool      `json:"component_gates_passed"`
	GoverningAcceptanceQualified bool      `json:"governing_acceptance_throughput_qualified"`
	Failures                     []string  `json:"failures"`
	Limits                       string    `json:"limits"`
}

func main() {
	binary := flag.String("binary", "", "absolute compiled Codevium CLI")
	root := flag.String("root", "", "new private disposable authority")
	budgets := flag.String("budgets", "", "admitted budget JSON")
	output := flag.String("output", "", "sanitized result JSON")
	flag.Parse()
	r := report{Schema: "codevium.kernel-workload/v1", Failures: []string{}, Rounds: []round{},
		Limits: "Native TLS durable checkpoints and nonexecuted proposal composition only. Verified proposal edit rate is not governed promotion throughput. No RSS/CPU, full lifecycle/30-run, provider, arbitrary-code or scale qualification. Managed bytes use unique regular-file logical sizes after shutdown; pinned tools and the report outside the project are excluded."}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	err := execute(ctx, *binary, *root, *budgets, &r)
	if err != nil {
		r.Failures = append(r.Failures, err.Error())
	}
	r.Passed = len(r.Failures) == 0
	b, marshalErr := json.MarshalIndent(r, "", "  ")
	if marshalErr != nil {
		fmt.Fprintln(os.Stderr, marshalErr)
		os.Exit(1)
	}
	if err := os.WriteFile(*output, append(b, '\n'), 0600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if !r.Passed {
		fmt.Fprintln(os.Stderr, "workload failed; sanitized results retained")
		os.Exit(1)
	}
	fmt.Println("Native workload component gates passed; governed promotion throughput remains unqualified.")
}
