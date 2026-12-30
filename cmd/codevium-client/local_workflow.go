// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

type installation struct {
	Project     string            `json:"project"`
	Incarnation string            `json:"incarnation"`
	Profiles    map[string]string `json:"profiles"`
	Server      string            `json:"server"`
}

const singleWork = "codevium.local-go-work/v1"

type localWork struct {
	Baseline  string `json:"baseline"`
	Objective string `json:"objective"`
	Project   string `json:"project"`
	Schema    string `json:"schema"`
	TaskA     string `json:"task_a"`
	TaskB     string `json:"task_b"`
	Tree      string `json:"tree"`
}

type localSession struct {
	client                      *serverclient.Client
	state, project, incarnation string
}

func openLocal(state, role string) (localSession, error) {
	var install installation
	if !filepath.IsAbs(state) || filepath.Clean(state) != state || security.Private(state, true) != nil {
		return localSession{}, errors.New("absolute installed private state directory required")
	}
	raw, err := security.ReadPrivate(filepath.Join(state, "installation.json"), wire.MaxCommand)
	if err != nil || source.DecodeCanonical(raw, &install) != nil || !source.ValidID(install.Project, 32) ||
		!source.ValidID(install.Incarnation, 64) || install.Profiles[role] != filepath.Join(state, role+".json") {
		return localSession{}, errors.New("invalid local deployment or role")
	}
	client, err := serverclient.Open(install.Profiles[role])
	if err != nil {
		return localSession{}, err
	}
	return localSession{client, state, install.Project, install.Incarnation}, nil
}

func (s localSession) command(action, objective string, task, base *string, version, epoch int64, payload any) (wire.Command, []byte, error) {
	id, err := source.NewID()
	if err != nil {
		return wire.Command{}, nil, err
	}
	data, err := source.Canonical(payload)
	if err != nil {
		return wire.Command{}, nil, err
	}
	command := wire.Command{Action: action, BaseRevision: base, ExpiresUnix: time.Now().Add(45 * time.Second).Unix(),
		ExpectedVersion: version, Incarnation: &s.incarnation, ObjectiveID: &objective, Payload: data,
		RequestID: id, Schema: "codevium.commands/v1", TaskID: task, WorkerEpoch: epoch}
	draft, err := source.Canonical(command)
	if err != nil {
		return command, nil, err
	}
	body, err := serverclient.PrepareWorkflowCommand(draft)
	return command, body, err
}

func (s localSession) send(ctx context.Context, action, objective string, task, base *string, version, epoch int64, payload any) (wire.Response, error) {
	c, body, err := s.command(action, objective, task, base, version, epoch, payload)
	if err != nil {
		return wire.Response{}, err
	}
	if action != "inspect" {
		dir := filepath.Join(s.state, "requests")
		if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return wire.Response{}, err
		}
		if err := writePreparedClientFile(filepath.Join(dir, c.RequestID+".json"), body); err != nil {
			return wire.Response{}, err
		}
	}
	result, err := s.client.WorkflowCommand(ctx, s.project, body)
	if err != nil {
		if action == "publish-revision" {
			return wire.Response{}, fmt.Errorf("publication receipt %s requires recovery: %w", c.RequestID, err)
		}
		return wire.Response{}, fmt.Errorf("%s: %w", action, err)
	}
	return result.Response, nil
}

func (s localSession) upload(ctx context.Context, body []byte) (string, error) {
	id, err := source.NewID()
	if err != nil {
		return "", err
	}
	_, err = s.client.PutBlob(ctx, s.project, id, s.incarnation, time.Now().Add(45*time.Second).Unix(), body)
	return source.ID("blob", body), err
}

func (s localSession) publish(ctx context.Context, objective string, task, base *string, version, epoch int64,
	before, tree source.Tree, blobs map[string][]byte, reads []string, intent string) (string, error) {
	deps, err := source.NewDependencies(before, tree, reads, nil)
	if err != nil {
		return "", err
	}
	for _, id := range source.PublicationBlobIDs(before, tree) {
		if _, err := s.upload(ctx, blobs[id]); err != nil {
			return "", err
		}
	}
	rawTree, err := source.Canonical(tree)
	if err != nil {
		return "", err
	}
	manifest, err := s.upload(ctx, rawTree)
	if err != nil {
		return "", err
	}
	rawDeps, err := source.Canonical(deps)
	if err != nil {
		return "", err
	}
	dependencies, err := s.upload(ctx, rawDeps)
	if err != nil {
		return "", err
	}
	change, err := source.NewID()
	if err != nil {
		return "", err
	}
	treeID := source.ID("tree", rawTree)
	payload := serverclient.PublicationPayload{ChangeID: change, DependenciesBlob: dependencies,
		Intent: intent, ManifestBlob: manifest, ParentID: base, TreeID: treeID}
	r, err := s.send(ctx, "publish-revision", objective, task, base, version, epoch, payload)
	if err != nil {
		return "", err
	}
	id, err := source.ObjectID("revision", source.Revision{ChangeID: change, Dependencies: deps, ParentID: base, TreeID: treeID})
	var result struct {
		RevisionID string `json:"revision_id"`
	}
	if err != nil || json.Unmarshal(r.Data, &result) != nil || result.RevisionID != id {
		return "", fmt.Errorf("publication receipt %s returned a different revision", r.RequestID)
	}
	return id, nil
}

func checkpoint(id, role string, paths []string, deadline int64) map[string]any {
	return map[string]any{"id": id, "checkpoint": map[string]any{
		"candidate": nil, "context": map[string]string{"role": role}, "reads": []any{}, "role": role,
		"schema": "codevium.checkpoint/v1", "grant": map[string]any{
			"actions": []string{"checkpoint", "claim", "heartbeat", "inspect", "publish-revision"},
			"paths":   paths, "budget": 16, "deadline": deadline,
		},
	}}
}

func parsePaths(value string) ([]string, error) {
	paths := strings.Split(value, ",")
	slices.Sort(paths)
	for index, path := range paths {
		if path != "." && !source.ValidPath(path) || index > 0 && path == paths[index-1] {
			return nil, errors.New("paths must be distinct repository-relative names")
		}
	}
	return paths, nil
}

func onboard(ctx context.Context, s localSession, dir, pathA, pathB, destination string, single bool) (localWork, error) {
	var work localWork
	if !filepath.IsAbs(destination) || filepath.Clean(destination) != destination || security.Private(filepath.Dir(destination), true) != nil {
		return work, errors.New("fresh work file needs an absolute path and private parent")
	}
	if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		return work, errors.New("work file already exists or is unavailable")
	}
	pathsA, err := parsePaths(pathA)
	if err != nil {
		return work, err
	}
	pathsB, err := parsePaths(pathB)
	if err != nil {
		return work, err
	}
	tree, blobs, err := source.ServerBounds(true).Snapshot(dir)
	if err != nil || len(tree) == 0 {
		return work, errors.New("nonempty clean source snapshot required")
	}
	var ids [5]string
	for i := range ids {
		ids[i], err = source.NewID()
		if err != nil {
			return work, err
		}
	}
	seed, seedTask, objective, a, b := ids[0], ids[1], ids[2], ids[3], ids[4]
	deadline := time.Now().Add(2 * time.Hour).Unix()
	payload := map[string]any{"budget": 64, "deadline": deadline, "initial_task": checkpoint(seedTask, "seed", []string{"."}, deadline)}
	if _, err := s.send(ctx, "create-objective", seed, nil, nil, 0, 0, payload); err != nil {
		return work, err
	}
	base, err := s.publish(ctx, seed, nil, nil, 1, 0, source.Tree{}, tree, blobs, nil, "Import repository baseline")
	if err != nil {
		return work, err
	}
	payload["initial_task"] = checkpoint(a, "agent-a", pathsA, deadline)
	schema := "codevium.local-work/v1"
	if single {
		b = ""
		schema = singleWork
	} else {
		payload["second_task"] = checkpoint(b, "agent-b", pathsB, deadline)
	}
	if _, err := s.send(ctx, "create-objective", objective, nil, &base, 0, 0, payload); err != nil {
		return work, err
	}
	treeID, err := source.ObjectID("tree", tree)
	if err != nil {
		return work, err
	}
	work = localWork{base, objective, s.project, schema, a, b, treeID}
	body, err := source.Canonical(work)
	if err != nil {
		return work, err
	}
	return work, writePreparedClientFile(destination, body)
}

func loadWork(path, project string) (localWork, error) {
	var w localWork
	raw, err := security.ReadPrivate(path, wire.MaxCommand)
	if err != nil || source.DecodeCanonical(raw, &w) != nil || !(w.Schema == "codevium.local-work/v1" && source.ValidID(w.TaskB, 32) || w.Schema == singleWork && w.TaskB == "") ||
		w.Project != project || !source.ValidID(w.Baseline, 64) || !source.ValidID(w.Tree, 64) ||
		!source.ValidID(w.Objective, 32) || !source.ValidID(w.TaskA, 32) || w.TaskA == w.TaskB {
		return w, errors.New("invalid saved local work file")
	}
	return w, nil
}

func propose(ctx context.Context, s localSession, w localWork, role, dir, baseDir, readPaths, intent, repair, resumeClaim string) (string, error) {
	before, _, err := source.ServerBounds(true).Snapshot(baseDir)
	if err != nil {
		return "", err
	}
	treeID, err := source.ObjectID("tree", before)
	if err != nil || treeID != w.Tree {
		return "", errors.New("baseline directory differs from the shared revision")
	}
	tree, blobs, err := source.ServerBounds(true).Snapshot(dir)
	if err != nil {
		return "", err
	}
	if slices.EqualFunc(before, tree, func(a, b source.Entry) bool {
		return a.Kind == b.Kind && a.Path == b.Path && a.Mode == b.Mode &&
			(a.Blob == nil && b.Blob == nil || a.Blob != nil && b.Blob != nil && *a.Blob == *b.Blob)
	}) {
		return "", errors.New("proposal has no source changes")
	}
	var reads []string
	if readPaths != "" {
		reads, err = parsePaths(readPaths)
		if err != nil {
			return "", err
		}
	}
	if w.Schema == singleWork && (role != "agent-a" || repair != "") {
		return "", errors.New("single Go work requires original agent A task")
	}
	task := w.TaskA
	if role == "agent-b" {
		task = w.TaskB
	}
	if repair != "" {
		task, role = repair, "repair"
		if resumeClaim == "" {
			inspection, inspectErr := s.send(ctx, "inspect", w.Objective, nil, nil, 0, 0, map[string]any{"id": task, "kind": "task", "offset": 0})
			if inspectErr != nil {
				return "", inspectErr
			}
			if inspection.Incarnation != s.incarnation {
				return "", errors.New("repair observation belongs to another deployment")
			}
			if err := serverclient.CheckReadyRepair(inspection, w.Objective, task, w.Baseline); err != nil {
				return "", err
			}
		}
	}
	var lease wire.Response
	if resumeClaim != "" {
		lease, err = resumeLocalClaim(ctx, s, w, task, role, resumeClaim)
	} else {
		lease, err = s.send(ctx, "claim", w.Objective, &task, &w.Baseline, 1, 0, struct{}{})
	}
	if err != nil {
		return "", err
	}
	var owned struct {
		OwnerEpoch     int64   `json:"owner_epoch"`
		State          string  `json:"state"`
		SourceRevision *string `json:"source_revision"`
	}
	if json.Unmarshal(lease.Data, &owned) != nil || owned.State != "owned" || owned.OwnerEpoch < 1 ||
		owned.SourceRevision == nil || *owned.SourceRevision != w.Baseline {
		return "", errors.New("unexpected task lease")
	}
	return s.publish(ctx, w.Objective, &task, &w.Baseline, lease.Versions.Task, owned.OwnerEpoch, before, tree, blobs, reads, intent)
}

func inspectRevision(id string) map[string]any {
	return map[string]any{"id": id, "kind": "revision", "offset": 0}
}

func runLocalWorkflow(ctx context.Context, args []string, out, diagnostic io.Writer) error {
	if len(args) == 0 {
		return errors.New("use codevium-client local git-import|git-export|onboard|status|task-status|claim|checkpoint|propose|recover-proposal|validate|checkout|release|verify-acceptance")
	}
	mode := args[0]
	f := flag.NewFlagSet("local "+mode, flag.ContinueOnError)
	f.SetOutput(diagnostic)
	state := f.String("state", "", "absolute installed local state directory")
	work := f.String("work", "", "private work file (new for onboard)")
	project := f.String("project", "", "explicit project ID for workstation operations")
	profile := f.String("config", "", "workstation mTLS profile in a private role directory")
	incarnation := f.String("incarnation", "", "pinned workstation service incarnation")
	var action func(context.Context, localSession) (any, error)
	role := "controller"
	switch mode {
	case "git-import":
		action = gitImportCommand(f, work)
	case "git-export":
		role = "verifier"
		action = gitExportCommand(f, work)
	case "onboard":
		single := f.Bool("single-go", false, "create one reviewed Go suite task")
		dir := f.String("source", "", "clean Go project directory")
		a := f.String("paths-a", ".", "comma-separated allowed paths for agent A")
		b := f.String("paths-b", ".", "comma-separated allowed paths for agent B")
		action = func(ctx context.Context, s localSession) (any, error) {
			if *single && *b != "." {
				return nil, errors.New("single work excludes paths-b")
			}
			return onboard(ctx, s, *dir, *a, *b, *work, *single)
		}
	case "task-status":
		agent := f.String("agent", "", "task slot agent-a or agent-b")
		repair := f.String("repair", "", "repair task ID returned by validation")
		caller := f.String("as", "controller", "installed client role")
		receipt := f.String("receipt", "", "optional publication request for this agent")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		if (*agent != "agent-a" && *agent != "agent-b") || !slices.Contains([]string{"controller", "agent-a", "agent-b", "verifier"}, *caller) {
			return errors.New("invalid task or client role")
		}
		if err := validateRepairFlag(f, *repair); err != nil {
			return err
		}
		role = *caller
		action = func(ctx context.Context, s localSession) (any, error) {
			w, err := loadWork(*work, s.project)
			if err != nil {
				return nil, err
			}
			id := w.TaskA
			if *agent == "agent-b" {
				if w.TaskB == "" {
					return nil, errors.New("no second task")
				}
				id = w.TaskB
			}
			if *repair != "" {
				id = *repair
			}
			r, err := s.send(ctx, "inspect", w.Objective, nil, nil, 0, 0, map[string]any{"kind": "task", "id": id, "offset": 0})
			if err != nil {
				return nil, err
			}
			var task struct {
				Task       string `json:"task_id"`
				Baseline   string `json:"source_revision"`
				Objective  string `json:"objective_id"`
				Version    int64  `json:"version"`
				Checkpoint struct {
					Role string `json:"role"`
				} `json:"checkpoint"`
			}
			if r.Incarnation != s.incarnation || r.Category != "ok" || json.Unmarshal(r.Data, &task) != nil || task.Task != id || task.Baseline != w.Baseline || task.Objective != w.Objective || task.Version < 1 || task.Version != r.Versions.Task || (*repair != "" && task.Checkpoint.Role != "repair") {
				return nil, errors.New("task observation is unverified")
			}
			var result *recoveredProposal
			if *receipt != "" {
				if !source.ValidID(*receipt, 32) || role != *agent {
					return nil, errors.New("select original publishing agent and request")
				}
				proof, err := recoverLocalProposal(ctx, s, w, role, *repair, *receipt)
				if err != nil {
					return nil, err
				}
				result = &proof
			}
			return map[string]any{"project": s.project, "baseline": w.Baseline, "task": json.RawMessage(r.Data), "publication": result}, nil
		}
	case "status":
		action = func(ctx context.Context, s localSession) (any, error) {
			w, err := loadWork(*work, s.project)
			if err != nil {
				return nil, err
			}
			return inspectLocalObjective(ctx, s, w)
		}
	case "claim", "checkpoint":
		var expired bool
		var receipt, progress string
		if mode == "claim" {
			f.BoolVar(&expired, "expired", false, "reclaim your expired assignment after inspecting its current fence")
		} else {
			f.StringVar(&receipt, "resume-claim", "", "latest claim or checkpoint request ID")
			f.StringVar(&progress, "progress", "", "non-secret progress summary (1-512 bytes)")
		}
		agent := f.String("agent", "", "agent-a or agent-b")
		repair := f.String("repair", "", "repair task ID returned by validation")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		if *agent != "agent-a" && *agent != "agent-b" {
			return errors.New("--agent must be agent-a or agent-b")
		}
		if err := validateRepairFlag(f, *repair); err != nil {
			return err
		}
		role = *agent
		action = func(ctx context.Context, s localSession) (any, error) {
			w, err := loadWork(*work, s.project)
			if err != nil {
				return nil, err
			}
			if mode == "checkpoint" {
				return checkpointLocalTask(ctx, s, w, role, *repair, receipt, progress)
			}
			return claimLocalTask(ctx, s, w, role, *repair, expired)
		}
	case "propose":
		agent := f.String("agent", "", "agent-a or agent-b")
		dir := f.String("source", "", "edited clean Go project directory")
		base := f.String("baseline", "", "unchanged shared base directory")
		reads := f.String("reads", "", "comma-separated source dependency paths")
		intent := f.String("intent", "Publish agent change", "change intent")
		repair := f.String("repair", "", "repair task ID returned by validation")
		resumeClaim := f.String("resume-claim", "", "latest claim or checkpoint request ID for interruption before publication; resolve any sent publication by its original request receipt")
		action = func(ctx context.Context, s localSession) (any, error) {
			w, err := loadWork(*work, s.project)
			if err != nil {
				return nil, err
			}
			revision, err := propose(ctx, s, w, *agent, *dir, *base, *reads, *intent, *repair, *resumeClaim)
			return map[string]string{"revision": revision}, err
		}
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		if *agent != "agent-a" && *agent != "agent-b" {
			return errors.New("--agent must be agent-a or agent-b")
		}
		if err := validateRepairFlag(f, *repair); err != nil {
			return err
		}
		resumeSpecified := false
		f.Visit(func(option *flag.Flag) {
			if option.Name == "resume-claim" {
				resumeSpecified = true
			}
		})
		if resumeSpecified && !source.ValidID(*resumeClaim, 32) {
			return errors.New("--resume-claim requires a claim request ID")
		}
		role = *agent
	case "recover-proposal":
		agent := f.String("agent", "", "agent-a or agent-b used for the original publication")
		receipt := f.String("receipt", "", "original publication request ID")
		repair := f.String("repair", "", "original repair task ID")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		if *agent != "agent-a" && *agent != "agent-b" {
			return errors.New("--agent must be agent-a or agent-b")
		}
		if !source.ValidID(*receipt, 32) {
			return errors.New("original publication request ID required")
		}
		if err := validateRepairFlag(f, *repair); err != nil {
			return err
		}
		role = *agent
		action = func(ctx context.Context, s localSession) (any, error) {
			w, err := loadWork(*work, s.project)
			if err != nil {
				return nil, err
			}
			return recoverLocalProposal(ctx, s, w, role, *repair, *receipt)
		}
	case "validate":
		action = localValidationCommand(f, work)
	case "release":
		action = localReleaseCommand(f, work)
	case "verify-acceptance":
		role = "verifier"
		action = localAcceptanceCommand(f, work)
	case "checkout":
		id := f.String("revision", "", "revision identity")
		commit := f.String("import-commit", "", "Git snapshot commit for initial baseline only")
		dir := f.String("out", "", "new absolute output directory")
		action = func(ctx context.Context, s localSession) (any, error) {
			w, err := loadWork(*work, s.project)
			if err != nil {
				return nil, err
			}
			objective := w.Objective
			if *commit != "" {
				g := gitImport{key: s.incarnation + s.project + *commit}
				if !source.ValidID(*commit, 40) || *id != w.Baseline || g.id("objective") != w.Objective {
					return nil, errors.New("selected commit does not match imported baseline")
				}
				objective = g.id("seed")
			}
			_, body, err := s.command("inspect", objective, nil, nil, 0, 0, inspectRevision(*id))
			if err != nil {
				return nil, err
			}
			return s.client.FetchLocalRevision(ctx, s.project, body, *dir)
		}
	default:
		return errors.New("use codevium-client local git-import|git-export|onboard|status|task-status|claim|checkpoint|propose|recover-proposal|validate|checkout|release|verify-acceptance")
	}
	if !f.Parsed() {
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
	}
	if *work == "" || f.NArg() != 0 {
		return errors.New("work file required")
	}
	if *project != "" && (!source.ValidID(*project, 32) || !slices.Contains([]string{"git-import", "git-export", "onboard", "status", "task-status", "claim", "checkpoint", "propose", "recover-proposal", "checkout"}, mode)) {
		return errors.New("invalid or unsupported project selection")
	}
	var session localSession
	if *profile != "" {
		dir := filepath.Dir(*profile)
		if *state != "" || *project == "" || !source.ValidID(*incarnation, 64) || !filepath.IsAbs(*profile) || filepath.Clean(*profile) != *profile || security.Private(dir, true) != nil {
			return errors.New("workstation requires private absolute --config, --project and --incarnation without --state")
		}
		client, err := serverclient.Open(*profile)
		if err != nil {
			return err
		}
		session = localSession{client, dir, *project, *incarnation}
	} else {
		if *state == "" || *incarnation != "" {
			return errors.New("local --state or workstation --config required")
		}
		var err error
		session, err = openLocal(*state, role)
		if err != nil {
			return err
		}
		if *project != "" {
			session.project = *project
		}
	}
	defer session.client.Close()
	result, err := action(ctx, session)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func validateRepairFlag(f *flag.FlagSet, repair string) error {
	specified := false
	f.Visit(func(option *flag.Flag) {
		if option.Name == "repair" {
			specified = true
		}
	})
	if specified && !source.ValidID(repair, 32) {
		return errors.New("invalid repair task ID")
	}
	return nil
}
