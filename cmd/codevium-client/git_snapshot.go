// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gonz0w/codevium/cmd/codevium-client/internal/gitsnapshot"
	"github.com/gonz0w/codevium/internal/localrelease"
	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

type gitSelection struct{ repo, commit, scanner string }

func gitFlags(f *flag.FlagSet) *gitSelection {
	g := new(gitSelection)
	f.StringVar(&g.repo, "repo", "", "absolute ordinary Git checkout")
	f.StringVar(&g.commit, "commit", "", "full pinned SHA-1 commit")
	f.StringVar(&g.scanner, "gitleaks", "", "trusted absolute Gitleaks executable")
	return g
}
func gitPlan(ctx context.Context, args []string, out, diagnostic io.Writer) error {
	f := flag.NewFlagSet("git-plan", flag.ContinueOnError)
	f.SetOutput(diagnostic)
	g := gitFlags(f)
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected Git selection")
	}
	plan, _, _, err := gitsnapshot.Inspect(ctx, g.repo, g.commit, g.scanner)
	if err != nil {
		return err
	}
	if err = json.NewEncoder(out).Encode(plan); err != nil {
		return err
	}
	if len(plan.Blockers) > 0 {
		return errors.New("snapshot import blocked")
	}
	return nil
}

type gitImport struct {
	session localSession
	key     string
	dir     string
}

func (g gitImport) id(label string) string { return source.ID("git-import-"+label, []byte(g.key))[:32] }

// Keep the first exact envelope, including its expiry. Changed scope, damaged
// state or an expired uncommitted operation must never trigger a new identity.
func (g gitImport) send(ctx context.Context, label, action, objective string, base *string, version int64, payload any) (wire.Response, error) {
	var zero wire.Response
	c, _, err := g.session.command(action, objective, nil, base, version, 0, payload)
	if err != nil {
		return zero, err
	}
	c.RequestID = g.id(label)
	path := filepath.Join(g.dir, c.RequestID+".json")
	saved, err := security.ReadPrivate(path, wire.MaxCommand)
	if err == nil {
		var original wire.Command
		if source.DecodeCanonical(saved, &original) != nil {
			return zero, errors.New("invalid import journal")
		}
		c.ExpiresUnix = original.ExpiresUnix
	} else if _, e := os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		return zero, err
	}
	body, err := source.Canonical(c)
	if err != nil {
		return zero, err
	}
	body, err = serverclient.PrepareWorkflowCommand(body)
	if err != nil {
		return zero, err
	}
	if saved == nil {
		if err = writePreparedClientFile(path, body); err != nil {
			return zero, err
		}
	} else if !bytes.Equal(body, saved) {
		return zero, errors.New("import selection changed")
	}
	result, err := g.session.client.WorkflowCommand(ctx, g.session.project, body)
	if err != nil {
		return zero, fmt.Errorf("import %s unresolved, retain journal: %w", c.RequestID, err)
	}
	if result.Response.Category != "ok" || result.CurrentIncarnation != g.session.incarnation {
		return zero, errors.New("import not acknowledged by selected deployment")
	}
	return result.Response, nil
}

// Record the exact content request before dispatch as well. A restart after
// the upload but before publication reuses the original receipt identity.
func (g gitImport) upload(ctx context.Context, body []byte) error {
	id := g.id("blob-" + source.ID("blob", body))
	path := filepath.Join(g.dir, id+".upload")
	expires := time.Now().Add(45 * time.Second).Unix()
	raw, err := security.ReadPrivate(path, 64)
	if err == nil {
		if source.DecodeCanonical(raw, &expires) != nil || expires <= 0 {
			return errors.New("invalid upload journal")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		raw, _ = source.Canonical(expires)
		if err = writePreparedClientFile(path, raw); err != nil {
			return err
		}
	} else {
		return err
	}
	s := g.session
	_, err = s.client.PutBlob(ctx, s.project, id, s.incarnation, expires, body)
	return err
}

func gitImportCommand(f *flag.FlagSet, work *string) func(context.Context, localSession) (any, error) {
	sel := gitFlags(f)
	digest := f.String("inventory", "", "reviewed inventory SHA-256")
	a := f.String("paths-a", ".", "first task paths")
	b := f.String("paths-b", ".", "second task paths")
	return func(ctx context.Context, s localSession) (any, error) {
		plan, tree, blobs, err := gitsnapshot.Inspect(ctx, sel.repo, sel.commit, sel.scanner)
		if err != nil {
			return nil, err
		}
		if len(plan.Blockers) > 0 || plan.Digest != *digest {
			return nil, errors.New("blocked snapshot or inventory changed; repeat git-plan")
		}
		pathsA, err := parsePaths(*a)
		if err != nil {
			return nil, err
		}
		pathsB, err := parsePaths(*b)
		if err != nil {
			return nil, err
		}
		if !filepath.IsAbs(*work) || filepath.Clean(*work) != *work || security.Private(filepath.Dir(*work), true) != nil {
			return nil, errors.New("absolute work path in private directory required")
		}
		for _, dir := range []string{s.state, filepath.Dir(*work)} {
			real, err := filepath.EvalSymlinks(dir)
			if err != nil || real != dir || real == sel.repo || strings.HasPrefix(real, sel.repo+string(filepath.Separator)) {
				return nil, errors.New("keep work and state outside the Git checkout")
			}
		}
		g := gitImport{session: s, key: s.incarnation + s.project + plan.Commit, dir: filepath.Join(s.state, "requests")}
		seed, change := g.id("seed"), g.id("change")
		deps, err := source.NewDependencies(source.Tree{}, tree, nil, nil)
		if err != nil {
			return nil, err
		}
		manifest, err := source.Canonical(tree)
		if err != nil {
			return nil, err
		}
		dep, err := source.Canonical(deps)
		if err != nil {
			return nil, err
		}
		treeID := source.ID("tree", manifest)
		revision, err := source.ObjectID("revision", source.Revision{ChangeID: change, Dependencies: deps, TreeID: treeID})
		if err != nil {
			return nil, err
		}
		w := localWork{revision, g.id("objective"), s.project, "codevium.local-work/v1", g.id("a"), g.id("b"), treeID}
		_, e := os.Lstat(*work)
		exists := !errors.Is(e, os.ErrNotExist)
		if exists {
			existing, err := loadWork(*work, s.project)
			if err != nil || existing != w {
				return nil, errors.New("unrelated or invalid work destination")
			}
		}
		if err = os.Mkdir(g.dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if security.Private(g.dir, true) != nil {
			return nil, errors.New("private import journal required")
		}
		type selection struct {
			Digest   string   `json:"inventory"`
			PathsA   []string `json:"paths_a"`
			PathsB   []string `json:"paths_b"`
			Deadline int64    `json:"deadline"`
		}
		path := filepath.Join(g.dir, g.id("selection")+".json")
		data, err := security.ReadPrivate(path, wire.MaxCommand)
		spec := selection{plan.Digest, pathsA, pathsB, time.Now().Add(2 * time.Hour).Unix()}
		if err == nil {
			var prior selection
			if source.DecodeCanonical(data, &prior) != nil {
				return nil, errors.New("invalid selection journal")
			}
			spec.Deadline = prior.Deadline
			body, _ := source.Canonical(spec)
			if !bytes.Equal(body, data) {
				return nil, errors.New("different paths or inventory for previously selected commit")
			}
		} else {
			raw, _ := source.Canonical(spec)
			if err = writePreparedClientFile(path, raw); err != nil {
				return nil, err
			}
		}
		deadline := spec.Deadline
		payload := map[string]any{"budget": 64, "deadline": deadline, "initial_task": checkpoint(g.id("seed-task"), "seed", []string{"."}, deadline)}
		if _, err = g.send(ctx, "start", "create-objective", seed, nil, 0, payload); err != nil {
			return nil, err
		}
		if _, err = os.Lstat(filepath.Join(g.dir, g.id("publish")+".json")); errors.Is(err, os.ErrNotExist) {
			for _, id := range source.PublicationBlobIDs(source.Tree{}, tree) {
				if err = g.upload(ctx, blobs[id]); err != nil {
					return nil, err
				}
			}
			for _, body := range [][]byte{manifest, dep} {
				if err = g.upload(ctx, body); err != nil {
					return nil, err
				}
			}
		}
		pub := serverclient.PublicationPayload{
			ChangeID: change, DependenciesBlob: source.ID("blob", dep),
			Intent:       "Git snapshot " + plan.Commit + " inventory sha256 " + plan.Digest,
			ManifestBlob: source.ID("blob", manifest), TreeID: treeID,
		}
		r, err := g.send(ctx, "publish", "publish-revision", seed, nil, 1, pub)
		if err != nil {
			return nil, err
		}
		var result struct {
			Revision string `json:"revision_id"`
		}
		if json.Unmarshal(r.Data, &result) != nil || result.Revision != revision {
			return nil, errors.New("import revision mismatch")
		}
		payload["initial_task"] = checkpoint(w.TaskA, "agent-a", pathsA, deadline)
		payload["second_task"] = checkpoint(w.TaskB, "agent-b", pathsB, deadline)
		if _, err = g.send(ctx, "tasks", "create-objective", w.Objective, &revision, 0, payload); err != nil {
			return nil, err
		}
		if !exists {
			raw, _ := source.Canonical(w)
			if err = writePreparedClientFile(*work, raw); err != nil {
				return nil, err
			}
		}
		return map[string]any{"commit": plan.Commit, "inventory_sha256": plan.Digest, "publication_receipt": r.RequestID, "work": w}, nil
	}
}

func gitExportCommand(f *flag.FlagSet, work *string) func(context.Context, localSession) (any, error) {
	out := f.String("out", "", "fresh absolute directory")
	scanner := f.String("gitleaks", "", "trusted absolute Gitleaks executable")
	request := f.String("receipt", "", "acceptance request ID")
	revision := f.String("revision", "", "accepted revision")
	return func(ctx context.Context, s localSession) (any, error) {
		if !source.ValidID(*request, 32) || !source.ValidID(*revision, 64) {
			return nil, errors.New("exact accepted revision and receipt required")
		}
		w, err := loadWork(*work, s.project)
		if err != nil {
			return nil, err
		}
		cert, err := localrelease.ReadCertificate(s.state)
		if err != nil {
			return nil, err
		}
		issuer, err := security.Identity(cert)
		key, ok := cert.PublicKey.(ed25519.PublicKey)
		if err != nil || !ok {
			return nil, errors.New("verifier certificate required")
		}
		_, proof, err := releaseEvidence(ctx, s, w, *revision, *request, key, issuer)
		if err != nil {
			return nil, err
		}
		_, body, err := s.command("inspect", w.Objective, nil, nil, 0, 0, inspectRevision(*revision))
		if err != nil {
			return nil, err
		}
		fetched, err := s.client.FetchScreenedRevision(ctx, s.project, body, *out, func(tree source.Tree, blobs map[string][]byte) error {
			id, err := source.ObjectID("tree", tree)
			if err != nil || id != proof.TreeID {
				return errors.New("signed tree mismatch")
			}
			return gitsnapshot.ScreenExport(ctx, *scanner, tree, blobs)
		})
		if err != nil {
			return nil, err
		}
		if fetched.TreeID != proof.TreeID || fetched.CurrentIncarnation != s.incarnation {
			return nil, errors.New("export differs from acceptance")
		}
		tree, blobs, err := source.ServerBounds(true).Snapshot(*out)
		if err != nil {
			return nil, err
		}
		id, err := source.ObjectID("tree", tree)
		if err != nil || id != proof.TreeID {
			return nil, errors.New("export changed during verification")
		}
		inventory, err := gitsnapshot.InventoryTree(tree, blobs)
		if err != nil {
			return nil, err
		}
		return map[string]any{"schema": "codevium.git-export/v1", "receipt": *request, "project": s.project, "revision": *revision, "tree": id, "inventory": inventory}, nil
	}
}
