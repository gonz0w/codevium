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
	"syscall"

	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/source"
)

func run(ctx context.Context, args []string, out, diagnostic io.Writer) error {
	if len(args) > 0 && args[0] == "console" {
		return runConsole(ctx, args[1:], out, diagnostic)
	}
	if len(args) > 0 && args[0] == "git-plan" {
		return gitPlan(ctx, args[1:], out, diagnostic)
	}
	if len(args) > 0 && args[0] == "local" {
		return runLocalWorkflow(ctx, args[1:], out, diagnostic)
	}
	if len(args) > 0 && args[0] == "prepare-profile" {
		return prepareProfile(args[1:], out, diagnostic)
	}
	if len(args) > 0 && args[0] == "prepare-workflow" {
		return prepareWorkflow(args[1:], out, diagnostic)
	}
	if len(args) > 0 && args[0] == "prepare-revision" {
		return prepare(args[1:], out, diagnostic)
	}
	if len(args) == 0 {
		return errors.New("use codevium-client git-plan|prepare-revision|prepare-workflow|prepare-profile, or projects|project|receipt|blob|upload|workflow|fetch-revision|worker-result|worker-artifact --config PRIVATE_FILE")
	}
	mode := args[0]
	if mode != "project" && mode != "projects" && mode != "receipt" && mode != "blob" && mode != "upload" && mode != "workflow" && mode != "fetch-revision" && mode != "worker-result" && mode != "worker-artifact" {
		return errors.New("unsupported client command")
	}
	f := flag.NewFlagSet(mode, flag.ContinueOnError)
	f.SetOutput(diagnostic)
	path := f.String("config", "", "private production mTLS client configuration")
	var project, identity, after *string
	var limit *int
	var file, incarnation *string
	var destination *string
	var expires *int64
	var job, digest, profile *string
	switch mode {
	case "project":
		project = f.String("project", "", "project ID")
	case "projects":
		limit = f.Int("limit", 16, "page size 1..32")
		after = f.String("after", "", "last project ID")
	case "receipt":
		project = f.String("project", "", "project ID")
		identity = f.String("request", "", "original request ID")
	case "blob":
		project = f.String("project", "", "project ID")
		identity = f.String("id", "", "canonical blob ID; verified binary bytes go to stdout")
	case "upload":
		project = f.String("project", "", "project ID")
		identity = f.String("request", "", "original request ID; retain before upload")
		incarnation = f.String("incarnation", "", "observed current server incarnation")
		expires = f.Int64("expires-unix", 0, "original deadline; server requires DB now < deadline <= DB now+60s")
		file = f.String("file", "", "explicit regular source/content file, at most 32 MiB")
	case "worker-result", "worker-artifact":
		project = f.String("project", "", "original project ID")
		job = f.String("job", "", "saved original JobID")
		digest = f.String("job-digest", "", "saved original Job digest")
		profile = f.String("profile", "", "saved original profile ID")
	case "workflow", "fetch-revision":
		project = f.String("project", "", "original project ID")
		help := "private canonical saved first-workflow command; no automatic retry"
		if mode == "fetch-revision" {
			help = "private canonical saved revision inspection; no application retry"
		}
		file = f.String("command-file", "", help)
		if mode == "fetch-revision" {
			destination = f.String("out", "", "fresh absolute private directory for verified source")
		}
	}
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if *path == "" || f.NArg() != 0 {
		return errors.New("private --config required; positional arguments unsupported")
	}
	if mode == "project" && !source.ValidID(*project, 32) {
		return errors.New("project ID required")
	}
	if mode == "fetch-revision" && *destination == "" {
		return errors.New("explicit fresh --out directory required")
	}
	var upload []byte
	if mode == "upload" {
		var err error
		upload, err = readUploadFile(*file)
		if err != nil {
			return err
		}
	}
	var command []byte
	if mode == "workflow" || mode == "fetch-revision" {
		var err error
		command, err = readWorkflowFile(*file)
		if err != nil {
			return err
		}
	}
	client, err := serverclient.Open(*path)
	if err != nil {
		return err
	}
	defer client.Close()
	switch mode {
	case "project":
		after := ""
		for {
			page, inc, err := client.Projects(ctx, 32, after)
			if err != nil {
				return err
			}
			for _, p := range page.Projects {
				if p.ID == *project {
					return json.NewEncoder(out).Encode(map[string]any{"current_incarnation": inc, "project": p})
				}
			}
			if page.NextCursor == nil || *page.NextCursor <= after {
				return errors.New("project unavailable")
			}
			after = *page.NextCursor
		}
	case "projects":
		page, inc, err := client.Projects(ctx, *limit, *after)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(struct {
			Incarnation string                   `json:"current_incarnation"`
			Page        serverclient.ProjectPage `json:"page"`
		}{inc, page})
	case "receipt":
		receipt, inc, err := client.Receipt(ctx, *project, *identity)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(struct {
			Incarnation string               `json:"current_incarnation"`
			Receipt     serverclient.Receipt `json:"receipt"`
		}{inc, receipt})
	case "blob":
		body, _, err := client.Blob(ctx, *project, *identity)
		if err != nil {
			return err
		}
		n, err := out.Write(body)
		if err == nil && n != len(body) {
			err = io.ErrShortWrite
		}
		return err
	case "upload":
		result, err := client.PutBlob(ctx, *project, *identity, *incarnation, *expires, upload)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	case "worker-result":
		result, err := client.WorkerResult(ctx, *project, *job, *digest, *profile)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	case "worker-artifact":
		return retrieveWorkerArtifact(ctx, client, *project, *job, *digest, *profile, out)
	case "fetch-revision":
		return retrieveRevision(ctx, client, *project, command, *destination, out)
	case "workflow":
		result, err := client.WorkflowCommand(ctx, *project, command)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	return errors.New("unsupported client command")
}

func prepare(args []string, out, diagnostic io.Writer) error {
	f := flag.NewFlagSet("prepare-revision", flag.ContinueOnError)
	f.SetOutput(diagnostic)
	p := serverclient.Preparation{}
	f.StringVar(&p.ChangeID, "change", "", "explicit native change ID")
	f.StringVar(&p.Intent, "intent", "", "bounded change intent")
	f.StringVar(&p.SourceDirectory, "source", "", "explicit production source snapshot directory")
	f.StringVar(&p.OutputDirectory, "output", "", "new private output directory outside source")
	f.StringVar(&p.ParentDirectory, "parent-source", "", "exact prior source directory, paired with parent revision")
	f.StringVar(&p.ParentRevisionFile, "parent-revision", "", "canonical prior revision file; paired with parent source")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("positional arguments unsupported")
	}
	result, err := serverclient.PrepareRevision(p)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func readUploadFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("explicit regular upload file required")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 32<<20 {
		return nil, errors.New("upload file must be regular and at most 32 MiB")
	}
	b, err := io.ReadAll(io.LimitReader(f, (32<<20)+1))
	if err != nil || len(b) > 32<<20 {
		return nil, errors.New("upload file unavailable or oversized")
	}
	return b, nil
}
func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
