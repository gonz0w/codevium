// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
	"github.com/gonz0w/codevium/internal/wire"
)

type suiteInputs struct {
	docker, image, pkg, check, reviewed string
	test                                []byte
}

func (s *suiteInputs) flags(f *flag.FlagSet) {
	f.StringVar(&s.docker, "docker", "", "absolute trusted Docker CLI for the local Unix socket")
	f.StringVar(&s.image, "go-image", "", "reviewed local sha256 image ID")
	f.StringVar(&s.pkg, "go-package", "", "module-relative regression package directory")
	f.StringVar(&s.check, "go-check", "", "private controller Go test file")
	f.StringVar(&s.reviewed, "reviewed-source", "", "reviewed proposal checkout")
}

func (s *suiteInputs) manifest(issuer, scope string, key []byte) (validation.Manifest, error) {
	var zero validation.Manifest
	if !filepath.IsAbs(s.docker) || !filepath.IsAbs(s.check) || !filepath.IsAbs(s.reviewed) || !strings.HasPrefix(s.image, "sha256:") {
		return zero, errors.New("absolute Docker, check and reviewed source paths and image ID required")
	}
	docker, err := filepath.EvalSymlinks(s.docker)
	if err != nil {
		return zero, err
	}
	s.docker = docker
	digest, err := fileSHA(docker)
	if err != nil {
		return zero, err
	}
	s.test, err = security.ReadPrivate(s.check, wire.MaxCommand)
	if err != nil || len(s.test) == 0 {
		return zero, errors.New("private regression required")
	}
	tree, _, err := source.ServerBounds(true).Snapshot(s.reviewed)
	if err != nil {
		return zero, err
	}
	id, err := source.ObjectID("tree", tree)
	if err != nil {
		return zero, err
	}
	return validation.NewGoSuite(validation.GoSuite{Docker: digest, Image: strings.TrimPrefix(s.image, "sha256:"), Package: s.pkg, Test: validation.Raw(s.test), Tree: id}, issuer, scope, key)
}

func suiteSource(m validation.Manifest, tree source.Tree, blobs map[string][]byte, test []byte, dir string) (string, error) {
	id, err := source.ObjectID("tree", tree)
	if err != nil || m.Profile != validation.GoTestProfile || m.Check() != nil || !m.AllowsComposition(id) || validation.Raw(test) != m.Suite.Test {
		return "", errors.New("reviewed Go inputs changed")
	}
	var module string
	for _, e := range tree {
		if e.Kind == "directory" {
			continue
		}
		if e.Kind != "file" || e.Blob == nil {
			return "", errors.New("regular Go suite inputs required")
		}
		if e.Path == "go.mod" {
			line, _, _ := strings.Cut(string(blobs[*e.Blob]), "\n")
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[0] == "module" {
				module = fields[1]
			}
		}
	}
	if module == "" {
		return "", errors.New("first line of go.mod must declare the module")
	}
	if err := source.ServerBounds(true).Populate(dir, tree, blobs); err != nil {
		return "", err
	}
	f, err := os.OpenFile(filepath.Join(dir, m.Suite.Package, validation.ContractFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return "", err
	}
	_, err = f.Write(test)
	return module + "/" + m.Suite.Package, errors.Join(err, f.Close())
}

// Require a complete uncached run of the named controller test in its exact
// package. Other packages may legitimately have no test files.
func suitePassed(data []byte, pkg string) bool { return suiteFinished(data, pkg, "pass") }

func suiteFinished(data []byte, pkg, expected string) bool {
	active := map[string]bool{}
	running, observed, complete := false, false, false
	if !bytes.HasSuffix(data, []byte("\n")) {
		return false
	}
	for line := range bytes.Lines(data) {
		var e struct{ Action, Package, Test, Output string }
		if json.Unmarshal(line, &e) != nil || strings.Contains(e.Output, "(cached)") {
			return false
		}
		if e.Action == "build-output" {
			continue
		}
		if e.Package == "" || e.Action == "build-fail" || e.Action == "fail" && (expected != "fail" || e.Package != pkg || e.Test != "" && e.Test != validation.ContractTest) {
			return false
		}
		if e.Action == "start" {
			if _, seen := active[e.Package]; seen {
				return false
			}
			active[e.Package] = true
			continue
		}
		if !active[e.Package] {
			return false
		}
		if e.Test == "" {
			switch e.Action {
			case "pass", "skip", "fail":
				active[e.Package] = false
				if e.Package == pkg {
					if !observed || e.Action != expected {
						return false
					}
					complete = true
				}
			case "output":
			default:
				return false
			}
		} else if e.Package == pkg && strings.HasPrefix(e.Test, validation.ContractTest+"/") && e.Action == "skip" {
			return false
		} else if e.Package == pkg && e.Test == validation.ContractTest {
			switch e.Action {
			case "run":
				if running || observed {
					return false
				}
				running = true
			case expected:
				if !running {
					return false
				}
				running = false
				observed = true
			case "output":
			default:
				return false
			}
		}
	}
	for _, open := range active {
		if open {
			return false
		}
	}
	return complete
}

type suiteOutput struct{ buf bytes.Buffer }

func (o *suiteOutput) Write(p []byte) (int, error) {
	if len(p) > 4<<20-o.buf.Len() {
		return 0, errors.New("suite output limit")
	}
	return o.buf.Write(p)
}

func (s suiteInputs) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, s.docker, append([]string{"--host=unix:///var/run/docker.sock"}, args...)...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/var/empty"}
	cmd.WaitDelay = 2 * time.Second
	return cmd
}

func suiteArgs(m validation.Manifest, dir, name string) []string {
	args := []string{"run", "--rm", "--name", name, "--pull=never", "--network=none", "--platform", m.Tool.Platform, "--cpus=2", "--memory=2048m", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--mount", "type=bind,src=" + dir + ",dst=/workspace,readonly", "--workdir", "/workspace"}
	for _, e := range m.Environment {
		args = append(args, "--env", e)
	}
	args = append(args, "--entrypoint", m.Tool.Binary, "sha256:"+m.Suite.Image)
	return append(args, m.Tool.Argv...)
}

func (s suiteInputs) run(ctx context.Context, m validation.Manifest, view localComposition, blobs map[string][]byte, dir string) ([]byte, error) {
	if len(view.Composition.Members) != 1 || !filepath.IsAbs(dir) || strings.ContainsAny(dir, ",\"\n\r") {
		return nil, errors.New("invalid Go suite selection or directory")
	}
	pkg, err := suiteSource(m, view.Tree, blobs, s.test, dir)
	if err != nil {
		return nil, err
	}
	id, err := source.NewID()
	if err != nil {
		return nil, err
	}
	name := "codevium-" + id
	if pin, err := fileSHA(s.docker); err != nil || pin != m.Suite.Docker {
		return nil, errors.New("trusted Docker input changed")
	}
	run, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var output suiteOutput
	cmd := s.command(run, suiteArgs(m, dir, name)...)
	cmd.Stdout = &output
	err = cmd.Run()
	cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	if err != nil {
		// The client may have exited before --rm. Always confirm absence below.
		_ = s.command(cleanup, "rm", "-f", name).Run()
	}
	left, check := s.command(cleanup, "ps", "-aq", "--filter", "name=^/"+name+"$").Output()
	if err := suiteVerdict(name, pkg, output.buf.Bytes(), left, check, run.Err(), err); err != nil {
		return nil, err
	}
	if pin, err := fileSHA(s.docker); err != nil || pin != m.Suite.Docker {
		return nil, errors.New("trusted Docker input changed")
	}
	return source.Canonical(validation.SuiteResult{Manifest: m.ID(), Tree: m.Suite.Tree, Output: validation.Raw(output.buf.Bytes())})
}

func suiteVerdict(name, pkg string, output, left []byte, check, deadline, err error) error {
	if check != nil || len(left) != 0 {
		return errors.New("verify container cleanup for " + name)
	}
	var exit *exec.ExitError
	if deadline == nil && errors.As(err, &exit) && exit.ExitCode() == 1 && suiteFinished(output, pkg, "fail") {
		return errors.New("controller regression failed")
	}
	if err != nil || deadline != nil || !suitePassed(output, pkg) {
		return errors.New("independent Go suite did not pass")
	}
	return nil
}
