// SPDX-License-Identifier: BSD-3-Clause

// Package localvm is a local development worker for the Go/HTTP pilot.
package localvm

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/localrelease"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/toolchain"
	"github.com/gonz0w/codevium/internal/validation"
)

// Images are trusted fixture inputs verified by the host pilot launcher.
type Images struct {
	QEMU, Kernel, Build, Test string
}

type Observation struct {
	BuildPID, TestPID int
	ArtifactSHA256    string
}

// Run builds the API-selected tree and observes the artifact in a fresh VM.
// Only the caller may publish evidence, after both VM processes have exited.
func Run(ctx context.Context, images Images, m validation.Manifest, treeID string, tree source.Tree, blobs map[string][]byte, custody string) ([]byte, []string, Observation, error) {
	var observation Observation
	if m.Tool.Version != toolchain.Current || m.Profile != validation.GoHTTPProfile || m.Check() != nil || CheckPackages(m.Tool.Packages) != nil || source.ServerBounds(true).Validate(tree, blobs) != nil {
		return nil, nil, observation, errors.New("invalid Go/HTTP manifest or source")
	}
	id, err := source.ObjectID("tree", tree)
	if err != nil || id != treeID || !m.AllowsComposition(id) {
		return nil, nil, observation, errors.New("worker tree differs from composition")
	}
	if !slices.ContainsFunc(tree, func(entry source.Entry) bool {
		return entry.Path == "go.mod" && entry.Kind == "file"
	}) {
		return nil, nil, observation, errors.New("worker requires a root Go module")
	}
	var artifact []byte
	observation.BuildPID, err = guest(ctx, images, "build", images.Build, 65*time.Second, func(input io.Writer, output io.Reader) error {
		if err := WriteJSON(input, Source{Tree: tree, Blobs: blobs, Packages: m.Tool.Packages}, SourceLimit); err != nil {
			return err
		}
		artifact, err = ReadFrame(output, ArtifactLimit)
		if err == nil && len(artifact) == 0 {
			err = errors.New("guest returned an empty build")
		}
		return err
	})
	if err != nil {
		return nil, nil, observation, err
	}
	info, err := buildinfo.Read(bytes.NewReader(artifact))
	if err != nil || info.GoVersion != m.Tool.Version {
		return nil, nil, observation, errors.New("worker artifact compiler differs from governing manifest")
	}
	// The build VM has exited. Retain the exact artifact on the host before
	// sending only those bytes into a separately booted test image.
	f, err := os.OpenFile(filepath.Join(custody, "service"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, nil, observation, err
	}
	_, writeErr := f.Write(artifact)
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return nil, nil, observation, err
	}
	raw := validation.Raw(artifact)
	artifact, err = os.ReadFile(f.Name())
	if err != nil || validation.Raw(artifact) != raw {
		return nil, nil, observation, errors.New("worker artifact custody readback failed")
	}
	observation.ArtifactSHA256 = raw
	var failures []string
	observation.TestPID, err = guest(ctx, images, "test", images.Test, 30*time.Second, func(input io.Writer, output io.Reader) error {
		if err := WriteFrame(input, artifact); err != nil {
			return err
		}
		for _, check := range m.HTTPChecks {
			// The guest relay sees the request. The expected result and all
			// decisions remain with the verifier.
			if err := WriteJSON(input, Probe{check.Method, check.Path}, CheckLimit); err != nil {
				return err
			}
			var response Response
			if err := ReadJSON(output, 32<<10, &response); err != nil {
				return err
			}
			if len(response.Body) > 4096 || response.Status < 100 || response.Status > 599 {
				return errors.New("invalid guest HTTP observation")
			}
			if response.Status != check.Status || !bytes.Equal(response.Body, []byte(check.Body)) {
				failures = append(failures, check.ID)
			}
		}
		return nil
	})
	slices.Sort(failures)
	if err != nil {
		return nil, nil, observation, err
	}
	return artifact, failures, observation, nil
}

func guest(ctx context.Context, images Images, phase, initramfs string, budget time.Duration, exchange func(io.Writer, io.Reader) error) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	cmd := exec.CommandContext(ctx, images.QEMU, "-no-user-config", "-nodefaults",
		"-machine", "virt,accel=hvf", "-cpu", "host", "-smp", "2", "-m", "1536",
		"-display", "none", "-monitor", "none", "-nic", "none", "-no-reboot",
		"-kernel", images.Kernel, "-initrd", initramfs, "-serial", "none",
		"-chardev", "stdio,id=job,signal=off", "-device", "virtio-serial-pci",
		"-device", "virtserialport,chardev=job,name=codevium",
		"-append", "quiet console=tty0 panic=-1 rdinit=/init phase="+phase)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	input, err := cmd.StdinPipe()
	if err != nil {
		return 0, err
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	defer output.Close()
	if err := cmd.Start(); err != nil {
		return 0, err
	}

	ready, err := ReadFrame(output, 64)
	if err == nil && string(ready) != "codevium-local-vm/v1 "+phase {
		err = errors.New("unexpected guest agent greeting")
	}
	if err == nil {
		err = exchange(input, output)
	}
	// Killing the owned QEMU process also retires the guest kernel and every
	// child it started, including forked Go payloads. Wait before reusing capacity.
	killErr := cmd.Process.Kill()
	waitErr := cmd.Wait()
	if err != nil {
		return cmd.Process.Pid, fmt.Errorf("%s VM exchange: %w", phase, errors.Join(ctx.Err(), err))
	}
	var exit *exec.ExitError
	if killErr != nil || !errors.As(waitErr, &exit) {
		return cmd.Process.Pid, errors.New("VM retirement proof missing")
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || status.Signal() != syscall.SIGKILL {
		return cmd.Process.Pid, errors.New("unexpected VM retirement status")
	}
	return cmd.Process.Pid, nil
}

// BuildRelease cross-builds the fixed Codevium command set in a networkless
// guest. It returns unsigned bytes. The caller binds them to accepted source.
func BuildRelease(ctx context.Context, images Images, treeID string, tree source.Tree, blobs map[string][]byte) (map[string][]byte, error) {
	id, err := source.ObjectID("tree", tree)
	if err != nil || id != treeID || source.ServerBounds(true).Validate(tree, blobs) != nil {
		return nil, errors.New("release build source differs from accepted tree")
	}
	binaries := make(map[string][]byte, len(localrelease.Names()))
	_, err = guest(ctx, images, "release", images.Build, 120*time.Second, func(input io.Writer, output io.Reader) error {
		if err := WriteJSON(input, Source{Tree: tree, Blobs: blobs}, SourceLimit); err != nil {
			return err
		}
		for _, name := range localrelease.Names() {
			body, err := ReadFrame(output, localrelease.BinaryLimit)
			if err != nil || len(body) == 0 {
				return fmt.Errorf("release executable %s unavailable: %w", name, err)
			}
			binaries[name] = body
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return binaries, nil
}
