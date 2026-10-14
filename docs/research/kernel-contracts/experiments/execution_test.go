// SPDX-License-Identifier: BSD-3-Clause
package kernelcontracts

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

type operation struct {
	ID, Parameters, State, ProviderID string
}

type controllerState struct {
	Epoch int
	Op    *operation
}

type lease struct {
	Owner          string
	Epoch, Expires int
}

func (l *lease) claim(owner string, now, ttl int) error {
	if owner == "" || ttl < 1 || (l.Owner != "" && now < l.Expires && l.Owner != owner) {
		return errors.New("invalid claim or live owner")
	}
	if l.Owner != owner || now >= l.Expires {
		l.Epoch++
	}
	l.Owner, l.Expires = owner, now+ttl
	return nil
}

func (l lease) current(owner string, epoch, now int) bool {
	return l.Owner == owner && l.Epoch == epoch && now < l.Expires
}

func TestLeaseExpiryRenewalAndReplacement(t *testing.T) {
	var l lease
	if l.claim("agent-A", 10, 5) != nil || l.Epoch != 1 {
		t.Fatal("initial claim failed")
	}
	if l.claim("agent-B", 14, 5) == nil {
		t.Fatal("unexpired owner displaced")
	}
	if l.claim("agent-A", 14, 5) != nil || l.Epoch != 1 || l.Expires != 19 {
		t.Fatal("renewal changed ownership generation")
	}
	if l.current("agent-A", 1, 19) {
		t.Fatal("deadline boundary still accepted old owner")
	}
	if l.claim("agent-B", 19, 5) != nil || l.Epoch != 2 || l.current("agent-A", 1, 19) || !l.current("agent-B", 2, 19) {
		t.Fatal("replacement ownership was not fenced")
	}
}

type receipt struct {
	Parameters, ResourceID string
}

type providerState struct {
	Epoch, Sequence int
	Resources       map[string]string
	Receipts        map[string]receipt
}

func loadJSON(name string, target any) error {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(data, target)
}

// Separate complete-file stores let the experiment expose cross-system gaps.
// This is a process-loss fixture, not a selected product storage engine.
func persist(name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(name), "write-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), name); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func provider(root string) (providerState, error) {
	state := providerState{Resources: map[string]string{}, Receipts: map[string]receipt{}}
	err := loadJSON(filepath.Join(root, "provider.json"), &state)
	return state, err
}

func fenceProvider(root string, epoch int) error {
	state, err := provider(root)
	if err != nil {
		return err
	}
	if epoch < state.Epoch {
		return errors.New("stale epoch")
	}
	state.Epoch = epoch
	return persist(filepath.Join(root, "provider.json"), state)
}

func externalCreate(root, id, parameters string, epoch int, deduplicate, fence bool) (string, error) {
	state, err := provider(root)
	if err != nil {
		return "", err
	}
	if fence && epoch != state.Epoch {
		return "", errors.New("provider rejected stale owner")
	}
	if previous, exists := state.Receipts[id]; exists && deduplicate {
		if previous.Parameters != parameters {
			return "", errors.New("operation identity reused with changed parameters")
		}
		return previous.ResourceID, nil
	}
	state.Sequence++
	resourceID := fmt.Sprintf("resource-%d", state.Sequence)
	state.Resources[resourceID] = parameters
	state.Receipts[id] = receipt{parameters, resourceID}
	return resourceID, persist(filepath.Join(root, "provider.json"), state)
}

func checkpoint(point, requested string) {
	if point == requested {
		fmt.Println("checkpoint:" + point)
		for {
			time.Sleep(time.Hour)
		}
	}
}

func replayCreate(root, id, parameters string, epoch int, deduplicate, fence bool) (string, error) {
	if !deduplicate {
		return "", errors.New("unknown outcome: provider has no admitted replay or unique discovery contract")
	}
	return externalCreate(root, id, parameters, epoch, deduplicate, fence)
}

func resumeCreate(root, stop string) error {
	var state controllerState
	name := filepath.Join(root, "controller.json")
	if err := loadJSON(name, &state); err != nil {
		return err
	}
	state.Epoch++
	if err := persist(name, state); err != nil {
		return err
	}
	if err := fenceProvider(root, state.Epoch); err != nil {
		return err
	}
	checkpoint("before-intent", stop)
	if state.Op == nil {
		state.Op = &operation{ID: "objective/environment/create", Parameters: "size=1", State: "intent"}
		if err := persist(name, state); err != nil {
			return err
		}
	}
	if state.Op.State == "applied" {
		return nil
	}
	checkpoint("after-intent", stop)
	id, err := replayCreate(root, state.Op.ID, state.Op.Parameters, state.Epoch, true, true)
	if err != nil {
		return err
	}
	checkpoint("after-provider", stop)
	state.Op.State, state.Op.ProviderID = "applied", id
	if err := persist(name, state); err != nil {
		return err
	}
	checkpoint("after-receipt", stop)
	return nil
}

func TestWorkerProcess(t *testing.T) {
	if os.Getenv("CV_RESEARCH_WORKER") != "1" {
		return
	}
	if err := resumeCreate(os.Getenv("CV_RESEARCH_ROOT"), os.Getenv("CV_RESEARCH_STOP")); err != nil {
		t.Fatal(err)
	}
}

func workerCommand(ctx context.Context, root, stop string) *exec.Cmd {
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWorkerProcess$")
	command.Env = append(os.Environ(), "CV_RESEARCH_WORKER=1", "CV_RESEARCH_ROOT="+root, "CV_RESEARCH_STOP="+stop)
	return command
}

func TestProcessLossAcrossEffectBoundaries(t *testing.T) {
	for _, point := range []string{"before-intent", "after-intent", "after-provider", "after-receipt"} {
		t.Run(point, func(t *testing.T) {
			root := t.TempDir()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			command := workerCommand(ctx, root, point)
			output, err := command.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = command.Process.Kill(); _ = command.Wait() }()
			scanner := bufio.NewScanner(output)
			if !scanner.Scan() || scanner.Text() != "checkpoint:"+point {
				t.Fatalf("worker did not reach %s: %q", point, scanner.Text())
			}
			if err := command.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if err := command.Wait(); err == nil {
				t.Fatal("worker unexpectedly exited normally")
			}
			// A different OS process must resume using only persisted controller/provider state.
			if output, err := workerCommand(ctx, root, "").CombinedOutput(); err != nil {
				t.Fatalf("replacement failed: %v: %s", err, output)
			}
			state, err := provider(root)
			if err != nil || len(state.Resources) != 1 || state.Sequence != 1 {
				t.Fatalf("ambiguous recovery duplicated or lost effect: %+v %v", state, err)
			}
			var controller controllerState
			if err := loadJSON(filepath.Join(root, "controller.json"), &controller); err != nil {
				t.Fatal(err)
			}
			if controller.Epoch != 2 || controller.Op.State != "applied" || controller.Op.ProviderID != "resource-1" {
				t.Fatalf("replacement lost ownership/receipt: %+v", controller)
			}
		})
	}
}

func TestProviderFencingAndIdempotencyAreDifferent(t *testing.T) {
	root := t.TempDir()
	if err := fenceProvider(root, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := externalCreate(root, "old-operation", "size=1", 1, true, true); err == nil {
		t.Fatal("provider accepted stale in-flight mutation")
	}
	if _, err := externalCreate(root, "operation", "size=1", 2, true, true); err != nil {
		t.Fatal(err)
	}
	if _, err := externalCreate(root, "operation", "size=2", 2, true, true); err == nil {
		t.Fatal("deduplication ignored changed parameters")
	}
	// Negative control: idempotency alone cannot reject a stale, distinct operation.
	if _, err := externalCreate(root, "old-operation", "size=1", 1, true, false); err != nil {
		t.Fatal(err)
	}
	state, _ := provider(root)
	if len(state.Resources) != 2 {
		t.Fatal("negative control did not expose missing fencing")
	}
}

func TestUnsafeProviderMustBlockBlindReplay(t *testing.T) {
	root := t.TempDir()
	if _, err := externalCreate(root, "same-operation", "size=1", 1, false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := replayCreate(root, "same-operation", "size=1", 2, false, false); err == nil {
		t.Fatal("unknown outcome should remain blocked")
	}
	state, _ := provider(root)
	if len(state.Resources) != 1 {
		t.Fatal("blocked recovery issued a duplicate mutation")
	}
	// Negative control: bypassing recovery creates a second resource.
	if _, err := externalCreate(root, "same-operation", "size=1", 2, false, false); err != nil {
		t.Fatal(err)
	}
	state, _ = provider(root)
	if len(state.Resources) != 2 {
		t.Fatal("negative control did not expose duplicate effects")
	}
}
