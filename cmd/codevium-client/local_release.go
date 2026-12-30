// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gonz0w/codevium/internal/localrelease"
	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/gonz0w/codevium/internal/worker/localvm"
)

type releaseAcceptance struct {
	Composition string `json:"composition"`
	Evidence    string `json:"evidence"`
	Revision    string `json:"revision"`
}

func releaseEvidence(ctx context.Context, verifier localSession, work localWork, revision, request string, key ed25519.PublicKey, issuer string) (releaseAcceptance, validation.Predicate, error) {
	var result releaseAcceptance
	var proof validation.Predicate
	receipt, incarnation, err := verifier.client.Receipt(ctx, verifier.project, request)
	if err != nil {
		return result, proof, err
	}
	if incarnation != verifier.incarnation || receipt.State != "committed" ||
		receipt.Response == nil || receipt.Status == nil || *receipt.Status != 200 ||
		receipt.Response.Incarnation != incarnation ||
		source.DecodeCanonical(receipt.Response.Data, &result) != nil ||
		result.Revision != revision || !source.ValidID(result.Evidence, 64) || !source.ValidID(result.Composition, 64) {
		return result, proof, errors.New("committed acceptance receipt for the exact revision required")
	}
	body, err := security.ReadPrivate(filepath.Join(verifier.state, "requests", request+".json"), wire.MaxCommand)
	if err != nil {
		return result, proof, errors.New("original signed acceptance submission unavailable")
	}
	c, err := wire.Parse(body)
	if err != nil || c.Action != "publish-evidence" || c.RequestID != request || c.Incarnation == nil ||
		*c.Incarnation != incarnation || c.ObjectiveID == nil || *c.ObjectiveID != work.Objective {
		return result, proof, errors.New("acceptance submission scope mismatch")
	}
	env, err := wire.Payload[validation.Envelope](c)
	if err != nil {
		return result, proof, err
	}
	evidence, err := source.ObjectID("evidence", env)
	if err != nil || evidence != result.Evidence {
		return result, proof, errors.New("acceptance evidence differs from committed receipt")
	}
	proof, err = env.Decode(key)
	suite := len(proof.Required) == 1 && proof.Required[0] == validation.ContractTest && len(proof.CapabilityIDs) == 2 && proof.CapabilityIDs[0] == "go-regression" && proof.CapabilityIDs[1] == "offline-container"
	if suite != (work.Schema == singleWork) || suite && len(proof.Members) != 1 {
		return result, proof, errors.New("acceptance profile differs from work")
	}
	if err != nil || !proof.Passed || len(proof.Failures) != 0 || proof.Issuer != issuer ||
		proof.Scope != work.Objective || proof.BaseRevision != work.Baseline ||
		proof.Purpose != "governing-acceptance" || proof.CompositionID != result.Composition || !source.ValidID(proof.TreeID, 64) {
		return result, proof, errors.New("invalid signed acceptance evidence for local release")
	}
	return result, proof, nil
}

func localReleaseCommand(f *flag.FlagSet, work *string) func(context.Context, localSession) (any, error) {
	revision := f.String("revision", "", "exact accepted source revision")
	request := f.String("receipt", "", "original committed acceptance receipt")
	output := f.String("out", "", "new absolute private release bundle")
	qemu := f.String("qemu", "", "trusted absolute QEMU executable")
	kernel := f.String("kernel", "", "trusted absolute Linux ARM64 kernel")
	images := f.String("images", "", "trusted release build images and tool descriptor")

	return func(ctx context.Context, controller localSession) (any, error) {
		if !source.ValidID(*revision, 64) || !source.ValidID(*request, 32) || !filepath.IsAbs(*output) ||
			filepath.Clean(*output) != *output || security.Private(filepath.Dir(*output), true) != nil {
			return nil, errors.New("accepted revision, receipt and fresh private output path required")
		}
		if _, err := os.Lstat(*output); !os.IsNotExist(err) {
			return nil, errors.New("release output already exists or is unavailable")
		}
		w, err := loadWork(*work, controller.project)
		if w.Schema == singleWork {
			return nil, errors.New("reviewed Go suite grants no release authority")
		}
		if err != nil {
			return nil, err
		}
		issuer, signer, err := localVerifier(controller.state)
		if err != nil {
			return nil, err
		}
		verifier, err := openLocal(controller.state, "verifier")
		if err != nil {
			return nil, err
		}
		defer verifier.client.Close()
		accepted, proof, err := releaseEvidence(ctx, verifier, w, *revision, *request, signer.Public().(ed25519.PublicKey), issuer)
		if err != nil {
			return nil, err
		}
		inputs, err := openVMInputs(*qemu, *kernel, *images)
		if err != nil {
			return nil, err
		}
		root, err := os.MkdirTemp(controller.state, ".release-source-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(root)
		_, body, err := controller.command("inspect", w.Objective, nil, nil, 0, 0, inspectRevision(*revision))
		if err != nil {
			return nil, err
		}
		checkout := filepath.Join(root, "source")
		got, err := controller.client.FetchLocalRevision(ctx, controller.project, body, checkout)
		if err != nil {
			return nil, err
		}
		if got.TreeID != proof.TreeID || got.CurrentIncarnation != controller.incarnation {
			return nil, errors.New("accepted checkout differs from signed governing evidence")
		}
		tree, blobs, err := source.ServerBounds(true).Snapshot(checkout)
		if err != nil {
			return nil, err
		}
		binaries, err := localvm.BuildRelease(ctx, inputs.images, proof.TreeID, tree, blobs)
		if err != nil {
			return nil, err
		}
		if err := inputs.check(); err != nil {
			return nil, err
		}
		// Recheck the exact committed acceptance under current authority after
		// the nontransactional build, before signing installable executables.
		if _, _, err := releaseEvidence(ctx, verifier, w, *revision, *request, signer.Public().(ed25519.PublicKey), issuer); err != nil {
			return nil, err
		}
		inputs.tool.Argv = localrelease.BuildArguments()
		for _, name := range localrelease.Names() {
			inputs.tool.Packages = append(inputs.tool.Packages, "./cmd/"+name)
		}
		tool, err := source.ObjectID("local-release-tool/darwin-arm64", struct {
			Proxy string          `json:"proxy"`
			Tool  validation.Tool `json:"tool"`
		}{localrelease.Proxy, inputs.tool})
		if err != nil {
			return nil, err
		}
		env, err := localrelease.Sign(localrelease.Manifest{
			Schema: localrelease.Schema, Target: localrelease.Target, Evidence: accepted.Evidence, Receipt: *request,
			Incarnation: controller.incarnation, Issuer: issuer, Project: controller.project,
			Objective: w.Objective, Revision: *revision, Tree: proof.TreeID, Tool: tool, IssuedUnix: time.Now().Unix(),
		}, binaries, signer)
		if err != nil {
			return nil, err
		}
		if err := localrelease.Write(*output, env, binaries); err != nil {
			return nil, fmt.Errorf("signed bundle write failed: %w", err)
		}
		return struct {
			Bundle   string `json:"bundle"`
			Release  string `json:"release"`
			Revision string `json:"revision"`
		}{*output, env.Manifest.ID(), *revision}, nil
	}
}
