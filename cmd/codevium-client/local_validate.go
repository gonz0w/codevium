// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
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
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/toolchain"
	"github.com/gonz0w/codevium/internal/validation"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/gonz0w/codevium/internal/worker/localvm"
)

type vmInputs struct {
	images localvm.Images
	tool   validation.Tool
	pins   map[string]string
}

func fileSHA(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > 1<<30 {
		return "", errors.New("regular bounded VM input required")
	}
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(f, stat.Size()+1))
	if err != nil || n != stat.Size() {
		return "", errors.New("VM input changed during read")
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func openVMInputs(qemu, kernel, dir string) (vmInputs, error) {
	var v vmInputs
	var err error
	v.images = localvm.Images{QEMU: qemu, Kernel: kernel, Build: filepath.Join(dir, "vm-build.cpio.gz"), Test: filepath.Join(dir, "vm-test.cpio.gz")}
	for _, path := range []*string{&v.images.QEMU, &v.images.Kernel, &v.images.Build, &v.images.Test} {
		*path, err = filepath.EvalSymlinks(*path)
		if err != nil || !filepath.IsAbs(*path) {
			return v, errors.New("explicit absolute QEMU, kernel and image paths required")
		}
	}
	path := filepath.Join(dir, "vm-tool.json")
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > 65536 || json.Unmarshal(raw, &v.tool) != nil || v.tool.Platform != "linux/arm64" || v.tool.Version != toolchain.Current || v.tool.Binary != "/go/bin/go" || v.tool.Files == nil {
		return v, errors.New("invalid Linux Go tool descriptor in image directory")
	}
	v.pins = map[string]string{}
	for name, path := range map[string]string{"monitor": v.images.QEMU, "kernel": v.images.Kernel, "build": v.images.Build, "test": v.images.Test} {
		digest, err := fileSHA(path)
		if err != nil {
			return v, fmt.Errorf("%s VM input: %w", name, err)
		}
		v.pins[path] = digest
		v.tool.Files["codevium/vm/"+name] = digest
	}
	return v, nil
}

func (v vmInputs) check() error {
	for path, hash := range v.pins {
		digest, err := fileSHA(path)
		if err != nil || digest != hash {
			return errors.New("trusted VM input changed during validation")
		}
	}
	return nil
}

func localVerifier(state string) (string, ed25519.PrivateKey, error) {
	certPEM, err := security.ReadPrivate(filepath.Join(state, "verifier.crt"), 65536)
	if err != nil {
		return "", nil, err
	}
	cert, _ := pem.Decode(certPEM)
	if cert == nil {
		return "", nil, errors.New("invalid verifier certificate")
	}
	leaf, err := x509.ParseCertificate(cert.Bytes)
	if err != nil {
		return "", nil, err
	}
	id, err := security.Identity(leaf)
	if err != nil {
		return "", nil, err
	}
	keyPEM, err := security.ReadPrivate(filepath.Join(state, "verifier.key"), 65536)
	if err != nil {
		return "", nil, err
	}
	key, _ := pem.Decode(keyPEM)
	if key == nil {
		return "", nil, errors.New("invalid verifier key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(key.Bytes)
	private, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok || !private.Public().(ed25519.PublicKey).Equal(leaf.PublicKey) {
		return "", nil, errors.New("verifier signing key differs from the enrolled identity")
	}
	return id, private, nil
}

type localComposition struct {
	Composition source.Composition `json:"composition"`
	Job         struct {
		Composition string `json:"composition"`
		Manifest    string `json:"manifest"`
		Policy      string `json:"policy"`
		PolicyEpoch int64  `json:"policy_epoch"`
		TrustEpoch  int64  `json:"trust_epoch"`
		IssuerEpoch int64  `json:"issuer_epoch"`
	} `json:"job"`
	Tree source.Tree `json:"tree"`
}

type localConflict struct {
	Conflict string `json:"conflict"`
	Repair   string `json:"repair"`
	Receipt  string `json:"receipt"`
	Version  int64  `json:"version"`
}

type localAcceptance struct {
	Composition string `json:"composition"`
	Evidence    string `json:"evidence"`
	Receipt     string `json:"receipt"`
	Repair      string `json:"repair,omitempty"`
	Revision    string `json:"revision,omitempty"`
	Artifact    string `json:"artifact"`
}

func fetchComposition(ctx context.Context, s localSession, w localWork, id, manifest string) (localComposition, map[string][]byte, int64, error) {
	var view localComposition
	r, err := s.send(ctx, "inspect", w.Objective, nil, nil, 0, 0, map[string]any{"id": id, "kind": "composition", "offset": 0})
	if err != nil {
		return view, nil, 0, err
	}
	if source.DecodeCanonical(r.Data, &view) != nil || view.Job.Composition != id || view.Job.Manifest != manifest ||
		view.Composition.ObjectiveID != w.Objective || view.Composition.BaseRevision != w.Baseline {
		return view, nil, 0, errors.New("verifier received a different composition or governing manifest")
	}
	compositionID, err := source.ObjectID("composition", view.Composition)
	if err != nil || compositionID != id {
		return view, nil, 0, errors.New("composition identity mismatch")
	}
	treeID, err := source.ObjectID("tree", view.Tree)
	if err != nil || treeID != view.Composition.TreeID || len(view.Tree) > source.ServerMaxEntries {
		return view, nil, 0, errors.New("composition tree identity mismatch")
	}
	bounds := source.ServerBounds(true)
	blobs := map[string][]byte{}
	total := 0
	for _, entry := range view.Tree {
		if entry.Blob == nil {
			continue
		}
		if _, ok := blobs[*entry.Blob]; !ok {
			body, incarnation, err := s.client.ReadBlob(ctx, s.project, *entry.Blob, int64(min(bounds.FileBytes, bounds.SourceBytes-total)))
			if err != nil || incarnation != s.incarnation || len(body) > bounds.FileBytes {
				return view, nil, 0, errors.New("verified source blob unavailable in current deployment")
			}
			blobs[*entry.Blob] = body
		}
		total += len(blobs[*entry.Blob])
		if total > bounds.SourceBytes {
			return view, nil, 0, errors.New("local VM source exceeds bounded worker transfer")
		}
	}
	if err := bounds.Validate(view.Tree, blobs); err != nil {
		return view, nil, 0, err
	}
	return view, blobs, r.Versions.Objective, nil
}

type composeSelection struct {
	Manifest           string   `json:"manifest"`
	Members            []string `json:"members"`
	RepairConflict     bool     `json:"repair_conflict,omitempty"`
	RepairChangedReads bool     `json:"repair_changed_reads,omitempty"`
}

func localValidationCommand(f *flag.FlagSet, work *string) func(context.Context, localSession) (any, error) {
	var suite suiteInputs
	suite.flags(f)
	repairReads := f.Bool("repair-changed-reads", false, "allow one repair for read dependencies changed by the other proposal")
	members := f.String("members", "", "comma-separated published revision IDs")
	version := f.Int64("version", 1, "objective version before composition")
	current := f.String("composition", "", "resume the exact already selected composition")
	checks := f.String("checks", "", "trusted file of ordered HTTP checks")
	qemu := f.String("qemu", "", "trusted absolute QEMU executable")
	kernel := f.String("kernel", "", "trusted absolute Linux ARM64 kernel")
	images := f.String("images", "", "trusted build, test and tool image directory")
	packages := f.String("packages", "", "comma-separated additional project-local Go packages to build offline")
	return func(ctx context.Context, controller localSession) (any, error) {
		w, err := loadWork(*work, controller.project)
		if err != nil {
			return nil, err
		}
		var parts []string
		if *current == "" {
			parts = strings.Split(*members, ",")
			slices.Sort(parts)
			if len(parts) > 2 || slices.ContainsFunc(parts, func(id string) bool { return !source.ValidID(id, 64) }) ||
				(len(parts) == 2 && parts[0] == parts[1]) || *version < 1 {
				return nil, errors.New("one repair or two distinct proposal revision IDs and a positive version required")
			}
		} else if *members != "" || !source.ValidID(*current, 64) {
			return nil, errors.New("provide either published members or one exact composition")
		}
		if *repairReads && (*current != "" || len(parts) != 2) {
			return nil, errors.New("--repair-changed-reads requires two proposal revisions")
		}
		issuer, signer, err := localVerifier(controller.state)
		if err != nil {
			return nil, err
		}
		var inputs vmInputs
		var manifest validation.Manifest
		if w.Schema == singleWork {
			if len(parts) != 1 || *checks != "" || *packages != "" || *qemu != "" || *kernel != "" || *images != "" {
				return nil, errors.New("single Go work requires one fresh member and no VM options")
			}
			manifest, err = suite.manifest(issuer, w.Objective, signer.Public().(ed25519.PublicKey))
			if err != nil {
				return nil, err
			}
			if err = manifest.Check(); err != nil {
				return nil, err
			}
		} else {
			if suite.docker != "" || suite.image != "" || suite.pkg != "" || suite.reviewed != "" || suite.check != "" {
				return nil, errors.New("reviewed Go suite requires single Go work")
			}
			inputs, err = openVMInputs(*qemu, *kernel, *images)
			if err != nil {
				return nil, fmt.Errorf("worker unavailable: check --qemu, --kernel and --images: %w", err)
			}
			if *packages != "" {
				inputs.tool.Packages = append(inputs.tool.Packages, strings.Split(*packages, ",")...)
				slices.Sort(inputs.tool.Packages)
				if err := localvm.CheckPackages(inputs.tool.Packages); err != nil {
					return nil, err
				}
			}
			body, err := os.ReadFile(*checks)
			var tests []validation.HTTPCheck
			if err != nil || len(body) > wire.MaxCommand || json.Unmarshal(body, &tests) != nil {
				return nil, errors.New("bounded ordered HTTP checks file required")
			}
			manifest, err = validation.NewGoHTTPManifest(inputs.tool, issuer, w.Objective, signer.Public().(ed25519.PublicKey),
				[]string{"http-oracle", "local-vm"}, tests)
			if err != nil || manifest.Check() != nil {
				return nil, errors.New("invalid local VM governing manifest or checks")
			}
		}
		verifier, err := openLocal(controller.state, "verifier")
		if err != nil {
			return nil, err
		}
		defer verifier.client.Close()
		manifestBytes, err := source.Canonical(manifest)
		if err != nil {
			return nil, err
		}
		manifestID := source.ID("blob", manifestBytes)
		id := *current
		if id == "" {
			if _, err := controller.upload(ctx, manifestBytes); err != nil {
				return nil, err
			}
			r, err := controller.send(ctx, "compose", w.Objective, nil, &w.Baseline, *version, 0,
				composeSelection{Manifest: manifestID, Members: parts, RepairConflict: len(parts) == 2, RepairChangedReads: *repairReads})
			if err != nil {
				return nil, err
			}
			var selection struct {
				Composition string `json:"composition"`
				Conflict    string `json:"conflict"`
				Repair      string `json:"repair"`
			}
			if json.Unmarshal(r.Data, &selection) != nil {
				return nil, errors.New("invalid composition result")
			}
			if (selection.Conflict == "overlapping-writes" || *repairReads && selection.Conflict == "changed-read") && selection.Composition == "" &&
				source.ValidID(selection.Repair, 32) && r.Versions.Objective > *version {
				return localConflict{selection.Conflict, selection.Repair, r.RequestID, r.Versions.Objective}, nil
			}
			if selection.Conflict != "" || !source.ValidID(selection.Composition, 64) {
				return nil, errors.New("composition identity unavailable")
			}
			id = selection.Composition
		}
		view, blobs, at, err := fetchComposition(ctx, verifier, w, id, manifestID)
		if err != nil {
			return nil, fmt.Errorf("composition %s: %w", id, err)
		}
		dir, err := os.MkdirTemp(controller.state, "validation-")
		if err != nil {
			return nil, fmt.Errorf("resume with --composition %s: %w", id, err)
		}
		var artifact []byte
		var failures []string
		if w.Schema == singleWork {
			artifact, err = suite.run(ctx, manifest, view, blobs, dir)
			if err != nil {
				return nil, fmt.Errorf("composition %s held without evidence: %w", id, err)
			}
		} else {
			artifact, failures, _, err = localvm.Run(ctx, inputs.images, manifest, view.Composition.TreeID, view.Tree, blobs, dir)
			if err != nil {
				return nil, fmt.Errorf("composition %s: %w", id, err)
			}
			if err := inputs.check(); err != nil {
				return nil, fmt.Errorf("resume with --composition %s: %w", id, err)
			}
		}
		artifactID, err := verifier.upload(ctx, artifact)
		if err != nil {
			return nil, fmt.Errorf("composition %s: resolve the upload receipt before resuming with --composition: %w", id, err)
		}
		job := view.Job
		p := validation.Expected(manifest, view.Composition, id, artifactID, validation.Raw(artifact), job.Policy,
			job.PolicyEpoch, job.TrustEpoch, job.IssuerEpoch, time.Now().Unix())
		p.Passed = len(failures) == 0
		p.Failures = append([]string{}, failures...)
		env, err := validation.Sign(p, signer)
		if err != nil {
			return nil, fmt.Errorf("resume with --composition %s: %w", id, err)
		}
		reply, err := verifier.send(ctx, "publish-evidence", w.Objective, nil, &w.Baseline, at, 0, env)
		if err != nil {
			return nil, fmt.Errorf("composition %s: %w", id, err)
		}
		var result localAcceptance
		if json.Unmarshal(reply.Data, &result) != nil || result.Composition != id || !source.ValidID(result.Evidence, 64) {
			return nil, fmt.Errorf("composition %s: inspect signed evidence receipt %s", id, reply.RequestID)
		}
		result.Receipt, result.Artifact = reply.RequestID, artifactID
		return result, nil
	}
}
