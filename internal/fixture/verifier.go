// SPDX-License-Identifier: BSD-3-Clause
package fixture

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/store"
	"github.com/gonz0w/codevium/internal/transport"
	"github.com/gonz0w/codevium/internal/validation"
	"github.com/gonz0w/codevium/internal/wire"
)

func VerifierNeeded(ctx context.Context, client *transport.Client, objective string) (bool, error) {
	command, e := request("inspect", objective, struct {
		ID     *string `json:"id"`
		Kind   string  `json:"kind"`
		Offset int     `json:"offset"`
	}{nil, "objective", 0}, time.Now())
	if e != nil {
		return false, e
	}
	response, e := client.Do(ctx, command)
	if e != nil {
		return false, e
	}
	var state struct {
		Objective struct {
			State       string  `json:"state"`
			BlockReason *string `json:"block_reason"`
		} `json:"objective"`
	}
	if e = json.Unmarshal(response.Data, &state); e != nil {
		return false, e
	}
	switch state.Objective.State {
	case "proposed", "ready", "running", "validating":
		return true, nil
	case "blocked":
		return state.Objective.BlockReason != nil && *state.Objective.BlockReason == "verifier-unavailable-or-cleanup-debt", nil
	default:
		return false, nil
	}
}

func VerifyLoop(ctx context.Context, client *transport.Client, objective, securityDir, scratch, cache string) error {
	keyBytes, e := security.ReadPrivate(filepath.Join(securityDir, "evidence.key"), 16384)
	if e != nil {
		return e
	}
	block, _ := pem.Decode(keyBytes)
	if block == nil {
		return errors.New("invalid verifier key")
	}
	keyValue, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return e
	}
	key, ok := keyValue.(ed25519.PrivateKey)
	if !ok {
		return errors.New("invalid verifier key type")
	}
	inspectJob := func(ctx context.Context) (*store.ValidationJob, error) {
		command, err := request("inspect", objective, struct {
			ID     *string `json:"id"`
			Kind   string  `json:"kind"`
			Offset int     `json:"offset"`
		}{nil, "validation", 0}, time.Now())
		if err != nil {
			return nil, err
		}
		response, err := client.Do(ctx, command)
		if err != nil {
			return nil, err
		}
		var job *store.ValidationJob
		err = json.Unmarshal(response.Data, &job)
		return job, err
	}
workLoop:
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(250 * time.Millisecond):
		}
		if _, err := os.Lstat(filepath.Join(securityDir, "validation.failure")); !os.IsNotExist(err) {
			return errors.New("verifier cleanup requires inspection")
		}
		job, e := inspectJob(ctx)
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return e
		}

		if job == nil {
			needed, err := VerifierNeeded(ctx, client, objective)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
			if !needed {
				return nil
			}
			continue
		}
		if job.Authority.Mode != "active" {
			continue
		}
		if string(key.Public().(ed25519.PublicKey)) != string(job.Manifest.PublicKey) {
			return errors.New("unregistered verifier key")
		}
		blobs, e := validationSources(ctx, job, func(ctx context.Context, id string, offset int) (sourceChunk, error) {
			var chunk sourceChunk
			command, err := request("inspect", objective, struct {
				ID     *string `json:"id"`
				Kind   string  `json:"kind"`
				Offset int     `json:"offset"`
			}{&id, "blob", offset}, time.Now())
			if err != nil {
				return chunk, err
			}
			response, err := client.Do(ctx, command)
			if err != nil {
				return chunk, err
			}
			err = source.DecodeCanonical(response.Data, &chunk)
			return chunk, err
		})
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return e
		}
		current, e := inspectJob(ctx)
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return e
		}
		if !sameValidationJob(job, current) {
			continue
		}
		dir, e := os.MkdirTemp(scratch, "validation-build-")
		if e != nil {
			return e
		}
		buildCtx, cancelBuild := context.WithCancel(ctx)
		monitorDone := make(chan struct{})
		go func() {
			defer close(monitorDone)
			ticker := time.NewTicker(250 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-buildCtx.Done():
					return
				case <-ticker.C:
					current, err := inspectJob(buildCtx)
					if err != nil || !sameValidationJob(job, current) {
						cancelBuild()
						return
					}
				}
			}
		}()
		artifact, failures, usage, buildErr := validation.RunMeasured(buildCtx, job.Manifest, job.Tree, blobs, dir, cache)
		invalidated := buildCtx.Err() != nil && ctx.Err() == nil
		cancelBuild()
		<-monitorDone
		if e = validation.RecordBuildUsage(securityDir, job.CompositionID, usage); e != nil {
			return e
		}
		removeErr := os.RemoveAll(dir)
		if errors.Is(buildErr, validation.ErrCleanupDebt) || removeErr != nil {
			_ = security.Atomic(filepath.Join(securityDir, "validation.failure"), []byte("owned fixture cleanup debt"))
		}
		if ctx.Err() != nil {
			return nil
		}
		if invalidated {
			continue
		}
		if buildErr != nil || removeErr != nil {
			artifact = []byte{}
			failures = []string{"fixture-execution-failed"}
			if errors.Is(buildErr, validation.ErrCleanupDebt) || removeErr != nil {
				failures = []string{"fixture-cleanup-debt"}
			}
		}
		predicate := validation.Expected(job.Manifest, job.Composition, job.CompositionID, source.ID("blob", artifact), validation.Raw(artifact), job.Objective.CharterDigest, job.PolicyEpoch, job.TrustEpoch, job.IssuerEpoch, job.Authority.LogicalTime)
		// The predicate binds the governing contract, not the enclosing charter.
		journal, e := security.Load(securityDir)
		if e != nil {
			return e
		}
		predicate.PolicyID = journal.Charter.Contract
		if buildErr != nil || removeErr != nil {
			predicate.Purpose = failures[0]
		}
		predicate.Failures = failures
		predicate.Passed = len(failures) == 0
		mutate := func(action string, payload any) error {
			c, e := request(action, objective, payload, time.Now())
			if e != nil {
				return e
			}
			c.Incarnation = &job.Authority.Incarnation
			c.ExpectedVersion = job.Objective.Version
			c.BaseRevision = job.Objective.AcceptedRevision
			// Retries retain the complete request identity; a lost reply cannot reapply.
			for attempt := 0; attempt < 3; attempt++ {
				_, e = client.Do(ctx, c)
				if e == nil {
					return nil
				}
				var fault *wire.Fault
				if errors.As(e, &fault) {
					return e
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
			}
			return e
		}
		if len(artifact) == 0 {
			e = mutate("put-blob", store.Chunk{BlobID: predicate.ArtifactBlob, Bytes: []byte{}, Final: true})
		}
		for offset := 0; offset < len(artifact); {
			end := min(offset+32768, len(artifact))
			if e = mutate("put-blob", store.Chunk{BlobID: predicate.ArtifactBlob, Bytes: artifact[offset:end], Final: end == len(artifact), Offset: offset, TotalBytes: len(artifact)}); e != nil {
				break
			}
			offset = end
		}
		if e != nil {
			current, inspectErr := inspectJob(ctx)
			if inspectErr == nil && (current == nil || current.CompositionID != job.CompositionID) {
				continue workLoop
			}
			return e
		}
		envelope, e := validation.Sign(predicate, key)
		if e != nil {
			return e
		}
		if e = mutate("publish-evidence", envelope); e != nil {
			current, inspectErr := inspectJob(ctx)
			if inspectErr == nil && (current == nil || current.CompositionID != job.CompositionID) {
				continue workLoop
			}
			return e
		}
	}
}

func sameValidationJob(job, current *store.ValidationJob) bool {
	return job != nil && current != nil && current.Authority.Mode == "active" &&
		current.CompositionID == job.CompositionID && current.Authority.Incarnation == job.Authority.Incarnation &&
		current.PolicyEpoch == job.PolicyEpoch && current.TrustEpoch == job.TrustEpoch && current.IssuerEpoch == job.IssuerEpoch
}
