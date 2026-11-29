// SPDX-License-Identifier: BSD-3-Clause
package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

// Boundary is trusted host enforcement/custody, not a candidate manifest or a
// boolean qualification flag. No implementation is registered by this package.
// Reserve must enforce a durable single active guest slot including all retained
// UNKNOWN/historical debt, current DB-time authority and exact admitted inputs.
type Boundary interface {
	Reserve(context.Context, Job, Profile) (Reservation, error)
}
type Reservation interface {
	Check(context.Context, Job) error
	Files(context.Context, string) (BhyveFiles, error)
	Start(context.Context, Launch) (Guest, error)
	Retire(context.Context, Guest) (Retirement, error)
	// StoreArtifact must durably retain the exact bounded bytes outside both
	// guests, with project authorization and the original job/epoch provenance.
	// An acknowledgment is issued only after durable readback, not a guest claim.
	StoreArtifact(context.Context, Job, string, string, []byte) (ArtifactCustody, error)
	Finish(context.Context, Result) error
	Hold(context.Context, Result) error
}

// Exchange must enforce the context, bounded IO/logs and the maximum allocation
// before buffering guest bytes. An ordinary unbounded io.ReadAll is not a valid
// production implementation. Start cannot fall back to host execution.
type Guest interface {
	Name() string
	Exchange(context.Context, []byte, int64) ([]byte, error)
}
type Retirement struct{ Name, Phase, JobDigest, ProfileID, ObservationID string }
type ArtifactCustody struct{ ArtifactBlob, ArtifactSHA256, JobDigest, ProfileID, ReceiptID string }
type Observation struct {
	ArtifactBlob, JobDigest, OracleID, ProfileID string
	Passed                                       bool
}
type Oracle interface {
	Check(context.Context, Job, Profile, string) (Observation, error)
}

// Run is staged source: all effects require an external admitted enforcement
// reservation. It returns an unsigned observation, never an acceptance/signature.
func Run(ctx context.Context, boundary Boundary, oracle Oracle, j Job, p Profile, tree source.Tree, blobs map[string][]byte) (Result, error) {
	result := Result{JobDigest: j.Digest(), JobID: j.ID, OracleID: j.OracleID, Outcome: "unknown", ProfileID: p.ID(), Schema: ResultSchema}
	if boundary == nil || oracle == nil {
		return result, ErrUnavailable
	}
	if e := sourceInput(j, p, tree, blobs); e != nil {
		return result, e
	}
	// Boot/test/cleanup remain explicit separate budgets. Build's ten-second and
	// twelve CPU-second ceilings do not silently become a VM boot-time claim.
	work := workSeconds(p.Limits)
	hardEnd := time.Now().Add(time.Duration(work+3*p.Limits.CleanupSeconds) * time.Second)
	ctx, cancel := context.WithTimeout(ctx, time.Duration(work)*time.Second)
	defer cancel()
	reservation, e := boundary.Reserve(ctx, j, p)
	if e != nil {
		return result, e
	}
	if reservation == nil {
		return result, ErrUnavailable
	}

	hold := func() (Result, error) {
		cleanup, stop := cleanupContext(ctx, hardEnd, time.Duration(p.Limits.CleanupSeconds)*time.Second)
		defer stop()
		_ = reservation.Hold(cleanup, result)
		return result, ErrUnknown
	}
	buildDisk := ""
	var buildInputs hostInputBinding
	start := func(phase string) (Guest, error) {
		if e := reservation.Check(ctx, j); e != nil {
			return nil, e
		}
		f, e := reservation.Files(ctx, phase)
		if e != nil {
			return nil, e
		}
		if phase == "build" {
			buildDisk = f.Disk
			buildInputs = f.inputs
		} else if f.inputs != buildInputs || f.Disk == buildDisk {
			return nil, errors.New("test requires a distinct fresh guest disk")
		}
		launch, e := BhyveLaunch(j, p, phase, f)
		if e != nil {
			return nil, e
		}
		if e = reservation.Check(ctx, j); e != nil {
			return nil, e
		}
		if e = launch.RevalidateInputs(ctx, j, p); e != nil {
			return nil, e
		}
		g, e := reservation.Start(ctx, launch)
		if e != nil {
			return nil, e
		}
		if g == nil || g.Name() != launch.Name {
			return nil, errors.New("unattributed guest start")
		}
		return g, nil
	}
	retire := func(g Guest, phase string) (string, error) {
		cleanup, stop := cleanupContext(ctx, hardEnd, time.Duration(p.Limits.CleanupSeconds)*time.Second)
		defer stop()
		proof, e := reservation.Retire(cleanup, g)
		if e != nil || proof.Name != g.Name() || proof.Phase != phase || proof.JobDigest != j.Digest() || proof.ProfileID != p.ID() || !source.ValidID(proof.ObservationID, 64) {
			return "", ErrUnknown
		}
		return proof.ObservationID, nil
	}
	build, e := start("build")
	if e != nil {
		return hold()
	}
	input, e := packet(j, p, "build", tree, blobs, nil)
	if e != nil {
		return hold()
	}
	buildContext, stopBuild := context.WithTimeout(ctx, time.Duration(p.Limits.BootSeconds+p.Limits.BuildSeconds)*time.Second)
	reply, exchangeErr := build.Exchange(buildContext, input, p.Limits.ArtifactBytes+(1<<20)+4)
	stopBuild()
	result.BuildRetirement, e = retire(build, "build")
	if e != nil {
		return hold()
	}
	if exchangeErr != nil {
		return hold()
	}
	artifact, e := readResponse(reply, j, p, "build")
	if e != nil {
		return hold()
	}
	result.ArtifactBlob = source.ID("blob", artifact)
	digest := sha256.Sum256(artifact)
	result.ArtifactSHA256 = hex.EncodeToString(digest[:])
	if e = reservation.Check(ctx, j); e != nil {
		return hold()
	}
	transfer, stopTransfer := context.WithTimeout(ctx, time.Duration(p.Limits.TransferSeconds)*time.Second)
	custody, custodyErr := reservation.StoreArtifact(transfer, j, result.ArtifactBlob, result.ArtifactSHA256, artifact)
	stopTransfer()
	if custodyErr != nil || custody.ArtifactBlob != result.ArtifactBlob || custody.ArtifactSHA256 != result.ArtifactSHA256 || custody.JobDigest != j.Digest() || custody.ProfileID != p.ID() || !source.ValidID(custody.ReceiptID, 64) {
		return hold()
	}
	result.ArtifactReceipt = custody.ReceiptID
	// Exactly one active guest: the build's attributable retirement precedes even
	// allocating/starting the separate test instance. No guest is silently reused.
	test, e := start("test")
	if e != nil {
		return hold()
	}
	input, e = packet(j, p, "test", nil, nil, artifact)
	if e != nil {
		return hold()
	}
	testContext, stopTest := context.WithTimeout(ctx, time.Duration(p.Limits.BootSeconds+p.Limits.TestSeconds)*time.Second)
	reply, exchangeErr = test.Exchange(testContext, input, (1<<20)+4)
	var observed Observation
	var oracleErr error
	if exchangeErr == nil {
		if _, e = readResponse(reply, j, p, "test"); e == nil {
			if e = reservation.Check(testContext, j); e == nil {
				observed, oracleErr = oracle.Check(testContext, j, p, result.ArtifactBlob)
			}
		}
	}
	stopTest()
	result.TestRetirement, e = retire(test, "test")
	if e != nil {
		return hold()
	}
	if exchangeErr != nil || oracleErr != nil || observed.JobDigest != j.Digest() || observed.ProfileID != p.ID() || observed.OracleID != j.OracleID || observed.ArtifactBlob != result.ArtifactBlob {
		return hold()
	}
	if e = reservation.Check(ctx, j); e != nil {
		return hold()
	}
	result.Outcome = "failed"
	if observed.Passed {
		result.Outcome = "passed"
	}
	// Finish must durably record both retirement proofs before releasing capacity.
	// A lost Finish acknowledgment is not retried or overwritten by Hold.
	if e = reservation.Finish(ctx, result); e != nil {
		result.Outcome = "unknown"
		return result, ErrUnknown
	}
	return result, nil
}

// Cleanup may outlive caller cancellation only inside the original absolute job
// budget. The final Hold has its own reserved slice; it cannot reset the clock.
func cleanupContext(ctx context.Context, hardEnd time.Time, maximum time.Duration) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(maximum)
	if hardEnd.Before(deadline) {
		deadline = hardEnd
	}
	return context.WithDeadline(context.WithoutCancel(ctx), deadline)
}
