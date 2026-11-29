// SPDX-License-Identifier: BSD-3-Clause
package worker

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

// GuestExecutor runs only inside the admitted guest. It receives no provider,
// signer, database, host path or oracle capability. Production implementation
// uses fixed Go argv; tests intercept precisely this process boundary.
type GuestExecutor interface {
	Build(context.Context, Profile, Job, source.Tree, map[string][]byte) ([]byte, error)
	StartService(context.Context, Profile, Job, []byte) error
}

// ServeGuest handles one bounded job exchange on an image's reviewed serial
// channel. The image must keep boot/login output off this framed channel. No
// guest claim about passing tests crosses it; test output means readiness only.
func ServeGuest(ctx context.Context, p Profile, in io.Reader, out io.Writer, executor GuestExecutor) error {
	if executor == nil || p.Check() != nil {
		return ErrUnavailable
	}
	h, blobs, artifact, e := readRequest(in, p)
	if e != nil {
		return e
	}
	var reply response
	reply.JobDigest = h.Job.Digest()
	reply.Phase = h.Phase
	reply.Schema = "codevium.worker-output/v1"
	if h.Phase == "build" {
		build, cancel := context.WithTimeout(ctx, time.Duration(p.Limits.BuildSeconds)*time.Second)
		defer cancel()
		artifact, e = executor.Build(build, p, h.Job, h.Tree, blobs)
		if e != nil {
			return e
		}
		if len(artifact) == 0 || int64(len(artifact)) > p.Limits.ArtifactBytes {
			return errors.New("guest artifact limit")
		}
		reply.ArtifactBytes = int64(len(artifact))
	} else {
		if e = executor.StartService(ctx, p, h.Job, artifact); e != nil {
			return e
		}
		artifact = nil
	}
	if e = writeHeader(out, reply); e != nil {
		return e
	}
	if len(artifact) > 0 {
		n, e := out.Write(artifact)
		if e != nil {
			return e
		}
		if n != len(artifact) {
			return io.ErrShortWrite
		}
	}
	return nil
}
