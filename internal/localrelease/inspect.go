// SPDX-License-Identifier: BSD-3-Clause
package localrelease

import (
	"errors"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

// Inspection reports a candidate whose signature and complete executable set
// match the deployment's enrolled verifier and expected source revision.
type Inspection struct {
	Release  string   `json:"release"`
	Manifest Manifest `json:"manifest"`
}

// Inspect reads a signed candidate using installed public trust. It needs no
// running server or runtime directory and does not activate the candidate.
func Inspect(state, dir, revision string, now time.Time) (Inspection, error) {
	var result Inspection
	if !source.ValidID(revision, 64) {
		return result, errors.New("expected accepted revision required")
	}
	project, incarnation, err := localIdentity(state)
	if err != nil {
		return result, err
	}
	cert, err := ReadCertificate(state)
	if err != nil {
		return result, err
	}
	env, _, err := Read(dir, cert, project, incarnation, revision, now)
	if err != nil {
		return result, err
	}
	return Inspection{Release: env.Manifest.ID(), Manifest: env.Manifest}, nil
}

// CheckExpectedBundle binds an optional caller selection to the verified bundle.
// A verified bundle identity remains mandatory when the selection is omitted.
func CheckExpectedBundle(expected, actual string) error {
	if !source.ValidID(actual, 64) {
		return errors.New("verified local release ID required")
	}
	if expected == "" {
		return nil
	}
	if !source.ValidID(expected, 64) {
		return errors.New("invalid expected candidate local release")
	}
	if actual != expected {
		return errors.New("candidate local release differs from expected release")
	}
	return nil
}
