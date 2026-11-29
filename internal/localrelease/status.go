// SPDX-License-Identifier: BSD-3-Clause

package localrelease

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
)

// ParseActiveTarget accepts the installer's exact relative release pointer.
func ParseActiveTarget(target string) (string, error) {
	id, ok := strings.CutPrefix(target, "releases/")
	if !ok || !source.ValidID(id, 64) {
		return "", errors.New("invalid active local release pointer")
	}
	return id, nil
}

// Status verifies the active signed bundle without creating state or taking the
// install lock. A pointer change during verification requires a fresh inspection.
func Status(state string, now time.Time) (Activation, error) {
	var result Activation
	project, incarnation, err := localIdentity(state)
	if err != nil {
		return result, err
	}
	prefix := filepath.Join(state, "runtime")
	if err := security.Private(prefix, true); err != nil {
		return result, errors.New("local release runtime unavailable")
	}
	root, err := os.OpenRoot(prefix)
	if err != nil {
		return result, err
	}
	defer root.Close()
	target, err := root.Readlink("current")
	if err != nil {
		return result, errors.New("active local release pointer unavailable")
	}
	id, err := ParseActiveTarget(target)
	if err != nil {
		return result, err
	}
	versions := filepath.Join(prefix, "releases")
	if err := security.Private(versions, true); err != nil {
		return result, errors.New("local release inventory unavailable")
	}
	destination := filepath.Join(versions, id)
	if err := security.Private(destination, true); err != nil {
		return result, errors.New("active local release bundle unavailable")
	}
	bundle, err := root.OpenRoot(target)
	if err != nil {
		return result, errors.New("active local release bundle unavailable")
	}
	body, readErr := readFixed(bundle, envelopeName, 16<<10)
	closeErr := bundle.Close()
	if readErr != nil || closeErr != nil {
		return result, errors.New("active local release envelope unavailable")
	}
	var expected Envelope
	if source.DecodeCanonical(body, &expected) != nil || expected.Manifest.ID() != id ||
		!source.ValidID(expected.Manifest.Revision, 64) {
		return result, errors.New("active local release envelope does not match pointer")
	}
	cert, err := ReadCertificate(state)
	if err != nil {
		return result, err
	}
	env, _, err := Read(destination, cert, project, incarnation, expected.Manifest.Revision, now)
	if err != nil {
		return result, err
	}
	if env.Manifest.ID() != id {
		return result, errors.New("active local release bundle changed during inspection")
	}
	current, err := root.Readlink("current")
	if err != nil || current != target {
		return result, errors.New("active local release changed during inspection")
	}
	return Activation{Current: filepath.Join(prefix, "current"), Release: id, Revision: env.Manifest.Revision}, nil
}
