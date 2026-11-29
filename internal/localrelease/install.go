// SPDX-License-Identifier: BSD-3-Clause

package localrelease

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
)

type Activation struct {
	Current  string `json:"current"`
	Release  string `json:"release"`
	Revision string `json:"revision"`
}

func makePrivate(dir string) error {
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return security.Private(dir, true)
}

func localIdentity(state string) (project, incarnation string, err error) {
	resolved, err := filepath.EvalSymlinks(state)
	if err != nil || !filepath.IsAbs(state) || filepath.Clean(state) != state || resolved != state || security.Private(state, true) != nil {
		return "", "", errors.New("private installed local state required")
	}
	body, err := security.ReadPrivate(filepath.Join(state, "installation.json"), 65536)
	var installed struct {
		Project     string `json:"project"`
		Incarnation string `json:"incarnation"`
	}
	if err != nil || json.Unmarshal(body, &installed) != nil || !source.ValidID(installed.Project, 32) || !source.ValidID(installed.Incarnation, 64) {
		return "", "", errors.New("installed local authority unavailable")
	}
	return installed.Project, installed.Incarnation, nil
}

// CheckExpectedCurrent compares an inspected release ID with the literal active
// pointer. An empty expectation preserves an unconditional installation.
func CheckExpectedCurrent(expected, target string) error {
	if expected == "" {
		return nil
	}
	if !source.ValidID(expected, 64) {
		return errors.New("invalid expected active local release")
	}
	if target == "" {
		return errors.New("expected active local release is unavailable")
	}
	current, err := ParseActiveTarget(target)
	if err != nil {
		return err
	}
	if current != expected {
		return errors.New("active local release differs from expected release")
	}
	return nil
}

// currentRelease runs while the installer holds its activation lock, before
// staging a version or changing the pointer.
func currentRelease(prefix, expected string) (string, error) {
	previous, err := os.Readlink(filepath.Join(prefix, "current"))
	if err == nil {
		if _, err := ParseActiveTarget(previous); err != nil {
			return "", err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := CheckExpectedCurrent(expected, previous); err != nil {
		return "", err
	}
	return previous, nil
}

// Install verifies the bundle with the deployment's enrolled release signer.
// A single pointer change activates a complete set. The database and older
// version directories are left in place for an explicit subsequent restart.
func Install(state, dir, revision string, now time.Time) (Activation, error) {
	return InstallIfCurrent(state, dir, revision, "", now)
}

// InstallIfCurrent also checks an optional inspected release ID under the
// activation lock. A mismatch leaves the selected release and versions intact.
func InstallIfCurrent(state, dir, revision, expected string, now time.Time) (Activation, error) {
	return InstallIfExpected(state, dir, revision, expected, "", now)
}

// InstallIfExpected verifies an optional candidate ID before touching runtime
// state, then checks the expected active release under the activation lock.
func InstallIfExpected(state, dir, revision, expected, expectedBundle string, now time.Time) (Activation, error) {
	var result Activation
	if expectedBundle != "" && !source.ValidID(expectedBundle, 64) {
		return result, errors.New("invalid expected candidate local release")
	}
	if expected != "" && !source.ValidID(expected, 64) {
		return result, errors.New("invalid expected active local release")
	}
	if runtime.GOOS+"/"+runtime.GOARCH != Target {
		return result, errors.New("local signed releases require darwin/arm64")
	}
	project, incarnation, err := localIdentity(state)
	if err != nil {
		return result, err
	}
	cert, err := ReadCertificate(state)
	if err != nil {
		return result, err
	}
	env, binaries, err := Read(dir, cert, project, incarnation, revision, now)
	if err != nil {
		return result, err
	}
	if err := CheckExpectedBundle(expectedBundle, env.Manifest.ID()); err != nil {
		return result, err
	}
	prefix := filepath.Join(state, "runtime")
	if err := makePrivate(prefix); err != nil {
		return result, err
	}
	lock, err := os.OpenFile(filepath.Join(prefix, "install.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return result, err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return result, errors.New("another local release installation is active")
	}
	previous, err := currentRelease(prefix, expected)
	if err != nil {
		return result, err
	}
	versions := filepath.Join(prefix, "releases")
	if err := makePrivate(versions); err != nil {
		return result, err
	}
	id := env.Manifest.ID()
	current := filepath.Join(prefix, "current")
	target := filepath.Join("releases", id)
	destination := filepath.Join(versions, id)
	if _, err := os.Lstat(destination); errors.Is(err, os.ErrNotExist) {
		staging, err := os.MkdirTemp(versions, ".install-")
		if err != nil {
			return result, err
		}
		defer os.RemoveAll(staging)
		bundle := filepath.Join(staging, "release")
		if err := Write(bundle, env, binaries); err != nil {
			return result, err
		}
		if err := os.Rename(bundle, destination); err != nil {
			return result, err
		}
		if err := syncDir(versions); err != nil {
			return result, err
		}
	} else if err != nil {
		return result, err
	}
	installed, _, err := Read(destination, cert, project, incarnation, revision, now)
	if err != nil || installed.Manifest.ID() != id {
		return result, errors.New("installed release readback failed")
	}
	if previous != target {
		staging, err := os.MkdirTemp(prefix, ".activate-")
		if err != nil {
			return result, err
		}
		defer os.RemoveAll(staging)
		link := filepath.Join(staging, "current")
		if err := os.Symlink(target, link); err != nil {
			return result, err
		}
		if err := os.Rename(link, current); err != nil {
			return result, err
		}
		if err := syncDir(prefix); err != nil {
			return result, errors.New("release activation durability uncertain; inspect current")
		}
	}
	if err := syncDir(state); err != nil {
		return result, errors.New("release activation durability uncertain; inspect current")
	}
	return Activation{current, id, revision}, nil
}
