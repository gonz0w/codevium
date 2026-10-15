// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
)

const MaxReplacements = 3

type Session struct {
	Cache  string `json:"cache"`
	Group  int    `json:"group"`
	ID     string `json:"id"`
	Schema string `json:"schema"`
}

func SessionPath(root string) string { return filepath.Join(root, "security", "validation.run") }
func (s Session) Scratch(root string) string {
	return filepath.Join(root, "scratch", "validation-worker-"+s.ID)
}
func (s Session) valid() bool {
	return s.Schema == "codevium.verifier-session/v1" && source.ValidID(s.ID, 32) && s.Group >= 0 && s.Group <= 1<<31-1 && filepath.Dir(s.Cache) == filepath.Clean(os.TempDir()) && filepath.Base(s.Cache) == "codevium-validation-cache-"+s.ID
}

func NewSession(root string) (s Session, err error) {
	if _, err = os.Lstat(SessionPath(root)); !os.IsNotExist(err) {
		return s, errors.New("verifier session already owned")
	}
	if err = security.Private(filepath.Join(root, "scratch"), true); err != nil {
		return s, err
	}
	s.ID, err = source.NewID()
	if err != nil {
		return s, err
	}
	s.Schema = "codevium.verifier-session/v1"
	s.Cache = filepath.Join(os.TempDir(), "codevium-validation-cache-"+s.ID)
	// Persist deterministic ownership intent before allocating either directory.
	// A process cannot start until a later durable group authorization.
	if err = SaveSession(root, s); err != nil {
		return s, err
	}
	ownedCache, ownedScratch := false, false
	defer func() {
		if err != nil {
			if ownedCache {
				_ = os.RemoveAll(s.Cache)
			}
			if ownedScratch {
				_ = os.RemoveAll(s.Scratch(root))
			}
		}
	}()
	if err = os.Mkdir(s.Cache, 0700); err != nil {
		return s, err
	}
	ownedCache = true
	if err = security.Atomic(filepath.Join(s.Cache, "owner"), []byte(s.ID)); err != nil {
		return s, err
	}
	if err = os.Mkdir(s.Scratch(root), 0700); err != nil {
		return s, err
	}
	ownedScratch = true
	if err = security.Atomic(filepath.Join(s.Scratch(root), "owner"), []byte(s.ID)); err != nil {
		return s, err
	}

	return s, SaveSession(root, s)
}

func SaveSession(root string, s Session) error {
	if !s.valid() {
		return errors.New("invalid verifier ownership")
	}
	body, e := source.Canonical(s)
	if e != nil {
		return e
	}
	return security.Atomic(SessionPath(root), body)
}

func LoadSession(root string) (s Session, err error) {
	body, err := security.ReadPrivate(SessionPath(root), 4096)
	if err != nil {
		return s, err
	}
	if err = source.DecodeCanonical(body, &s); err != nil {
		return s, err
	}
	if !s.valid() {
		return s, errors.New("invalid verifier ownership")
	}
	return s, nil
}

// WaitGroupAbsent never signals a recorded group. PID reuse can only retain debt.
func WaitGroupAbsent(ctx context.Context, group int) error {
	if group == 0 { // Launch authorization was never published.
		return nil
	}
	if group < 1 {
		return ErrCleanupDebt
	}
	for {
		if e := syscall.Kill(-group, 0); errors.Is(e, syscall.ESRCH) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ErrCleanupDebt
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func RemovePrivate(path string) error {
	if e := os.Remove(path); e != nil && !os.IsNotExist(e) {
		return e
	}
	dir, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}

func ownedDirectory(dir, id string, missingOK bool) error {
	if _, e := os.Lstat(dir); missingOK && os.IsNotExist(e) {
		return nil
	}
	if e := security.Private(dir, true); e != nil {
		return ErrCleanupDebt
	}
	owner, e := security.ReadPrivate(filepath.Join(dir, "owner"), 64)
	if e != nil || string(owner) != id {
		return ErrCleanupDebt
	}
	return nil
}

func CheckSessionOwnership(root string, s Session) error {
	if !s.valid() {
		return ErrCleanupDebt
	}
	for _, dir := range []string{s.Cache, s.Scratch(root)} {
		if e := ownedDirectory(dir, s.ID, false); e != nil {
			return e
		}
	}
	return nil
}

func RetireSession(ctx context.Context, root string, s Session) error {
	if !s.valid() {
		return ErrCleanupDebt
	}
	if e := WaitGroupAbsent(ctx, s.Group); e != nil {
		return e
	}
	current, e := LoadSession(root)
	if e != nil || current != s {
		return ErrCleanupDebt
	}
	if e = prepareRetirement(root, s); e != nil {
		return e
	}
	for _, dir := range []string{s.Cache, s.Scratch(root)} {
		if e = os.RemoveAll(dir); e != nil {
			return ErrCleanupDebt
		}
	}
	// Remove the receipt before the session; a crash between them can recreate an
	// empty retirement from proved directory absence without allowing a new launch.
	if e = RemovePrivate(filepath.Join(root, "security", "validation.retiring")); e != nil {
		return e
	}
	return RemovePrivate(SessionPath(root))
}

func SessionStarts(root string) (int, error) {
	path := filepath.Join(root, "security", "validation.starts")
	body, e := security.ReadPrivate(path, 16)
	if e != nil {
		return 0, e
	}
	n, e := strconv.Atoi(string(body))
	if e != nil || n < 0 || n > MaxReplacements+1 || strconv.Itoa(n) != string(body) {
		return 0, errors.New("invalid verifier attempt counter")
	}
	return n, nil
}

func ChargeSession(root string) error {
	n, e := SessionStarts(root)
	if e != nil {
		return e
	}
	if n >= MaxReplacements+1 {
		return errors.New("verifier replacement budget exhausted")
	}
	return security.Atomic(filepath.Join(root, "security", "validation.starts"), []byte(strconv.Itoa(n+1)))
}
