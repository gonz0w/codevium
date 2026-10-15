// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
)

type directoryIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}
type retirement struct {
	Cache   directoryIdentity `json:"cache"`
	Group   int               `json:"group"`
	ID      string            `json:"id"`
	Schema  string            `json:"schema"`
	Scratch directoryIdentity `json:"scratch"`
}

func directoryID(path string) (directoryIdentity, error) {
	if _, e := os.Lstat(path); os.IsNotExist(e) {
		return directoryIdentity{}, nil
	}
	if e := security.Private(path, true); e != nil {
		return directoryIdentity{}, e
	}
	info, e := os.Lstat(path)
	if e != nil {
		return directoryIdentity{}, e
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return directoryIdentity{}, errors.New("directory identity unavailable")
	}
	return directoryIdentity{uint64(stat.Dev), stat.Ino}, nil
}

// Prepare retirement after absence is proved, before deleting any ownership
// marker. Directory identities let recovery continue a partial recursive delete
// while rejecting a directory substituted at the same path.
func prepareRetirement(root string, s Session) error {
	path := filepath.Join(root, "security", "validation.retiring")
	body, e := security.ReadPrivate(path, 4096)
	if e == nil {
		var r retirement
		if e = source.DecodeCanonical(body, &r); e != nil {
			return e
		}
		if r.ID != s.ID || r.Group != s.Group || r.Schema != "codevium.verifier-retirement/v1" {
			return ErrCleanupDebt
		}
		for _, entry := range []struct {
			Path     string
			Identity directoryIdentity
		}{{s.Cache, r.Cache}, {s.Scratch(root), r.Scratch}} {
			current, err := directoryID(entry.Path)
			if err != nil || current != (directoryIdentity{}) && current != entry.Identity {
				return ErrCleanupDebt
			}
		}
		return nil
	}
	if !os.IsNotExist(e) {
		return e
	}
	for _, dir := range []string{s.Cache, s.Scratch(root)} {
		if e = ownedDirectory(dir, s.ID, true); e != nil {
			return e
		}
	}
	cache, e := directoryID(s.Cache)
	if e != nil {
		return e
	}
	scratch, e := directoryID(s.Scratch(root))
	if e != nil {
		return e
	}
	body, e = source.Canonical(retirement{cache, s.Group, s.ID, "codevium.verifier-retirement/v1", scratch})
	if e != nil {
		return e
	}
	return security.Atomic(path, body)
}
