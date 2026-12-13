// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"errors"

	"github.com/gonz0w/codevium/internal/source"
)

// VerifyTree checks a complete source snapshot against the signed tree identity.
// The caller verifies the snapshot's paths, modes and blob bytes before this call.
func (p Predicate) VerifyTree(tree source.Tree) error {
	if !source.ValidID(p.TreeID, 64) || tree == nil {
		return errors.New("source differs from signed acceptance evidence")
	}
	id, err := source.ObjectID("tree", tree)
	if err != nil || id != p.TreeID {
		return errors.New("source differs from signed acceptance evidence")
	}
	return nil
}
