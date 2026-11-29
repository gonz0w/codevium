// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"errors"
	"slices"

	"github.com/gonz0w/codevium/internal/source"
)

// VerifyMembers compares one repair or two expected proposals with the exact
// canonical member set in signed evidence. Caller order is immaterial.
func (p Predicate) VerifyMembers(expected []string) error {
	if len(expected) < 1 || len(expected) > 2 || len(p.Members) != len(expected) {
		return errors.New("expected proposals differ from signed acceptance members")
	}
	selected := slices.Clone(expected)
	slices.Sort(selected)
	for i, member := range selected {
		if !source.ValidID(member, 64) || i > 0 && selected[i-1] == member ||
			!source.ValidID(p.Members[i], 64) || i > 0 && p.Members[i-1] >= p.Members[i] ||
			member != p.Members[i] {
			return errors.New("expected proposals differ from signed acceptance members")
		}
	}
	return nil
}
