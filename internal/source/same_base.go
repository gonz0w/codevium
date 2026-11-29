// SPDX-License-Identifier: BSD-3-Clause
package source

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
)

var (
	ErrCompositionConflict = errors.New("source composition conflict")
	ErrOverlappingWrites   = errors.New("overlapping writes")
	ErrChangedRead         = errors.New("changed read")
)

// CompositionMember contains the immutable revision and tree loaded for a
// selected proposal. The caller supplies the authoritative base and checks
// project and objective scope before loading any member.
type CompositionMember struct {
	ID       string
	Revision Revision
	Tree     Tree
}

// ComposeSameBase combines proposals published directly against one base.
// The returned manifest still requires complete byte and tree validation
// before persistence, and independent evidence before acceptance.
func ComposeSameBase(objective, baseID string, base Tree, proposals []CompositionMember) (Composition, Tree, error) {
	if !ValidID(objective, 32) || !ValidID(baseID, 64) || base == nil || len(proposals) == 0 || len(proposals) > 8 {
		return Composition{}, nil, errors.New("invalid composition inputs")
	}
	ids := make([]string, 0, len(proposals))
	membership := map[string]bool{baseID: true}
	for _, member := range proposals {
		if !ValidID(member.ID, 64) || membership[member.ID] {
			return Composition{}, nil, errors.New("invalid or duplicate composition member")
		}
		membership[member.ID] = true
		ids = append(ids, member.ID)
	}
	view := base.Index()
	written := make(map[string]bool)
	for _, member := range proposals {
		if err := checkCompositionMember(baseID, base, member, membership); err != nil {
			return Composition{}, nil, err
		}
		after := member.Tree.Index()
		for _, path := range member.Revision.Dependencies.Writes {
			if written[path] {
				return Composition{}, nil, fmt.Errorf("%w: %w at %q", ErrCompositionConflict, ErrOverlappingWrites, path)
			}
			written[path] = true
			if entry, exists := after[path]; exists {
				view[path] = entry
			} else {
				delete(view, path)
			}
		}
	}
	final := make(Tree, 0, len(view))
	for _, entry := range view {
		final = append(final, entry)
	}
	slices.SortFunc(final, func(a, b Entry) int { return strings.Compare(a.Path, b.Path) })
	// Validate aliases after applying all writes so a case-only rename remains valid.
	folded := make(map[string]string, len(final))
	for _, entry := range final {
		key := strings.ToLower(entry.Path)
		if previous, exists := folded[key]; exists {
			return Composition{}, nil, fmt.Errorf("%w: %w at %q and %q", ErrCompositionConflict, ErrOverlappingWrites, previous, entry.Path)
		}
		folded[key] = entry.Path
		if parent := path.Dir(entry.Path); parent != "." {
			ancestor, exists := view[parent]
			if !exists || ancestor.Kind != "directory" {
				return Composition{}, nil, fmt.Errorf("%w: %w at parent %q of %q", ErrCompositionConflict, ErrOverlappingWrites, parent, entry.Path)
			}
		}
	}
	for _, member := range proposals {
		for _, read := range member.Revision.Dependencies.Reads {
			if _, ownWrite := slices.BinarySearch(member.Revision.Dependencies.Writes, read.Path); ownWrite {
				continue
			}
			version, err := final.Version(read.Path)
			if err != nil || version != read.Version {
				return Composition{}, nil, fmt.Errorf("%w: %w at %q", ErrCompositionConflict, ErrChangedRead, read.Path)
			}
		}
	}
	slices.Sort(ids)
	treeID, err := ObjectID("tree", final)
	if err != nil {
		return Composition{}, nil, err
	}
	return Composition{BaseRevision: baseID, Members: ids, ObjectiveID: objective, TreeID: treeID}, final, nil
}

func checkCompositionMember(baseID string, base Tree, member CompositionMember, membership map[string]bool) error {
	r := member.Revision
	if r.ParentID == nil || *r.ParentID != baseID {
		return fmt.Errorf("%w: proposal parent differs from base", ErrCompositionConflict)
	}
	revisionID, err := ObjectID("revision", r)
	if err != nil || revisionID != member.ID || !ValidID(r.ChangeID, 32) {
		return errors.New("composition revision identity mismatch")
	}
	treeID, err := ObjectID("tree", member.Tree)
	if err != nil || member.Tree == nil || treeID != r.TreeID {
		return errors.New("composition tree identity mismatch")
	}
	if err := ValidateDependencies(r.Dependencies, base, member.Tree); err != nil {
		return fmt.Errorf("invalid proposal dependencies: %w", err)
	}
	for _, dependency := range r.Dependencies.Revisions {
		if dependency == member.ID || !membership[dependency] {
			return fmt.Errorf("%w: missing causal dependency", ErrCompositionConflict)
		}
	}
	return nil
}
