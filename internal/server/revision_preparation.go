// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"errors"
	"strings"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

// This private source preparation component does not publish, authorize or query
// a database. Its transaction caller resolves every input in the authenticated
// project, checks current authority/ownership/accepted-base versions and commits
// its receipt and writes atomically. Public publish-revision remains unsupported
// and unqualified; heartbeat uses the separately selected command path.
type revisionPublicationPayload struct {
	ChangeID         string  `json:"change_id"`
	DependenciesBlob string  `json:"dependencies_blob"`
	Intent           string  `json:"intent"`
	ManifestBlob     string  `json:"manifest_blob"`
	ParentID         *string `json:"parent_id"`
	TreeID           string  `json:"tree_id"`
}

type preparedRevisionPublication struct {
	changeID, intent, treeID, revisionID string
	treeBody, revisionBody               []byte
	tree                                 source.Tree
	revision                             source.Revision
}

var errRevisionPreparation = errors.New("invalid revision preparation")

// prepareRevisionPublication validates actual bounded canonical bytes using the
// adopted K01/B02 identities. Parent bytes must come from a separately authorized
// project lookup; hashes prove content identity, never tenant access or freshness.
// blobs supplies complete current and parent content. It is read only, is never
// retained, and must not be mutated during this call.
func prepareRevisionPublication(c wire.Command, manifest, dependencies, parentBody, parentManifest []byte, blobs map[string][]byte) (preparedRevisionPublication, error) {
	out, err := prepareRevisionMetadata(c, manifest, dependencies, parentBody, parentManifest)
	if err != nil || validateRevisionTree(out.tree, blobs) != nil {
		return preparedRevisionPublication{}, errRevisionPreparation
	}
	if out.revision.ParentID != nil {
		var before source.Tree
		if source.DecodeCanonical(parentManifest, &before) != nil || validateRevisionTree(before, blobs) != nil {
			return preparedRevisionPublication{}, errRevisionPreparation
		}
	}
	return out, nil
}

// Metadata preparation does not prove content availability or authorization.
// Its only caller publishing SQL must validate BOTH trees' actual project bytes
// in separate stages before writing. This avoids retaining two 32 MiB source maps.
func prepareRevisionMetadata(c wire.Command, manifest, dependencies, parentBody, parentManifest []byte) (preparedRevisionPublication, error) {
	var out preparedRevisionPublication
	if c.Action != "publish-revision" || c.Schema != "codevium.commands/v1" || !source.ValidID(c.RequestID, 32) ||
		len(c.Payload) > wire.MaxCommand || c.Incarnation == nil || !source.ValidID(*c.Incarnation, 64) ||
		c.ObjectiveID == nil || !source.ValidID(*c.ObjectiveID, 32) ||
		(c.BaseRevision != nil && !source.ValidID(*c.BaseRevision, 64)) || (c.TaskID != nil && !source.ValidID(*c.TaskID, 32)) {
		return out, errRevisionPreparation
	}
	encoded, err := source.Canonical(c)
	if err != nil || len(encoded) > wire.MaxCommand {
		return out, errRevisionPreparation
	}
	if _, err = wire.Parse(encoded); err != nil {
		return out, errRevisionPreparation
	}
	p, err := wire.Payload[revisionPublicationPayload](c)
	if err != nil || !source.ValidID(p.ChangeID, 32) || len(p.Intent) == 0 || len(p.Intent) > 4096 || strings.ContainsRune(p.Intent, 0) ||
		!source.ValidID(p.ManifestBlob, 64) || !source.ValidID(p.DependenciesBlob, 64) || !source.ValidID(p.TreeID, 64) ||
		(p.ParentID == nil) != (c.BaseRevision == nil) || (p.ParentID != nil && (*p.ParentID != *c.BaseRevision || !source.ValidID(*p.ParentID, 64))) {
		return out, errRevisionPreparation
	}
	if len(manifest) > source.MaxManifestBytes || len(dependencies) > source.MaxManifestBytes ||
		len(parentBody) > source.MaxManifestBytes || len(parentManifest) > source.MaxManifestBytes ||
		source.ID("blob", manifest) != p.ManifestBlob || source.ID("blob", dependencies) != p.DependenciesBlob || source.ID("tree", manifest) != p.TreeID {
		return out, errRevisionPreparation
	}
	var tree source.Tree
	var deps source.Dependencies
	if source.DecodeCanonical(manifest, &tree) != nil || source.DecodeCanonical(dependencies, &deps) != nil {
		return out, errRevisionPreparation
	}
	before := source.Tree{}
	if p.ParentID == nil {
		if len(parentBody) != 0 || len(parentManifest) != 0 {
			return out, errRevisionPreparation
		}
	} else {
		var parent source.Revision
		if source.ID("revision", parentBody) != *p.ParentID || source.DecodeCanonical(parentBody, &parent) != nil ||
			!source.ValidID(parent.ChangeID, 32) || !source.ValidID(parent.TreeID, 64) ||
			source.ID("tree", parentManifest) != parent.TreeID || source.DecodeCanonical(parentManifest, &before) != nil {
			return out, errRevisionPreparation
		}
	}
	if source.ValidateDependencies(deps, before, tree) != nil {
		return out, errRevisionPreparation
	}
	revision := source.Revision{ChangeID: p.ChangeID, Dependencies: deps, ParentID: p.ParentID, TreeID: p.TreeID}
	body, err := source.Canonical(revision)
	if err != nil || len(body) > source.MaxManifestBytes {
		return out, errRevisionPreparation
	}
	// Decoders own their strings/slices; these copies also detach retained wire
	// bytes from caller buffers. No caller-owned blob values survive in out.
	out = preparedRevisionPublication{changeID: p.ChangeID, intent: p.Intent, treeID: p.TreeID,
		revisionID: source.ID("revision", body), treeBody: bytes.Clone(manifest), revisionBody: body,
		tree: tree, revision: revision}
	return out, nil
}

// The shared semantic validator hashes content before checking each file size.
// Bound all referenced work first; never traverse unrelated caller map entries.
// Allocating/loading the caller's input still requires separate API admission.
func validateRevisionTree(tree source.Tree, blobs map[string][]byte) error {
	if len(tree) > source.ServerMaxEntries {
		return errRevisionPreparation
	}
	total := 0
	for _, entry := range tree {
		if entry.Blob == nil {
			continue
		}
		n := len(blobs[*entry.Blob])
		if n > source.ServerMaxFileBytes || n > source.MaxSourceBytes-total {
			return errRevisionPreparation
		}
		total += n
	}
	return tree.ValidateServer(blobs)
}
