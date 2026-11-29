// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

// RecoverPublicationID binds a successful historical response to the exact
// publication inputs. It does not establish current ownership or acceptance.
func RecoverPublicationID(p PublicationPayload, dependencies []byte, response wire.Response) (string, error) {
	if !source.ValidID(p.ChangeID, 32) || !source.ValidID(p.TreeID, 64) || !source.ValidID(p.ManifestBlob, 64) ||
		!source.ValidID(p.DependenciesBlob, 64) || p.ParentID == nil || !source.ValidID(*p.ParentID, 64) ||
		p.Intent == "" || len(p.Intent) > 4096 || !utf8.ValidString(p.Intent) || strings.ContainsRune(p.Intent, 0) ||
		len(dependencies) > source.MaxManifestBytes || source.ID("blob", dependencies) != p.DependenciesBlob {
		return "", errors.New("invalid original publication inputs")
	}
	var deps source.Dependencies
	if source.DecodeCanonical(dependencies, &deps) != nil || deps.Reads == nil || deps.Revisions == nil || deps.Writes == nil {
		return "", errors.New("canonical publication dependencies required")
	}
	if response.Schema != "codevium.responses/v1" || response.Category != "ok" || response.NextAction != nil || response.Reason != nil ||
		!source.ValidID(response.RequestID, 32) || !source.ValidID(response.Incarnation, 64) || response.Versions.Objective < 1 || response.Versions.Task < 1 {
		return "", errors.New("successful publication response required")
	}
	var reported struct {
		ChangeID   string `json:"change_id"`
		RevisionID string `json:"revision_id"`
		TreeID     string `json:"tree_id"`
	}
	if source.DecodeCanonical(response.Data, &reported) != nil || reported.ChangeID != p.ChangeID || reported.TreeID != p.TreeID {
		return "", errors.New("publication response differs from original change and tree")
	}
	id, err := source.ObjectID("revision", source.Revision{ChangeID: p.ChangeID, Dependencies: deps, ParentID: p.ParentID, TreeID: p.TreeID})
	if err != nil || reported.RevisionID != id {
		return "", errors.New("publication response differs from original revision")
	}
	return id, nil
}
