// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"errors"
	"io"

	"github.com/gonz0w/codevium/internal/source"
)

// VerifyArtifact checks retrieved bytes against both signed content bindings.
func (p Predicate) VerifyArtifact(data []byte) error {
	if !source.ValidID(p.ArtifactBlob, 64) || !source.ValidID(p.ArtifactSHA256, 64) ||
		source.ID("blob", data) != p.ArtifactBlob || Raw(data) != p.ArtifactSHA256 {
		return errors.New("artifact differs from signed acceptance evidence")
	}
	return nil
}

// WriteVerifiedArtifact checks both signed bindings before writing any bytes.
func (p Predicate) WriteVerifiedArtifact(writer io.Writer, data []byte) error {
	if err := p.VerifyArtifact(data); err != nil {
		return err
	}
	n, err := writer.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}
