// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"bytes"
	"errors"
	"github.com/gonz0w/codevium/internal/source"
	"io"
	"strings"
	"testing"
)

func TestVerifyArtifactChecksBothIndependentBindings(t *testing.T) {
	data := []byte("retained verified artifact")
	p := Predicate{ArtifactBlob: source.ID("blob", data), ArtifactSHA256: Raw(data)}
	if err := p.VerifyArtifact(data); err != nil {
		t.Fatal(err)
	}
	for name, proof := range map[string]Predicate{
		"typed mismatch": {ArtifactBlob: strings.Repeat("a", 64), ArtifactSHA256: p.ArtifactSHA256},
		"raw mismatch":   {ArtifactBlob: p.ArtifactBlob, ArtifactSHA256: strings.Repeat("b", 64)},
		"swapped":        {ArtifactBlob: p.ArtifactSHA256, ArtifactSHA256: p.ArtifactBlob},
		"missing":        {},
	} {
		t.Run(name, func(t *testing.T) {
			if proof.VerifyArtifact(data) == nil {
				t.Fatal("artifact binding mismatch accepted")
			}
		})
	}
	if p.VerifyArtifact([]byte("changed artifact")) == nil {
		t.Fatal("changed bytes accepted")
	}
}

type artifactWriter struct {
	n      int
	err    error
	called bool
}

func (w *artifactWriter) Write(data []byte) (int, error) { w.called = true; return w.n, w.err }

func TestWriteVerifiedArtifactBindsBytesBeforeWriting(t *testing.T) {
	data := []byte("artifact")
	good := Predicate{ArtifactBlob: source.ID("blob", data), ArtifactSHA256: Raw(data)}
	for _, p := range []Predicate{{}, {ArtifactBlob: good.ArtifactBlob, ArtifactSHA256: Raw([]byte("other"))}, {ArtifactBlob: source.ID("blob", []byte("other")), ArtifactSHA256: good.ArtifactSHA256}} {
		w := &artifactWriter{}
		if p.WriteVerifiedArtifact(w, data) == nil || w.called {
			t.Fatal("unverified bytes written")
		}
	}
	var out bytes.Buffer
	if err := good.WriteVerifiedArtifact(&out, data); err != nil || !bytes.Equal(data, out.Bytes()) {
		t.Fatal("verified bytes lost", err)
	}
	w := &artifactWriter{n: len(data) - 1}
	if !errors.Is(good.WriteVerifiedArtifact(w, data), io.ErrShortWrite) {
		t.Fatal("short write lost")
	}
	failure := errors.New("write failed")
	w = &artifactWriter{err: failure}
	if !errors.Is(good.WriteVerifiedArtifact(w, data), failure) {
		t.Fatal("write failure lost")
	}
	w = &artifactWriter{}
	if good.WriteVerifiedArtifact(w, []byte("tampered")) == nil || w.called {
		t.Fatal("changed bytes written")
	}
}
