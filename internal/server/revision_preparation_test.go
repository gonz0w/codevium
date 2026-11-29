// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

// Independent format oracle: literal canonical JSON and the adopted domain
// separator, never the source serializer/identity/dependency constructor.
func revisionOracleID(kind string, body []byte) string {
	h := sha256.Sum256(append([]byte("codevium/"+kind+"/v1\x00"), body...))
	return hex.EncodeToString(h[:])
}

func TestRevisionClientPreparationMatchesActualPublicationVerifier(t *testing.T) {
	base := t.TempDir()
	project := func(name, decision string) string {
		t.Helper()
		dir := filepath.Join(base, name)
		if os.Mkdir(dir, 0700) != nil || os.Mkdir(filepath.Join(dir, "docs"), 0755) != nil {
			t.Fatal("fixture directory unavailable")
		}
		for name, body := range map[string]string{"main.go": "package main\nfunc main() {}\n", "docs/brief.md": "# Serve HTTP\n", "docs/research.md": "# Research hypothesis\n", "docs/decision.md": decision, "docs/acceptance.md": "# Independent acceptance required\n"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	before := project("before", "# Initial decision\n")
	first, err := serverclient.PrepareRevision(serverclient.Preparation{ChangeID: strings.Repeat("e", 32), Intent: "Initial service and dossier", SourceDirectory: before, OutputDirectory: filepath.Join(base, "first")})
	if err != nil {
		t.Fatal(err)
	}
	f := newRevisionFixture(0, nil)
	f.blobs = map[string][]byte{}
	read := func(dir, name string) []byte {
		t.Helper()
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	verify := func(p serverclient.PreparationResult) {
		t.Helper()
		f.manifest, f.dependencies = read(p.OutputDirectory, "tree.json"), read(p.OutputDirectory, "dependencies.json")
		f.c.Payload = read(p.OutputDirectory, "payload.json")
		entries, err := os.ReadDir(filepath.Join(p.OutputDirectory, "blobs"))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			f.blobs[entry.Name()] = read(p.OutputDirectory, "blobs/"+entry.Name())
		}
		out, err := f.prepare()
		if err != nil || out.revisionID != p.RevisionID || out.treeID != p.Payload.TreeID || !bytes.Equal(out.revisionBody, read(p.OutputDirectory, "revision.json")) {
			t.Fatal("actual publication preparation rejects client native objects", err)
		}
	}
	verify(first)
	f.parent, f.parentManifest = read(first.OutputDirectory, "revision.json"), read(first.OutputDirectory, "tree.json")
	f.c.BaseRevision = &first.RevisionID
	after := project("after", "# Revised decision, original evidence retained\n")
	second, err := serverclient.PrepareRevision(serverclient.Preparation{ChangeID: strings.Repeat("e", 32), Intent: "Revise only the decision", SourceDirectory: after, OutputDirectory: filepath.Join(base, "second"), ParentDirectory: before, ParentRevisionFile: filepath.Join(first.OutputDirectory, "revision.json")})
	if err != nil {
		t.Fatal(err)
	}
	verify(second)
}

type revisionFixture struct {
	c                      wire.Command
	manifest, dependencies []byte
	parent, parentManifest []byte
	blobs                  map[string][]byte
}

func newRevisionFixture(files int, content []byte) revisionFixture {
	inc, objective, task := strings.Repeat("a", 64), strings.Repeat("b", 32), strings.Repeat("c", 32)
	f := revisionFixture{c: wire.Command{Action: "publish-revision", ExpiresUnix: 1900000000,
		ExpectedVersion: 1, Incarnation: &inc, ObjectiveID: &objective, RequestID: strings.Repeat("d", 32),
		Schema: "codevium.commands/v1", TaskID: &task, WorkerEpoch: 1}}
	entries, reads, writes := []string{}, []string{}, []string{}
	blob := revisionOracleID("blob", content)
	for i := range files {
		path := fmt.Sprintf("file%04d.go", i)
		entries = append(entries, fmt.Sprintf(`{"blob":%q,"kind":"file","mode":420,"path":%q}`, blob, path))
		preimage := fmt.Sprintf(`{"blob":null,"exists":false,"kind":null,"members":[],"mode":null,"path":%q}`, path)
		reads = append(reads, fmt.Sprintf(`{"path":%q,"version":%q}`, path, revisionOracleID("read", []byte(preimage))))
		writes = append(writes, fmt.Sprintf("%q", path))
	}
	f.manifest = []byte("[" + strings.Join(entries, ",") + "]")
	f.dependencies = []byte(`{"reads":[` + strings.Join(reads, ",") + `],"revisions":[],"writes":[` + strings.Join(writes, ",") + "]}")
	f.blobs = map[string][]byte{blob: bytes.Clone(content)}
	f.bind()
	return f
}

func (f *revisionFixture) bind() {
	parent := "null"
	if f.c.BaseRevision != nil {
		parent = fmt.Sprintf("%q", *f.c.BaseRevision)
	}
	f.c.Payload = json.RawMessage(fmt.Sprintf(`{"change_id":%q,"dependencies_blob":%q,"intent":"bounded source change","manifest_blob":%q,"parent_id":%s,"tree_id":%q}`,
		strings.Repeat("e", 32), revisionOracleID("blob", f.dependencies), revisionOracleID("blob", f.manifest), parent, revisionOracleID("tree", f.manifest)))
}

func (f revisionFixture) prepare() (preparedRevisionPublication, error) {
	return prepareRevisionPublication(f.c, f.manifest, f.dependencies, f.parent, f.parentManifest, f.blobs)
}

func TestRevisionPreparationCanonicalBytesAndNoPublication(t *testing.T) {
	f := newRevisionFixture(1, []byte("package example\n"))
	out, err := f.prepare()
	if err != nil {
		t.Fatal(err)
	}
	expected := fmt.Sprintf(`{"change_id":%q,"dependencies":%s,"parent_id":null,"tree_id":%q}`,
		strings.Repeat("e", 32), f.dependencies, revisionOracleID("tree", f.manifest))
	if !bytes.Equal(out.treeBody, f.manifest) || string(out.revisionBody) != expected || out.revisionID != revisionOracleID("revision", []byte(expected)) {
		t.Fatal("actual canonical bytes or independent revision identity differ")
	}
	for i := range f.manifest {
		f.manifest[i] = 'x'
	}
	for _, b := range f.blobs {
		clear(b)
	}
	if string(out.revisionBody) != expected || out.tree[0].Path != "file0000.go" || out.revision.ChangeID != strings.Repeat("e", 32) || out.treeBody[0] != '[' {
		t.Fatal("caller data changed prepared content")
	}
	// Preparation never enables a command or reaches a database transaction.
	body, _ := source.Canonical(f.c)
	r := httptest.NewRequest(http.MethodPost, "/v1/projects/"+strings.Repeat("f", 32)+"/commands", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{{}}}
	w := httptest.NewRecorder()
	newServer(nil, strings.Repeat("a", 32)).ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatal("private preparation enabled an unqualified public action", w.Code)
	}
}

func TestRevisionPreparationRejectsCorruptionAndAmbiguity(t *testing.T) {
	cases := map[string]func(*revisionFixture){
		"manifest-hash":   func(f *revisionFixture) { f.manifest[0] = ' ' },
		"dependency-hash": func(f *revisionFixture) { f.dependencies[0] = ' ' },
		"content-hash": func(f *revisionFixture) {
			for _, b := range f.blobs {
				b[0] ^= 1
			}
		},
		"missing-content": func(f *revisionFixture) { clear(f.blobs) },
		"null-tree":       func(f *revisionFixture) { f.manifest = []byte("null"); f.bind() },
		"alternate-json":  func(f *revisionFixture) { f.manifest = append([]byte(" "), f.manifest...); f.bind() },
		"unknown-source-field": func(f *revisionFixture) {
			f.manifest = bytes.Replace(f.manifest, []byte(`"kind"`), []byte(`"extra":0,"kind"`), 1)
			f.bind()
		},
		"wrong-tree-id": func(f *revisionFixture) {
			f.c.Payload = bytes.Replace(f.c.Payload, []byte(revisionOracleID("tree", f.manifest)), []byte(strings.Repeat("0", 64)), 1)
		},
		"stale-preimage": func(f *revisionFixture) {
			f.dependencies = bytes.Replace(f.dependencies, []byte(`"version":"`), []byte(`"version":"0`), 1)
			f.bind()
		},
		"null-dependencies": func(f *revisionFixture) {
			f.dependencies = []byte(`{"reads":null,"revisions":[],"writes":[]}`)
			f.bind()
		},
		"duplicate-path": func(f *revisionFixture) {
			f.manifest = append(f.manifest[:len(f.manifest)-1], append([]byte(","), f.manifest[1:]...)...)
			f.bind()
		},
		"unsafe-path": func(f *revisionFixture) {
			f.manifest = bytes.Replace(f.manifest, []byte("file0000.go"), []byte("../file.go"), 1)
			f.bind()
		},
		"unexpected-parent":    func(f *revisionFixture) { f.parent = []byte(`{}`) },
		"missing-parent":       func(f *revisionFixture) { p := strings.Repeat("1", 64); f.c.BaseRevision = &p; f.bind() },
		"parent-base-mismatch": func(f *revisionFixture) { p := strings.Repeat("1", 64); f.c.BaseRevision = &p },
		"payload-alias": func(f *revisionFixture) {
			f.c.Payload = bytes.Replace(f.c.Payload, []byte(`"intent"`), []byte(`"Intent"`), 1)
		},
		"duplicate-payload": func(f *revisionFixture) {
			f.c.Payload = bytes.Replace(f.c.Payload, []byte(`"intent":`), []byte(`"intent":"other","intent":`), 1)
		},
		"no-objective":      func(f *revisionFixture) { f.c.ObjectiveID = nil },
		"no-incarnation":    func(f *revisionFixture) { f.c.Incarnation = nil },
		"other-action":      func(f *revisionFixture) { f.c.Action = "heartbeat" },
		"oversized-payload": func(f *revisionFixture) { f.c.Payload = bytes.Repeat([]byte(" "), wire.MaxCommand+1) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f := newRevisionFixture(1, []byte("example"))
			change(&f)
			if out, err := f.prepare(); err == nil || out.revisionID != "" || out.revisionBody != nil {
				t.Fatal("invalid source produced a candidate")
			}
		})
	}
}

func TestRevisionPreparationParentBinding(t *testing.T) {
	base := newRevisionFixture(1, []byte("old"))
	previous, err := base.prepare()
	if err != nil {
		t.Fatal(err)
	}
	f := newRevisionFixture(1, []byte("new"))
	f.parent = bytes.Clone(previous.revisionBody)
	f.parentManifest = bytes.Clone(base.manifest)
	f.c.BaseRevision = &previous.revisionID
	oldBlob := revisionOracleID("blob", []byte("old"))
	f.blobs[oldBlob] = []byte("old")
	preimage := fmt.Sprintf(`{"blob":%q,"exists":true,"kind":"file","members":[],"mode":420,"path":"file0000.go"}`, oldBlob)
	f.dependencies = []byte(fmt.Sprintf(`{"reads":[{"path":"file0000.go","version":%q}],"revisions":[],"writes":["file0000.go"]}`, revisionOracleID("read", []byte(preimage))))
	f.bind()
	if out, err := f.prepare(); err != nil || out.revision.ParentID == nil || *out.revision.ParentID != previous.revisionID {
		t.Fatal("bound parent rejected", err)
	}
	for _, which := range []string{"record", "tree", "content"} {
		t.Run(which, func(t *testing.T) {
			copy := f
			copy.parent = bytes.Clone(f.parent)
			copy.parentManifest = bytes.Clone(f.parentManifest)
			copy.blobs = map[string][]byte{}
			for id, b := range f.blobs {
				copy.blobs[id] = bytes.Clone(b)
			}
			switch which {
			case "record":
				copy.parent[0] = ' '
			case "tree":
				copy.parentManifest[0] = ' '
			case "content":
				copy.blobs[oldBlob][0] = '!'
			}
			if _, err := copy.prepare(); err == nil {
				t.Fatal("corrupt parent accepted")
			}
		})
	}
}

func TestRevisionPreparationServerBounds(t *testing.T) {
	for _, n := range []int{128, 1024, 1025} {
		f := newRevisionFixture(n, []byte("x"))
		_, err := f.prepare()
		if (err == nil) != (n <= 1024) {
			t.Fatal("server file bound", n, err)
		}
	}
	for _, n := range []int{1 << 20, (1 << 20) + 1} {
		f := newRevisionFixture(1, bytes.Repeat([]byte("x"), n))
		_, err := f.prepare()
		if (err == nil) != (n <= 1<<20) {
			t.Fatal("server per-file bound", n, err)
		}
	}
	for _, n := range []int{32, 33} {
		f := newRevisionFixture(n, bytes.Repeat([]byte("x"), 1<<20))
		_, err := f.prepare()
		if (err == nil) != (n == 32) {
			t.Fatal("reused content not charged per materialized path", n, err)
		}
	}
}

func FuzzRevisionPreparation(f *testing.F) {
	seed := newRevisionFixture(1, []byte("x"))
	f.Add(seed.manifest, seed.dependencies)
	f.Add([]byte("null"), []byte("{}"))
	f.Fuzz(func(t *testing.T, manifest, dependencies []byte) {
		if len(manifest) > source.MaxManifestBytes+1 || len(dependencies) > source.MaxManifestBytes+1 {
			return
		}
		input := newRevisionFixture(1, []byte("x"))
		input.manifest, input.dependencies = manifest, dependencies
		input.bind()
		out, err := input.prepare()
		if err == nil && (out.revisionID != revisionOracleID("revision", out.revisionBody) || !bytes.Equal(out.treeBody, manifest)) {
			t.Fatal("successful preparation lost its exact source binding")
		}
	})
}
