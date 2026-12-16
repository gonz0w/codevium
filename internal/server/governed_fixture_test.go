// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
)

const (
	wrongJob     = 2000
	fixedJob     = 2001
	hotJob       = 2010
	capacityJob  = 2100
	artifactSize = 4 << 20
)

func TestPostgresGovernedPreflightAPI(t *testing.T) { runPostgresContract(t, governedPreflight) }
func TestPostgresGovernedSustainedAPI(t *testing.T) { runPostgresContract(t, governedSustained) }

func loadProject(n int) string {
	if n >= queueFirst && n <= globalOverflow {
		return turnID(queueProject(n))
	}
	if n >= hotJob && n < hotJob+4 {
		return turnID(1)
	}
	if n == fixedJob {
		n = wrongJob
	}
	return turnID(1 + n%200)
}

var loadHistory = sync.OnceValue(initialHistory)

type buildInput struct {
	base      source.CompositionMember
	proposals []source.CompositionMember
	composed  source.Composition
	tree      source.Tree
	blobs     map[string][]byte
}

func (b buildInput) download() []byte {
	buf := make([]byte, 0, 1<<20)
	for _, entry := range b.tree {
		buf = append(buf, b.blobs[*entry.Blob]...)
	}
	return buf
}

// Derive expected HTTP responses from the campaign seed, never from returned
// source, artifact bytes, a previous execution or a controller's assertions.
func expectedVector(n int) (v [8]int) {
	if n == fixedJob {
		n = wrongJob
	}
	for i := range v {
		hash := sha256.Sum256(fmt.Appendf(nil, "CV-T17/51/%d/%d", n, i))
		v[i] = int(binary.BigEndian.Uint32(hash[:4]))
	}
	return
}

func expectedChecks(n int) []validation.HTTPCheck {
	var out []validation.HTTPCheck
	for i, v := range expectedVector(n) {
		out = append(out, validation.HTTPCheck{ID: "check" + strconv.Itoa(i), Method: "GET", Path: "/value/" + strconv.Itoa(i), Body: strconv.Itoa(v), Status: 200})
	}
	return out
}

func buildFixture(n int) buildInput {
	h := loadHistory()
	b := buildInput{blobs: make(map[string][]byte)}
	for _, e := range h.tree {
		b.blobs[*e.Blob] = h.blobs[*e.Blob]
	}
	change := func(parent string, before source.Tree, index, serial int, body []byte) source.CompositionMember {
		tree := slices.Clone(before)
		id := fixtureID("blob", body)
		b.blobs[id] = body
		tree[index].Blob = &id
		deps, err := source.NewDependencies(before, tree, nil, nil)
		if err != nil {
			panic(err)
		}
		rev := source.Revision{ChangeID: turnID(100000 + serial), ParentID: &parent, TreeID: fixtureID("tree", fixtureJSON(tree)), Dependencies: deps}
		return source.CompositionMember{ID: fixtureID("revision", fixtureJSON(rev)), Revision: rev, Tree: tree}
	}
	// A fixed loopback-only service chooses its own port for simultaneous starts.
	code := bytes.SplitN(fixtureFile("main.go", 0), []byte("// main.go"), 2)[0]
	code = bytes.Replace(code, []byte(`"net/http"`), []byte(`"net/http";"net"`), 1)
	code = bytes.Replace(code, []byte(`http.ListenAndServe(":8080",nil)`), []byte(`l,e:=net.Listen("tcp","127.0.0.1:0");if e!=nil{panic(e)};fmt.Println(l.Addr());http.Serve(l,nil)`), 1)
	code = append(code, "//"...)
	code = append(code, bytes.Repeat([]byte("x"), 8191-len(code))...)
	sequence := n
	if n == fixedJob {
		sequence = wrongJob
	}
	b.base = change(h.tip, h.tree, 1, sequence*10, append(code, '\n'))
	for i, v := range expectedVector(n) {
		if n == wrongJob && i == 3 {
			v++
		}
		member := change(b.base.ID, b.base.Tree, 120+i, n*10+i+1, fixtureFile(b.base.Tree[120+i].Path, v))
		b.proposals = append(b.proposals, member)
	}
	var err error
	b.composed, b.tree, err = source.ComposeSameBase(turnID(70000+sequence), b.base.ID, b.base.Tree, b.proposals)
	if err != nil {
		panic(err)
	}
	return b
}

func TestGovernedFixture(t *testing.T) {
	bad, good := buildFixture(wrongJob), buildFixture(fixedJob)
	if bad.base.ID != good.base.ID || bad.composed.TreeID == good.composed.TreeID || len(good.composed.Members) != 8 || expectedVector(wrongJob) != expectedVector(fixedJob) {
		t.Fatal("invalid repair")
	}
	for _, b := range []buildInput{bad, good, buildFixture(0)} {
		if len(b.tree) != 128 || len(b.download()) != 1<<20 || fixtureID("tree", fixtureJSON(b.tree)) != b.composed.TreeID {
			t.Fatal("invalid tree")
		}
		for i, e := range b.tree {
			body := b.blobs[*e.Blob]
			if len(body) != 8192 || fixtureID("blob", body) != *e.Blob || e.Path != loadHistory().tree[i].Path {
				t.Fatal("invalid file", i)
			}
		}
	}
}
