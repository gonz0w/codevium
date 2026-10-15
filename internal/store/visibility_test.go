// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"testing"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
)

func TestBlobVisibilityRequiresPublicationOrOwnCompletedUpload(t *testing.T) {
	l := authorityLab(t)
	tasks := l.create(t)
	task := l.claim(t, "agent-a", tasks[0])
	a, err := security.Identity(l.certs["agent-a"])
	if err != nil {
		t.Fatal(err)
	}
	b, err := security.Identity(l.certs["agent-b"])
	if err != nil {
		t.Fatal(err)
	}
	visible := func(id, principal string) bool {
		t.Helper()
		tx, err := l.s.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		return l.s.blobVisible(tx, id, principal)
	}
	data := []byte("private until completed and published")
	id := source.ID("blob", data)
	if visible(id, a) || visible(id, b) {
		t.Fatal("unknown blob visible")
	}
	l.must(t, "agent-a", l.command(t, "put-blob", Chunk{BlobID: id, Bytes: data[:7], TotalBytes: len(data)}, &task))
	if visible(id, a) || visible(id, b) {
		t.Fatal("partial upload visible")
	}
	l.must(t, "agent-a", l.command(t, "put-blob", Chunk{BlobID: id, Bytes: data[7:], Offset: 7, TotalBytes: len(data), Final: true}, &task))
	if !visible(id, a) || visible(id, b) {
		t.Fatal("completed private upload lost principal boundary")
	}
	inspection := l.command(t, "inspect", struct {
		ID     *string `json:"id"`
		Kind   string  `json:"kind"`
		Offset int     `json:"offset"`
	}{&id, "blob", 0}, nil)
	l.must(t, "agent-a", inspection)
	_, err = l.do("agent-b", inspection)
	expectFault(t, err, "scope-rejected")
	// The blob already exists globally, but existence is not visibility.
	if _, err := l.s.db.Exec("DELETE FROM requests WHERE principal=?", a); err != nil {
		t.Fatal(err)
	}
	if visible(id, a) || visible(id, b) {
		t.Fatal("unreferenced blob became visible")
	}
	_ = publish(t, l.s, nil, "", map[string]string{"public.txt": string(data)})
	if !visible(id, a) || !visible(id, b) {
		t.Fatal("published objective source not shared")
	}
	l.must(t, "agent-b", inspection)
	// Query errors fail closed; no later witness is used after a damaged store.
	if _, err := l.s.db.Exec("DROP TABLE requests"); err != nil {
		t.Fatal(err)
	}
	if visible(source.ID("blob", []byte("missing")), a) {
		t.Fatal("lookup error granted visibility")
	}
}
