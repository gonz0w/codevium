// SPDX-License-Identifier: BSD-3-Clause
// Package source defines format-1 immutable source identities. It never executes source.
package source

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	MaxEntries       = 1000
	MaxFiles         = 50
	MaxFileBytes     = 64 << 10
	MaxManifestBytes = 1 << 20
	MaxSourceBytes   = 32 << 20
)

// Fields in persisted objects are deliberately ordered lexicographically.
type Entry struct {
	Blob *string `json:"blob"`
	Kind string  `json:"kind"`
	Mode int     `json:"mode"`
	Path string  `json:"path"`
}
type Tree []Entry
type Read struct {
	Path    string `json:"path"`
	Version string `json:"version"`
}
type Dependencies struct {
	Reads     []Read   `json:"reads"`
	Revisions []string `json:"revisions"`
	Writes    []string `json:"writes"`
}
type Revision struct {
	ChangeID     string       `json:"change_id"`
	Dependencies Dependencies `json:"dependencies"`
	ParentID     *string      `json:"parent_id"`
	TreeID       string       `json:"tree_id"`
}
type Composition struct {
	BaseRevision string   `json:"base_revision"`
	Members      []string `json:"members"`
	ObjectiveID  string   `json:"objective_id"`
	TreeID       string   `json:"tree_id"`
}
type Member struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}
type readVersion struct {
	Blob    *string  `json:"blob"`
	Exists  bool     `json:"exists"`
	Kind    *string  `json:"kind"`
	Members []Member `json:"members"`
	Mode    *int     `json:"mode"`
	Path    string   `json:"path"`
}

func Canonical(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// DecodeCanonical rejects alternate spellings, duplicate/unknown keys, invalid
// UTF-8 and trailing input. Semantic validation also rejects null source arrays.
func DecodeCanonical(b []byte, dst any) error {
	if len(b) > MaxManifestBytes || !utf8.Valid(b) {
		return errors.New("invalid canonical object size or UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	encoded, err := Canonical(dst)
	if err != nil {
		return err
	}
	if !bytes.Equal(b, encoded) {
		return errors.New("noncanonical object")
	}
	return nil
}
func ID(kind string, b []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte("codevium/" + kind + "/v1\x00"))
	_, _ = h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}
func ObjectID(kind string, v any) (string, error) {
	b, e := Canonical(v)
	if e != nil {
		return "", e
	}
	return ID(kind, b), nil
}
func NewID() (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", e
	}
	return hex.EncodeToString(b[:]), nil
}
func ValidID(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func ValidPath(p string) bool {
	if len(p) == 0 || len(p) > 255 || strings.HasPrefix(p, "/") {
		return false
	}
	for _, c := range p {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-/", c)) {
			return false
		}
	}
	for _, c := range strings.Split(p, "/") {
		if c == "" || c == "." || c == ".." {
			return false
		}
	}
	return true
}
func Equal(a, b Entry) bool {
	return a.Path == b.Path && a.Kind == b.Kind && a.Mode == b.Mode && ((a.Blob == nil && b.Blob == nil) || (a.Blob != nil && b.Blob != nil && *a.Blob == *b.Blob))
}
func (t Tree) Index() map[string]Entry {
	m := make(map[string]Entry, len(t))
	for _, e := range t {
		m[e.Path] = e
	}
	return m
}

// Validate requires complete blob content and checks every path before publication.
func (t Tree) Validate(blobs map[string][]byte) error {
	return t.validate(blobs, MaxEntries, MaxFiles, MaxFileBytes, MaxSourceBytes)
}

func (t Tree) validate(blobs map[string][]byte, maxEntries, maxFiles, maxFileBytes, maxSourceBytes int) error {
	if t == nil || len(t) > maxEntries {
		return errors.New("invalid tree entry count")
	}
	b, err := Canonical(t)
	if err != nil {
		return err
	}
	if len(b) > MaxManifestBytes {
		return errors.New("manifest limit")
	}
	entries := map[string]Entry{}
	folded := map[string]bool{}
	files := 0
	sourceBytes := 0
	previous := ""
	for _, e := range t {
		if !ValidPath(e.Path) || e.Path <= previous || folded[strings.ToLower(e.Path)] {
			return fmt.Errorf("invalid or duplicate path: %q", e.Path)
		}
		previous = e.Path
		folded[strings.ToLower(e.Path)] = true
		if p := path.Dir(e.Path); p != "." {
			parent, ok := entries[p]
			if !ok || parent.Kind != "directory" {
				return errors.New("missing directory or unsafe ancestor")
			}
		}
		if e.Kind == "directory" {
			if e.Blob != nil || e.Mode != 0755 {
				return errors.New("invalid directory")
			}
		} else {
			files++
			if files > maxFiles {
				return errors.New("source file count limit")
			}
			if e.Blob == nil || !ValidID(*e.Blob, 64) {
				return errors.New("invalid blob reference")
			}
			content, ok := blobs[*e.Blob]
			if !ok || ID("blob", content) != *e.Blob {
				return errors.New("missing or corrupt blob")
			}
			if len(content) > maxFileBytes {
				return errors.New("file size limit")
			}
			// Count each materialized path, including deduplicated blobs and links.
			// Hash-map cardinality is not the size of a checked-out tree.
			sourceBytes += len(content)
			if sourceBytes > maxSourceBytes {
				return errors.New("source size limit")
			}
			switch e.Kind {
			case "file":
				if e.Mode != 0644 && e.Mode != 0755 {
					return errors.New("invalid file mode")
				}
			case "symlink":
				if e.Mode != 0777 {
					return errors.New("invalid link mode")
				}
			default:
				return errors.New("unknown entry kind")
			}
		}
		entries[e.Path] = e
	}
	for _, e := range t {
		if e.Kind == "symlink" {
			if err := validateLink(e, entries, blobs); err != nil {
				return err
			}
		}
	}
	return nil
}
func validateLink(e Entry, entries map[string]Entry, blobs map[string][]byte) error {
	target := string(blobs[*e.Blob])
	if target == "" || len(target) > 255 || strings.HasPrefix(target, "/") {
		return errors.New("unsafe symlink target")
	}
	stack := []string{}
	if p := path.Dir(e.Path); p != "." {
		stack = strings.Split(p, "/")
	}
	queue := strings.Split(target, "/")
	links := 0
	for len(queue) > 0 {
		token := queue[0]
		queue = queue[1:]
		if token == "" || token == "." {
			continue
		}
		if token == ".." {
			if len(stack) == 0 {
				return errors.New("escaping symlink")
			}
			stack = stack[:len(stack)-1]
			continue
		}
		if !ValidPath(token) {
			return errors.New("invalid symlink component")
		}
		name := strings.Join(append(slices.Clone(stack), token), "/")
		next, ok := entries[name]
		if ok && next.Kind == "symlink" {
			links++
			if links > 40 {
				return errors.New("symlink cycle or depth")
			}
			value := string(blobs[*next.Blob])
			if strings.HasPrefix(value, "/") {
				return errors.New("absolute symlink")
			}
			queue = append(strings.Split(value, "/"), queue...)
			continue
		}
		if ok && next.Kind != "directory" && len(queue) > 0 {
			return errors.New("non-directory symlink ancestor")
		}
		stack = append(stack, token)
	}
	return nil
}
func (t Tree) Version(p string) (string, error) {
	if p != "." && !ValidPath(p) {
		return "", errors.New("invalid read path")
	}
	v := readVersion{Members: []Member{}, Path: p}
	if p == "." {
		kind := "directory"
		v.Exists = true
		v.Kind = &kind
	}
	for _, e := range t {
		if e.Path == p {
			v.Exists = true
			v.Blob = e.Blob
			k, m := e.Kind, e.Mode
			v.Kind = &k
			v.Mode = &m
		}
		if path.Dir(e.Path) == p {
			v.Members = append(v.Members, Member{e.Kind, path.Base(e.Path)})
		}
	}
	return ObjectID("read", v)
}

// PublicationBlobIDs selects the unique content missing from a verified durable
// baseline. Callers must still upload metadata and verify the complete target tree.
func PublicationBlobIDs(before, after Tree) []string {
	known := make(map[string]bool)
	for _, entry := range before {
		if entry.Blob != nil {
			known[*entry.Blob] = true
		}
	}
	ids := []string{}
	for _, entry := range after {
		if entry.Blob != nil && !known[*entry.Blob] {
			ids = append(ids, *entry.Blob)
			known[*entry.Blob] = true
		}
	}
	slices.Sort(ids)
	return ids
}

func Writes(before, after Tree) []string {
	a, b := before.Index(), after.Index()
	out := []string{}
	for p, e := range a {
		other, ok := b[p]
		if !ok || !Equal(e, other) {
			out = append(out, p)
		}
	}
	for p := range b {
		if _, ok := a[p]; !ok {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}
func NewDependencies(before, after Tree, reads, revisions []string) (Dependencies, error) {
	d := Dependencies{Reads: []Read{}, Revisions: slices.Clone(revisions), Writes: Writes(before, after)}
	if d.Revisions == nil {
		d.Revisions = []string{}
	}
	for _, id := range d.Revisions {
		if !ValidID(id, 64) {
			return d, errors.New("invalid causal revision")
		}
	}
	slices.Sort(d.Revisions)
	d.Revisions = slices.Compact(d.Revisions)
	paths := append(slices.Clone(reads), d.Writes...)
	slices.Sort(paths)
	paths = slices.Compact(paths)
	for _, p := range paths {
		v, e := before.Version(p)
		if e != nil {
			return d, e
		}
		d.Reads = append(d.Reads, Read{p, v})
	}
	return d, nil
}
func ValidateDependencies(d Dependencies, before, after Tree) error {
	paths := []string{}
	for _, r := range d.Reads {
		paths = append(paths, r.Path)
	}
	expected, e := NewDependencies(before, after, paths, d.Revisions)
	if e != nil {
		return e
	}
	a, e := Canonical(d)
	if e != nil {
		return e
	}
	b, e := Canonical(expected)
	if e != nil {
		return e
	}
	if !bytes.Equal(a, b) {
		return errors.New("invalid dependencies or preimages")
	}
	return nil
}
