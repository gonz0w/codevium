// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/gonz0w/codevium/internal/source"
)

type Preparation struct {
	ChangeID, Intent, SourceDirectory, OutputDirectory string
	ParentDirectory, ParentRevisionFile                string
}

// PublicationPayload is the existing B02 publish-revision payload. Preparing
// these bytes does not authorize or submit the held command route.
type PublicationPayload struct {
	ChangeID         string  `json:"change_id"`
	DependenciesBlob string  `json:"dependencies_blob"`
	Intent           string  `json:"intent"`
	ManifestBlob     string  `json:"manifest_blob"`
	ParentID         *string `json:"parent_id"`
	TreeID           string  `json:"tree_id"`
}

type PreparationResult struct {
	OutputDirectory string             `json:"output_directory"`
	Payload         PublicationPayload `json:"payload"`
	RevisionID      string             `json:"revision_id"`
}

// PrepareRevision captures only explicitly selected source directories, hashes
// actual bytes, and writes a fresh private upload bundle using native formats.
// No model, database, network, subprocess, authority or execution is involved.
// All partial output is retained on error; an existing output is never adopted.
func PrepareRevision(p Preparation) (PreparationResult, error) {
	var result PreparationResult
	if !source.ValidID(p.ChangeID, 32) || len(p.Intent) == 0 || len(p.Intent) > 4096 || !utf8.ValidString(p.Intent) || strings.ContainsRune(p.Intent, 0) || p.SourceDirectory == "" || p.OutputDirectory == "" || (p.ParentDirectory == "") != (p.ParentRevisionFile == "") {
		return result, errors.New("explicit valid source, change, intent, new output and paired parent inputs required")
	}
	out, err := filepath.Abs(p.OutputDirectory)
	if err != nil {
		return result, errors.New("invalid output directory")
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(out))
	if err != nil || parent != filepath.Dir(out) {
		return result, errors.New("existing nonaliased output parent required")
	}
	parentInfo, err := os.Lstat(parent)
	if err != nil || !ownedPreparationDirectory(parentInfo, false) {
		return result, errors.New("owned output parent without foreign write access required")
	}
	parentRoot, err := os.OpenRoot(parent)
	if err != nil {
		return result, errors.New("output parent unavailable")
	}
	defer parentRoot.Close()
	openedParent, err := parentRoot.Stat(".")
	if err != nil || !os.SameFile(parentInfo, openedParent) {
		return result, errors.New("output parent replaced")
	}
	name := filepath.Base(out)
	if _, err = parentRoot.Lstat(name); !os.IsNotExist(err) {
		return result, errors.New("fresh output directory required")
	}
	for _, input := range []string{p.SourceDirectory, p.ParentDirectory} {
		if input == "" {
			continue
		}
		resolved, err := filepath.EvalSymlinks(input)
		if err != nil {
			return result, errors.New("source directory unavailable")
		}
		resolved, err = filepath.Abs(resolved)
		if err != nil || overlaps(resolved, out) || overlaps(out, resolved) {
			return result, errors.New("output and source directories must be disjoint")
		}
	}
	before := source.Tree{}
	var parentID *string
	if p.ParentDirectory != "" {
		before, _, err = source.SnapshotServer(p.ParentDirectory)
		if err != nil {
			return result, errors.New("parent source capture failed")
		}
		body, err := preparationMetadata(p.ParentRevisionFile)
		var previous source.Revision
		if err != nil || source.DecodeCanonical(body, &previous) != nil || !validPreparationParent(previous) {
			return result, errors.New("canonical parent revision required")
		}
		treeID, err := source.ObjectID("tree", before)
		if err != nil || previous.TreeID != treeID {
			return result, errors.New("parent source does not match parent revision")
		}
		id := source.ID("revision", body)
		parentID = &id
	}
	tree, blobs, err := source.SnapshotServer(p.SourceDirectory)
	if err != nil {
		return result, errors.New("production source capture failed")
	}
	// Conservatively read the complete parent snapshot, including directory
	// membership, research/acceptance inputs and write preimages. This is ordinary
	// source dependency construction, not acceptance or a claim about execution.
	reads := []string{"."}
	for _, entry := range before {
		reads = append(reads, entry.Path)
	}
	dependencies, err := source.NewDependencies(before, tree, reads, nil)
	if err != nil || source.ValidateDependencies(dependencies, before, tree) != nil {
		return result, errors.New("source dependency construction failed")
	}
	manifest, err := source.Canonical(tree)
	if err != nil || len(manifest) > source.MaxManifestBytes {
		return result, errors.New("source manifest limit")
	}
	deps, err := source.Canonical(dependencies)
	if err != nil || len(deps) > source.MaxManifestBytes {
		return result, errors.New("source dependency limit")
	}
	treeID := source.ID("tree", manifest)
	revision, err := source.Canonical(source.Revision{ChangeID: p.ChangeID, Dependencies: dependencies, ParentID: parentID, TreeID: treeID})
	if err != nil || len(revision) > source.MaxManifestBytes {
		return result, errors.New("revision limit")
	}
	payload := PublicationPayload{p.ChangeID, source.ID("blob", deps), p.Intent, source.ID("blob", manifest), parentID, treeID}
	payloadBytes, err := source.Canonical(payload)
	if err != nil {
		return result, errors.New("publication payload unavailable")
	}
	blobs[payload.ManifestBlob], blobs[payload.DependenciesBlob] = manifest, deps
	currentParent, err := os.Lstat(parent)
	if err != nil || !os.SameFile(parentInfo, currentParent) {
		return result, errors.New("output parent path replaced")
	}
	if err = parentRoot.Mkdir(name, 0700); err != nil {
		return result, errors.New("fresh output allocation failed")
	}
	allocated, err := parentRoot.Lstat(name)
	if err != nil || !ownedPreparationDirectory(allocated, true) {
		return result, errors.New("allocated output identity unavailable; retain partial output")
	}
	r, err := openPreparationRoot(parentRoot, name, allocated)
	if err != nil {
		return result, errors.New("allocated output unavailable; retain partial output")
	}
	defer r.Close()
	if err = r.Mkdir("blobs", 0700); err != nil {
		return result, errors.New("output blob directory failed; retain partial output")
	}
	names := make([]string, 0, len(blobs))
	for id := range blobs {
		names = append(names, id)
	}
	slices.Sort(names)
	for _, id := range names {
		if err = writePreparation(r, "blobs/"+id, blobs[id]); err != nil {
			return result, err
		}
	}
	for _, file := range []struct {
		name string
		body []byte
	}{{"tree.json", manifest}, {"dependencies.json", deps}, {"revision.json", revision}, {"payload.json", payloadBytes}} {
		if err = writePreparation(r, file.name, file.body); err != nil {
			return result, err
		}
	}
	for _, name := range []string{"blobs", "."} {
		dir, err := r.Open(name)
		if err != nil {
			return result, errors.New("output directory sync unavailable; retain partial output")
		}
		err = dir.Sync()
		closeErr := dir.Close()
		if err != nil || closeErr != nil {
			return result, errors.New("output directory sync failed; retain partial output")
		}
	}
	currentParent, err = os.Lstat(parent)
	if err != nil || !os.SameFile(parentInfo, currentParent) {
		return result, errors.New("output parent path changed; retain partial output")
	}
	current, err := parentRoot.Lstat(name)
	if err != nil || !os.SameFile(allocated, current) {
		return result, errors.New("output path changed; retain partial output")
	}
	dir, err := parentRoot.Open(".")
	if err != nil {
		return result, errors.New("output parent sync unavailable; retain partial output")
	}
	err = dir.Sync()
	closeErr := dir.Close()
	if err != nil || closeErr != nil {
		return result, errors.New("output parent sync failed; retain partial output")
	}
	return PreparationResult{out, payload, source.ID("revision", revision)}, nil
}

func ownedPreparationDirectory(info os.FileInfo, private bool) bool {
	if info == nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Getuid()) && (!private || info.Mode().Perm() == 0700)
}

func openPreparationRoot(parent *os.Root, name string, allocated os.FileInfo) (*os.Root, error) {
	r, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	opened, err := r.Stat(".")
	current, pathErr := parent.Lstat(name)
	if err != nil || pathErr != nil || !ownedPreparationDirectory(opened, true) || !os.SameFile(allocated, opened) || !os.SameFile(allocated, current) {
		r.Close()
		return nil, errors.New("allocated output replaced")
	}
	return r, nil
}

func validPreparationParent(r source.Revision) bool {
	if !source.ValidID(r.ChangeID, 32) || !source.ValidID(r.TreeID, 64) || r.ParentID != nil && !source.ValidID(*r.ParentID, 64) || r.Dependencies.Reads == nil || r.Dependencies.Writes == nil || r.Dependencies.Revisions == nil {
		return false
	}
	last := ""
	reads := map[string]bool{}
	for _, read := range r.Dependencies.Reads {
		if read.Path != "." && !source.ValidPath(read.Path) || read.Path <= last || !source.ValidID(read.Version, 64) {
			return false
		}
		last, reads[read.Path] = read.Path, true
	}
	last = ""
	for _, path := range r.Dependencies.Writes {
		if !source.ValidPath(path) || path <= last || !reads[path] {
			return false
		}
		last = path
	}
	last = ""
	for _, id := range r.Dependencies.Revisions {
		if !source.ValidID(id, 64) || id <= last {
			return false
		}
		last = id
	}
	return true
}

func overlaps(root, other string) bool {
	rel, err := filepath.Rel(root, other)
	return err == nil && (rel == "." || rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel))
}

func preparationMetadata(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > source.MaxManifestBytes {
		return nil, errors.New("bounded regular metadata file required")
	}
	b, err := io.ReadAll(io.LimitReader(f, source.MaxManifestBytes+1))
	if err != nil || len(b) > source.MaxManifestBytes {
		return nil, errors.New("metadata read failed")
	}
	return b, nil
}

func writePreparation(root *os.Root, name string, body []byte) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("output file allocation failed; retain partial output")
	}
	n, err := f.Write(body)
	if err == nil && n != len(body) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return errors.New("output file write/sync failed; retain partial output")
	}
	return nil
}
