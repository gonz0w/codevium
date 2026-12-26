// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

type RevisionFetchResult struct {
	CurrentIncarnation string `json:"current_incarnation"`
	OutputDirectory    string `json:"output_directory"`
	RevisionID         string `json:"revision_id"`
	TreeID             string `json:"tree_id"`
}

// FetchRevision retrieves the exact saved revision inspection and each unique
// content object once at the application layer. It preserves the saved request,
// incarnation and deadline, verifies all source before allocation, and never
// accepts, executes, overwrites or removes source. Partial output is retained.
func (c *Client) FetchRevision(ctx context.Context, project string, body []byte, output string) (RevisionFetchResult, error) {
	return c.fetchRevision(ctx, project, body, output, source.ServerBounds(false), nil)
}

func (c *Client) FetchLocalRevision(ctx context.Context, project string, body []byte, output string) (RevisionFetchResult, error) {
	return c.fetchRevision(ctx, project, body, output, source.ServerBounds(true), nil)
}

// FetchScreenedRevision applies the workstation export policy after content
// verification and before creating the output. The policy must not mutate inputs.
func (c *Client) FetchScreenedRevision(ctx context.Context, project string, body []byte, output string, screen func(source.Tree, map[string][]byte) error) (RevisionFetchResult, error) {
	if screen == nil {
		return RevisionFetchResult{}, errors.New("export policy required")
	}
	return c.fetchRevision(ctx, project, body, output, source.ServerBounds(true), screen)
}

func (c *Client) fetchRevision(ctx context.Context, project string, body []byte, output string, bounds source.Bounds, screen func(source.Tree, map[string][]byte) error) (RevisionFetchResult, error) {
	var result RevisionFetchResult
	expected, err := savedRevisionInspection(project, body)
	if err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return result, err
	}
	destination, err := openRevisionDestination(output)
	if err != nil {
		return result, err
	}
	defer destination.parent.Close()
	inspection, err := c.WorkflowCommand(ctx, project, body)
	if err != nil {
		return result, err
	}
	var data struct {
		Revision source.Revision `json:"revision"`
		Tree     source.Tree     `json:"tree"`
	}
	if source.DecodeCanonical(inspection.Response.Data, &data) != nil || !validPreparationParent(data.Revision) {
		return result, errors.New("invalid inspected revision/tree")
	}
	revisionID, err := source.ObjectID("revision", data.Revision)
	if err != nil || revisionID != expected {
		return result, errors.New("inspected revision identity mismatch")
	}
	treeID, err := source.ObjectID("tree", data.Tree)
	if err != nil || treeID != data.Revision.TreeID {
		return result, errors.New("inspected tree identity mismatch")
	}
	counts, err := revisionBlobCounts(data.Tree, bounds)
	if err != nil {
		return result, err
	}
	blobs := make(map[string][]byte, len(counts))
	total := 0
	// Tree order determines a bounded serial request sequence; repeated references
	// are charged at every materialized path, rather than map cardinality.
	for _, entry := range data.Tree {
		if entry.Blob == nil {
			continue
		}
		id := *entry.Blob
		if _, ok := blobs[id]; ok {
			continue
		}
		maximum := min(bounds.FileBytes, (bounds.SourceBytes-total)/counts[id])
		content, current, err := c.blob(ctx, project, id, int64(maximum))
		if err != nil {
			return result, err
		}
		if current != inspection.CurrentIncarnation {
			return result, errors.New("source incarnation changed during retrieval")
		}
		total += len(content) * counts[id]
		if total > bounds.SourceBytes {
			return result, errors.New("materialized source size limit")
		}
		blobs[id] = content
	}
	if err := bounds.Validate(data.Tree, blobs); err != nil {
		return result, errors.New("invalid verified production source")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if screen != nil {
		if err := screen(data.Tree, blobs); err != nil {
			return result, err
		}
		if err := ctx.Err(); err != nil {
			return result, err
		}
	}
	if err := destination.materialize(data.Tree, blobs, treeID, bounds); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, errors.New("retrieval deadline exceeded; retain output")
	}
	return RevisionFetchResult{inspection.CurrentIncarnation, output, revisionID, treeID}, nil
}

func savedRevisionInspection(project string, body []byte) (string, error) {
	command, err := parseSavedWorkflow(body)
	if err != nil || !source.ValidID(project, 32) || command.Action != "inspect" || command.ObjectiveID == nil || command.TaskID != nil || command.BaseRevision != nil || command.ExpectedVersion != 0 || command.WorkerEpoch != 0 {
		return "", errors.New("saved canonical revision inspection required")
	}
	encoded, err := source.Canonical(command)
	if err != nil || !bytes.Equal(encoded, body) {
		return "", errors.New("saved canonical revision inspection required")
	}
	payload, err := wire.Payload[struct {
		ID     *string `json:"id"`
		Kind   string  `json:"kind"`
		Offset int     `json:"offset"`
	}](command)
	if err != nil || payload.Kind != "revision" || payload.ID == nil || !source.ValidID(*payload.ID, 64) || payload.Offset != 0 {
		return "", errors.New("saved revision inspection kind/id/offset required")
	}
	return *payload.ID, nil
}

func revisionBlobCounts(tree source.Tree, bounds source.Bounds) (map[string]int, error) {
	if tree == nil || len(tree) > bounds.Entries {
		return nil, errors.New("source tree entry limit")
	}
	counts := map[string]int{}
	files := 0
	for _, entry := range tree {
		if entry.Kind == "directory" {
			if entry.Blob != nil {
				return nil, errors.New("invalid source directory reference")
			}
			continue
		}
		files++
		if files > bounds.Files || entry.Blob == nil || !source.ValidID(*entry.Blob, 64) {
			return nil, errors.New("source file count or blob reference limit")
		}
		counts[*entry.Blob]++
	}
	return counts, nil
}

type revisionDestination struct {
	parent     *os.Root
	info       os.FileInfo
	path, name string
}

func openRevisionDestination(output string) (*revisionDestination, error) {
	if !filepath.IsAbs(output) || filepath.Clean(output) != output {
		return nil, errors.New("clean absolute fresh output directory required")
	}
	parent := filepath.Dir(output)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil || resolved != parent || security.Private(parent, true) != nil {
		return nil, errors.New("caller-owned private nonaliased output parent required")
	}
	before, err := os.Lstat(parent)
	if err != nil {
		return nil, errors.New("private output parent unavailable")
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return nil, errors.New("private output parent unavailable")
	}
	d := &revisionDestination{parent: root, info: before, path: parent, name: filepath.Base(output)}
	if d.current() != nil || d.fresh() != nil {
		root.Close()
		return nil, errors.New("fresh output in unchanged private parent required")
	}
	return d, nil
}
func (d *revisionDestination) current() error {
	opened, err := d.parent.Stat(".")
	current, pathErr := os.Lstat(d.path)
	resolved, resolveErr := filepath.EvalSymlinks(d.path)
	if err != nil || pathErr != nil || resolveErr != nil || resolved != d.path || !ownedPreparationDirectory(opened, true) || !ownedPreparationDirectory(current, true) || !os.SameFile(d.info, opened) || !os.SameFile(d.info, current) {
		return errors.New("private output parent changed")
	}
	return nil
}
func (d *revisionDestination) fresh() error {
	if _, err := d.parent.Lstat(d.name); !os.IsNotExist(err) {
		return errors.New("output directory already exists or unavailable")
	}
	return nil
}
func (d *revisionDestination) materialize(tree source.Tree, blobs map[string][]byte, treeID string, bounds source.Bounds) error {
	if err := d.current(); err != nil {
		return err
	}
	if err := d.fresh(); err != nil {
		return err
	}
	if err := d.parent.Mkdir(d.name, 0700); err != nil {
		return errors.New("fresh source directory allocation failed")
	}
	allocated, err := d.parent.Lstat(d.name)
	if err != nil || !ownedPreparationDirectory(allocated, true) {
		return errors.New("allocated source directory unsafe; retain partial output")
	}
	root, err := openPreparationRoot(d.parent, d.name, allocated)
	if err != nil {
		return errors.New("allocated source directory replaced; retain partial output")
	}
	defer root.Close()
	if err := populateFetchedRevisionUsing(root, tree, blobs, treeID, bounds, bounds.PopulateRoot); err != nil {
		return err
	}
	opened, openErr := root.Stat(".")
	current, pathErr := d.parent.Lstat(d.name)
	if openErr != nil || pathErr != nil || !ownedPreparationDirectory(opened, true) || !os.SameFile(allocated, opened) || !os.SameFile(allocated, current) || d.current() != nil {
		return errors.New("materialized source path changed; retain output")
	}
	if err := syncFetchedDirectory(d.parent, "."); err != nil {
		return errors.New("output parent sync failed; retain output")
	}
	return nil
}

// The private callback keeps filesystem failure tests deterministic. Production
// always uses the validated source materializer.
func populateFetchedRevisionUsing(root *os.Root, tree source.Tree, blobs map[string][]byte, treeID string, bounds source.Bounds, populate func(*os.Root, source.Tree, map[string][]byte) error) error {
	if err := populate(root, tree, blobs); err != nil {
		return errors.New("source materialization failed; retain partial output")
	}
	for i := len(tree) - 1; i >= 0; i-- {
		if tree[i].Kind == "directory" {
			if err := syncFetchedDirectory(root, tree[i].Path); err != nil {
				return errors.New("source directory sync failed; retain partial output")
			}
		}
	}
	if err := syncFetchedDirectory(root, "."); err != nil {
		return errors.New("source root sync failed; retain partial output")
	}
	captured, _, err := bounds.SnapshotRoot(root)
	if err != nil {
		return errors.New("source readback failed; retain output")
	}
	id, err := source.ObjectID("tree", captured)
	if err != nil || id != treeID {
		return errors.New("source readback identity mismatch; retain output")
	}
	return nil
}
func syncFetchedDirectory(root *os.Root, path string) error {
	file, err := root.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	info, statErr := file.Stat()
	if statErr != nil || !info.IsDir() {
		file.Close()
		return errors.New("source directory changed")
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
