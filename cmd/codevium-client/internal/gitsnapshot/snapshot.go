// SPDX-License-Identifier: BSD-3-Clause
// Package gitsnapshot reads only pinned objects. It never opens the source
// repository's configuration, index, refs, hooks or working tree files.
package gitsnapshot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

type File struct {
	Path   string `json:"path"`
	Mode   string `json:"mode"`
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}
type Inventory struct {
	Files  []File `json:"files"`
	Count  int    `json:"file_count"`
	Bytes  int    `json:"total_bytes"`
	Digest string `json:"inventory_sha256"`
}
type Plan struct {
	Schema string `json:"schema"`
	Commit string `json:"commit"`
	Inventory
	Excluded []string `json:"excluded"`
	Blockers []string `json:"blockers"`
}

func inventory(files []File) Inventory {
	slices.SortFunc(files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	raw, _ := source.Canonical(files)
	v := Inventory{Files: files, Count: len(files), Digest: fmt.Sprintf("%x", sha256.Sum256(raw))}
	for _, f := range files {
		v.Bytes += f.Bytes
	}
	return v
}
func entry(path string, mode int, data []byte) File {
	return File{path, fmt.Sprintf("100%03o", mode), len(data), fmt.Sprintf("%x", sha256.Sum256(data))}
}
func isLFS(b []byte) bool {
	return bytes.HasPrefix(b, []byte("version https://git-lfs.github.com/spec/")) || bytes.HasPrefix(b, []byte("version https://hawser.github.com/spec/"))
}

func reserved(name string) bool {
	for _, part := range strings.Split(strings.ToLower(name), "/") {
		switch part {
		case ".git", ".gitmodules", ".git-credentials", ".netrc", ".npmrc", ".pypirc", ".ssh", ".aws", ".env", "credentials", "credentials.json", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "kubeconfig":
			return true
		}
		for _, ext := range []string{".key", ".pem", ".p12", ".pfx", ".jks", ".keystore"} {
			if strings.HasSuffix(part, ext) {
				return true
			}
		}
		if strings.HasPrefix(part, ".env.") {
			return true
		}
	}
	return false
}

// InventoryTree computes the same independent file inventory on an export.
func InventoryTree(tree source.Tree, blobs map[string][]byte) (Inventory, error) {
	var files []File
	for _, e := range tree {
		if reserved(e.Path) {
			return Inventory{}, errors.New("reserved export path")
		}
		if e.Kind == "directory" {
			continue
		}
		if e.Kind != "file" || e.Blob == nil {
			return Inventory{}, errors.New("unsupported export entry")
		}
		files = append(files, entry(e.Path, e.Mode, blobs[*e.Blob]))
	}
	return inventory(files), nil
}

type limited struct {
	buf bytes.Buffer
	max int
}

func (b *limited) Write(p []byte) (int, error) {
	if len(p) > b.max-b.buf.Len() {
		return 0, errors.New("object reader output over limit")
	}
	return b.buf.Write(p)
}
func read(ctx context.Context, dir, objects string, limit int, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	cmd.Env = []string{"GIT_DIR=" + dir, "GIT_OBJECT_DIRECTORY=" + objects, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_NO_REPLACE_OBJECTS=1", "GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=", "GIT_OPTIONAL_LOCKS=0", "LC_ALL=C", "HOME=" + dir}
	b := limited{max: limit}
	cmd.Stdout = &b
	if cmd.Run() != nil {
		return nil, errors.New("pinned Git object unavailable or over limit")
	}
	return b.buf.Bytes(), nil
}
func scan(ctx context.Context, dir, scanner string, data []byte) (bool, error) {
	cmd := exec.CommandContext(ctx, scanner, "stdin", "--ignore-gitleaks-allow", "--redact", "--no-banner", "--exit-code", "42")
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(data)
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 42 {
		return true, nil
	}
	if err != nil {
		return false, errors.New("secret scan unavailable")
	}
	return false, nil
}

func checkScanner(ctx context.Context, dir, scanner string) error {
	if !filepath.IsAbs(scanner) {
		return errors.New("absolute Gitleaks executable required")
	}
	cmd := exec.CommandContext(ctx, scanner, "version")
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(out)) != "8.30.1" {
		return errors.New("expected trusted Gitleaks 8.30.1")
	}
	return nil
}

// ScreenExport rejects unsupported entries and possible secrets before the
// verified tree is materialized, including changes added after import.
func ScreenExport(ctx context.Context, scanner string, tree source.Tree, blobs map[string][]byte) error {
	if _, err := InventoryTree(tree, blobs); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "codevium-screen-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err = checkScanner(ctx, dir, scanner); err != nil {
		return err
	}
	for _, body := range blobs {
		secret, err := scan(ctx, dir, scanner, body)
		if err != nil {
			return err
		}
		if secret || isLFS(body) {
			return errors.New("export blocked by content policy")
		}
	}
	return nil
}

// Inspect uses a scratch Git directory to prevent repository configuration
// (including filters and promisor remotes) from affecting object access.
func Inspect(ctx context.Context, repo, commit, scanner string) (Plan, source.Tree, map[string][]byte, error) {
	p := Plan{Schema: "codevium.git-snapshot/v1", Commit: commit, Excluded: []string{".git", "history", "refs", "index", "working-tree changes", "untracked files"}, Blockers: []string{}}
	fail := func(err error) (Plan, source.Tree, map[string][]byte, error) { return p, nil, nil, err }
	if !source.ValidID(commit, 40) || !filepath.IsAbs(repo) || !filepath.IsAbs(scanner) {
		return fail(errors.New("absolute repository and scanner plus full lowercase SHA-1 commit required"))
	}
	if filepath.Clean(repo) != repo {
		return fail(errors.New("clean Git root required"))
	}
	for _, tool := range []string{"git", scanner} {
		path, err := exec.LookPath(tool)
		if err != nil {
			return fail(errors.New("trusted Git and Gitleaks required"))
		}
		path, err = filepath.EvalSymlinks(path)
		if err != nil || !filepath.IsAbs(path) || strings.HasPrefix(path, repo+string(filepath.Separator)) {
			return fail(errors.New("tools must be installed outside the selected checkout"))
		}
	}
	objects := filepath.Join(repo, ".git", "objects")
	if real, err := filepath.EvalSymlinks(objects); err != nil || real != objects {
		return fail(errors.New("ordinary physical Git checkout required"))
	}
	for _, name := range []string{"alternates", "http-alternates"} {
		if _, err := os.Lstat(filepath.Join(objects, "info", name)); !errors.Is(err, os.ErrNotExist) {
			return fail(errors.New("alternate object stores unsupported"))
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	dir, err := os.MkdirTemp("", "codevium-git-")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(dir)
	if err = checkScanner(ctx, dir, scanner); err != nil {
		return fail(err)
	}
	if err = os.Mkdir(filepath.Join(dir, "refs"), 0700); err != nil {
		return fail(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "HEAD"), []byte("ref: refs/heads/unused\n"), 0600); err != nil {
		return fail(err)
	}
	kind, err := read(ctx, dir, objects, 32, "cat-file", "-t", commit)
	if err != nil || string(kind) != "commit\n" {
		return fail(errors.New("pinned commit unavailable"))
	}
	rows, err := read(ctx, dir, objects, 2<<20, "ls-tree", "-r", "-t", "-z", "-l", commit)
	if err != nil {
		return fail(err)
	}
	bounds := source.ServerBounds(true)
	tree := source.Tree{}
	blobs := map[string][]byte{}
	files := []File{}
	total := 0
	hasModule := false
	for i, row := range bytes.Split(bytes.TrimSuffix(rows, []byte{0}), []byte{0}) {
		if i >= bounds.Entries {
			p.Blockers = append(p.Blockers, "too many entries")
			break
		}
		header, name, ok := strings.Cut(string(row), "\t")
		fields := strings.Fields(header)
		if !ok || len(fields) != 4 || !source.ValidID(fields[2], 40) {
			return fail(errors.New("invalid Git inventory"))
		}
		mode, oid := fields[0], fields[2]
		block := func(reason string) { p.Blockers = append(p.Blockers, name+": "+reason) }
		if !source.ValidPath(name) {
			block("unsupported path")
		}
		if reserved(name) {
			block("metadata or credential path")
		}
		if mode == "040000" {
			tree = append(tree, source.Entry{Path: name, Kind: "directory", Mode: 0755})
			continue
		}
		size, err := strconv.Atoi(fields[3])
		if mode == "160000" {
			block("submodule")
			files = append(files, File{Path: name, Mode: mode})
			continue
		}
		if err != nil || size < 0 {
			return fail(errors.New("invalid Git blob size"))
		}
		if mode != "100644" && mode != "100755" {
			block("unsupported mode " + mode)
		}
		if len(files) >= bounds.Files || size > bounds.FileBytes || size > bounds.SourceBytes-total {
			block("source limit")
			files = append(files, File{Path: name, Mode: mode, Bytes: size})
			continue
		}
		total += size
		data, err := read(ctx, dir, objects, size, "cat-file", "blob", oid)
		if err != nil || len(data) != size {
			return fail(errors.New("missing or inconsistent blob"))
		}
		if isLFS(data) {
			block("Git LFS pointer")
		}
		secret, err := scan(ctx, dir, scanner, data)
		if err != nil {
			return fail(err)
		}
		if secret {
			block("possible secret")
		}
		perm := 0644
		if mode == "100755" {
			perm = 0755
		}
		f := entry(name, perm, data)
		f.Mode = mode
		files = append(files, f)
		if name == "go.mod" {
			hasModule = true
		}
		id := source.ID("blob", data)
		blobs[id] = data
		tree = append(tree, source.Entry{Blob: &id, Kind: "file", Mode: perm, Path: name})
	}
	slices.SortFunc(tree, func(a, b source.Entry) int { return strings.Compare(a.Path, b.Path) })
	if !hasModule {
		p.Blockers = append(p.Blockers, "root go.mod required")
	}
	if err = bounds.Validate(tree, blobs); err != nil {
		p.Blockers = append(p.Blockers, "unsupported source tree: "+err.Error())
	}
	p.Inventory = inventory(files)
	if len(p.Blockers) > 0 {
		return p, nil, nil, nil
	}
	return p, tree, blobs, nil
}
