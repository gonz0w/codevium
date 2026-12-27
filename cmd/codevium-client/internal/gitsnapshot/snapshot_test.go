// SPDX-License-Identifier: BSD-3-Clause
package gitsnapshot

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
)

func TestSnapshotReadsOnlyPinnedObjects(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(root, "repository")
	if err = os.Mkdir(repo, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(path, body string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = []string{"HOME=" + root, "GIT_CONFIG_NOSYSTEM=1", "PATH=" + os.Getenv("PATH")}
		b, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", b, err)
		}
		return strings.TrimSpace(string(b))
	}
	commit := func() string {
		git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture")
		return git("rev-parse", "HEAD")
	}
	// Exercise the scanner protocol and fail-closed handling without depending
	// on the host's rule database. The guest pilot separately uses real Gitleaks.
	scanner := filepath.Join(root, "scanner")
	write(scanner, `#!/bin/sh
if [ "$1" = version ]; then echo 8.30.1; exit 0; fi
if /usr/bin/grep -q 'blocked-marker'; then exit 42; fi
exit 0
`, 0700)
	git("init", "-q")
	write(filepath.Join(repo, "go.mod"), "module example.org/sample\n", 0644)
	tool := filepath.Join(repo, "tool")
	write(tool, "tracked\n", 0755)
	git("add", ".")
	pin := commit()
	write(tool, "newer\n", 0755)
	git("add", "tool")
	commit()
	write(tool, "dirty\n", 0755)
	write(filepath.Join(repo, "untracked"), "not selected", 0644)
	sentinel := filepath.Join(root, "ran")
	write(filepath.Join(repo, ".git", "hooks", "post-checkout"), "#!/bin/sh\ntouch '"+sentinel+"'\n", 0700)
	git("config", "core.fsmonitor", filepath.Join(repo, ".git", "hooks", "post-checkout"))
	plan, tree, blobs, err := Inspect(context.Background(), repo, pin, scanner)
	if err != nil || len(plan.Blockers) != 0 || plan.Count != 2 || plan.Files[1].Mode != "100755" || plan.Files[1].SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte("tracked\n"))) {
		t.Fatal(plan, err)
	}
	inv, err := InventoryTree(tree, blobs)
	if err != nil || inv.Digest != plan.Digest {
		t.Fatal(inv, err)
	}
	if b, err := os.ReadFile(tool); err != nil || string(b) != "dirty\n" {
		t.Fatal("worktree changed")
	}
	if _, err := os.Lstat(sentinel); !os.IsNotExist(err) {
		t.Fatal("repository hook ran")
	}
	for _, ref := range []string{"HEAD", pin[:8], git("rev-parse", "HEAD^{tree}")} {
		if _, _, _, err := Inspect(context.Background(), repo, ref, scanner); err == nil {
			t.Fatal("accepted non-commit pin", ref)
		}
	}
	git("config", "--unset", "core.fsmonitor")
	for name, body := range map[string]string{"space name": "x", "pointer": "version https://git-lfs.github.com/spec/v1\n", ".env": "x", "unsafe": "blocked-marker"} {
		write(filepath.Join(repo, name), body, 0644)
	}
	if err := os.Symlink("tool", filepath.Join(repo, "link")); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("update-index", "--add", "--cacheinfo", "160000,"+pin+",dependency")
	blocked := commit()
	bad, tree, blobs, err := Inspect(context.Background(), repo, blocked, scanner)
	if err != nil || tree != nil || blobs != nil {
		t.Fatal(bad, err)
	}
	for _, reason := range []string{"unsupported path", "LFS pointer", "credential path", "possible secret", "unsupported mode", "submodule"} {
		if !strings.Contains(strings.Join(bad.Blockers, "\n"), reason) {
			t.Fatal("missing blocker", reason, bad.Blockers)
		}
	}
	if _, _, _, err = Inspect(context.Background(), repo, pin, filepath.Join(repo, "tool")); err == nil {
		t.Fatal("accepted a scanner from the repository")
	}
	write(scanner, "#!/bin/sh\nexit 1\n", 0700)
	if _, _, _, err = Inspect(context.Background(), repo, pin, scanner); err == nil {
		t.Fatal("ignored scanner failure")
	}
}

func TestExportExcludesMetadataAndLinks(t *testing.T) {
	for _, path := range []string{".Git/config", "dir/.ssh/config", "config/.env.production", "secret.pem"} {
		if _, err := InventoryTree(source.Tree{{Kind: "directory", Path: path}}, nil); err == nil {
			t.Fatal(path)
		}
	}
	if _, err := InventoryTree(source.Tree{{Kind: "symlink", Path: "link"}}, nil); err == nil {
		t.Fatal("symlink")
	}
}
