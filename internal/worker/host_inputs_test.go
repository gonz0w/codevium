// SPDX-License-Identifier: BSD-3-Clause
package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// These are literal data, not executable monitor/firmware/VM images. No test
// invokes any subprocess, VM, network, credential or host configuration action.
func hostFixtureBody(name string) []byte {
	return []byte("nonexecutable host custody fixture: " + name + "\n")
}
func hostFixtureHash(name string) string {
	h := sha256.Sum256(hostFixtureBody(name))
	return hex.EncodeToString(h[:])
}
func hostInputRoot(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "protected")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"monitor", "firmware", "build.disk", "test.disk"} {
		mode := os.FileMode(0600)
		if name == "monitor" {
			mode = 0500
		}
		if err := os.WriteFile(filepath.Join(dir, name), hostFixtureBody(name), mode); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}
func hostInputsFixture(t *testing.T, p Profile, j Job) (string, *BhyveInputs) {
	t.Helper()
	dir := hostInputRoot(t)
	b, err := OpenBhyveInputs(context.Background(), dir, os.Geteuid(), j, p)
	if err != nil {
		t.Fatal("retained literal host input fixture", err)
	}
	t.Cleanup(b.Close)
	return dir, b
}
func TestWorkerHostInputsBindActualFilesToExistingLaunchPreflight(t *testing.T) {
	p, j, _, _ := fixture(t)
	dir, b := hostInputsFixture(t, p, j)
	for _, phase := range []string{"build", "test"} {
		tap := ""
		if phase == "test" {
			tap = "tap7"
		}
		f, err := b.Files(context.Background(), phase, tap)
		if err != nil {
			t.Fatal(err)
		}
		l, err := BhyveLaunch(j, p, phase, f)
		if err != nil || l.RevalidateInputs(context.Background(), j, p) != nil || l.Binary != filepath.Join(dir, "monitor") || l.inputs != b {
			t.Fatal("actual input custody missing from launch", err)
		}
		for _, change := range []func(*Launch){func(l *Launch) { l.Binary = "/foreign/monitor" }, func(l *Launch) { l.Args = append([]string{"-s", "4,virtio-net,tap99"}, l.Args...) }, func(l *Launch) { l.Environment = []string{"HOME=/foreign"} }, func(l *Launch) { l.Name += "-replacement" }, func(l *Launch) { l.Limits.MemoryMiB++ }, func(l *Launch) { l.ImageSHA256 = strings.Repeat("0", 64) }} {
			bad := l
			change(&bad)
			if bad.RevalidateInputs(context.Background(), j, p) == nil {
				t.Fatal("altered launch consumed retained custody")
			}
		}
	}
	b.Close()
	if _, err := b.Files(context.Background(), "build", ""); err == nil {
		t.Fatal("closed custody revived")
	}
	for _, name := range []string{"monitor", "firmware", "build.disk", "test.disk"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatal("close disposed retained input")
		}
	}
}
func TestWorkerHostInputsRejectUnsafeInputsBeforeHandoff(t *testing.T) {
	for _, failure := range []string{"root-mode", "root-link", "owner", "symlink", "hardlink", "directory", "fifo", "mode", "special-mode", "not-executable", "hash", "empty", "cap", "disk-alias", "cancelled"} {
		t.Run(failure, func(t *testing.T) {
			p, j, _, _ := fixture(t)
			dir := hostInputRoot(t)
			owner := os.Geteuid()
			path := filepath.Join(dir, "test.disk")
			switch failure {
			case "root-mode":
				if err := os.Chmod(dir, 0755); err != nil {
					t.Fatal(err)
				}
			case "root-link":
				link := filepath.Join(t.TempDir(), "root")
				if err := os.Symlink(dir, link); err != nil {
					t.Fatal(err)
				}
				dir = link
			case "owner":
				owner++
			case "symlink", "hardlink", "directory", "fifo", "disk-alias":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				var err error
				switch failure {
				case "symlink":
					err = os.Symlink("build.disk", path)
				case "hardlink", "disk-alias":
					err = os.Link(filepath.Join(dir, "build.disk"), path)
				case "directory":
					err = os.Mkdir(path, 0700)
				case "fifo":
					err = syscall.Mkfifo(path, 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
			case "mode":
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "special-mode":
				if err := os.Chmod(dir, 0700|os.ModeSticky); err != nil {
					t.Fatal(err)
				}
			case "not-executable":
				if err := os.Chmod(filepath.Join(dir, "monitor"), 0600); err != nil {
					t.Fatal(err)
				}
			case "hash":
				if err := os.WriteFile(path, []byte("changed data"), 0600); err != nil {
					t.Fatal(err)
				}
			case "empty":
				if err := os.Truncate(path, 0); err != nil {
					t.Fatal(err)
				}
			case "cap":
				var total int64
				for _, name := range []string{"monitor", "firmware", "build.disk", "test.disk"} {
					total += int64(len(hostFixtureBody(name)))
				}
				p.Limits.DiskBytes = total - 1
				j.ProfileID = p.ID()
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if failure == "cancelled" {
				cancel()
			}
			b, err := OpenBhyveInputs(ctx, dir, owner, j, p)
			if b != nil {
				b.Close()
			}
			if err == nil || b != nil {
				t.Fatal("unsafe input produced custody")
			}
		})
	}
}
func TestWorkerHostInputsRecheckIdentityContentBoundsAndOwnershipAtLaunch(t *testing.T) {
	for _, failure := range []string{"replace-root", "replace-file", "file-mode", "file-link", "content", "firmware", "monitor", "growth", "wrong-job", "wrong-profile", "cancelled", "closed", "tap"} {
		t.Run(failure, func(t *testing.T) {
			p, j, _, _ := fixture(t)
			dir, b := hostInputsFixture(t, p, j)
			f, err := b.Files(context.Background(), "test", "tap7")
			if err != nil {
				t.Fatal(err)
			}
			l, err := BhyveLaunch(j, p, "test", f)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "test.disk")
			switch failure {
			case "replace-root":
				if err = os.Rename(dir, dir+"-retained"); err != nil {
					t.Fatal(err)
				}
				defer os.RemoveAll(dir + "-retained")
				if err = os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			case "replace-file":
				if err = os.Rename(path, path+".retained"); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(path, hostFixtureBody("test.disk"), 0600); err != nil {
					t.Fatal(err)
				}
			case "file-mode":
				if err = os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "file-link":
				if err = os.Link(path, path+".alias"); err != nil {
					t.Fatal(err)
				}
			case "content", "firmware", "monitor":
				name := "test.disk"
				if failure != "content" {
					name = failure
				}
				path = filepath.Join(dir, name)
				body := hostFixtureBody(name)
				body[0] = 'X'
				if err = os.Chmod(path, 0600); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(path, body, 0600); err != nil {
					t.Fatal(err)
				}
				if failure == "monitor" {
					if err = os.Chmod(path, 0500); err != nil {
						t.Fatal(err)
					}
				}
			case "growth":
				if err = os.Truncate(filepath.Join(dir, "build.disk"), p.Limits.DiskBytes); err != nil {
					t.Fatal(err)
				}
			case "wrong-job":
				j.Epoch++
			case "wrong-profile":
				p.Limits.MemoryMiB++
			case "closed":
				b.Close()
			case "tap":
				for i, arg := range l.Args {
					if arg == "3,virtio-net,tap7" {
						l.Args[i] = "3,virtio-net,tap8"
					}
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if failure == "cancelled" {
				cancel()
			}
			if l.RevalidateInputs(ctx, j, p) == nil {
				t.Fatal("changed input survived launch preflight")
			}
		})
	}
}
func TestWorkerHostInputsKeepRetiredBuildDiskIdentityWithoutRequiringPristineBytes(t *testing.T) {
	p, j, _, _ := fixture(t)
	dir, b := hostInputsFixture(t, p, j)
	build, err := b.Files(context.Background(), "build", "")
	if err != nil {
		t.Fatal(err)
	}
	l, err := BhyveLaunch(j, p, "build", build)
	if err != nil || l.RevalidateInputs(context.Background(), j, p) != nil {
		t.Fatal("build preflight failed", err)
	}
	// Simulate disk writes using ordinary literal data, without a guest or process.
	if err = os.WriteFile(filepath.Join(dir, "build.disk"), []byte("retained guest-write-shaped data"), 0600); err != nil {
		t.Fatal(err)
	}
	test, err := b.Files(context.Background(), "test", "tap7")
	if err != nil {
		t.Fatal(err)
	}
	l, err = BhyveLaunch(j, p, "test", test)
	if err != nil || l.RevalidateInputs(context.Background(), j, p) != nil {
		t.Fatal("test incorrectly demanded pristine retired build bytes", err)
	}
}
func TestWorkerHostInputsAdvisoryExclusionNeverMeansCapacityRelease(t *testing.T) {
	p, j, _, _ := fixture(t)
	dir, b := hostInputsFixture(t, p, j)
	other, err := OpenBhyveInputs(context.Background(), dir, os.Geteuid(), j, p)
	if other != nil {
		other.Close()
	}
	if err != ErrUnknown || other != nil {
		t.Fatal("busy input custody adopted")
	}
	b.Close()
	// Read-only reopening does not produce a start permit or release any SQL debt.
	other, err = OpenBhyveInputs(context.Background(), dir, os.Geteuid(), j, p)
	if err != nil {
		t.Fatal("read-only input reopen failed", err)
	}
	other.Close()
}
