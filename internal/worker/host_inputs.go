// SPDX-License-Identifier: BSD-3-Clause
package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
)

// BhyveInputs retains already prepared protected inputs. It creates no images,
// process, authority, start permit or host configuration. Only qualified host
// custody may supply its root/owner; candidate payloads never select either.
type BhyveInputs struct {
	mu       sync.Mutex
	root     *os.Root
	lock     *os.File
	path     string
	owner    uint32
	job      Job
	profile  Profile
	rootInfo os.FileInfo
	files    [4]retainedBhyveFile
}
type retainedBhyveFile struct {
	file       *os.File
	info       os.FileInfo
	name, hash string
}

func OpenBhyveInputs(ctx context.Context, root string, owner int, j Job, p Profile) (*BhyveInputs, error) {
	if ctx.Err() != nil || j.Check(p) != nil || owner < 0 || uint64(owner) > 1<<32-1 || !safePath(root) || filepath.Clean(root) != root {
		return nil, fmt.Errorf("%w: host input preconditions", ErrUnavailable)
	}
	info, err := os.Lstat(root)
	if err != nil || !protectedBhyveInfo(info, uint32(owner), true) {
		return nil, fmt.Errorf("%w: private host input root", ErrUnavailable)
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("%w: opening host input root", ErrUnavailable)
	}
	b := &BhyveInputs{root: r, path: root, owner: uint32(owner), job: j, profile: p, rootInfo: info}
	ok := false
	defer func() {
		if !ok {
			b.Close()
		}
	}()
	opened, err := r.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("%w: retained host root identity", ErrUnavailable)
	}
	b.lock, err = r.OpenFile(".", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: opening host input lock", ErrUnavailable)
	}
	if err = syscall.Flock(int(b.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, ErrUnknown
	}
	names := [4]string{"monitor", "firmware", "build.disk", "test.disk"}
	hashes := [4]string{p.MonitorSHA256, p.FirmwareSHA256, p.BuildImageSHA256, p.TestImageSHA256}
	var total int64
	for i, name := range names {
		f, e := r.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return nil, fmt.Errorf("%w: opening host input %s", ErrUnavailable, name)
		}
		b.files[i] = retainedBhyveFile{file: f, name: name, hash: hashes[i]}
		stat, e := f.Stat()
		if e != nil || !protectedBhyveInfo(stat, b.owner, false) || stat.Size() < 1 || stat.Size() > p.Limits.DiskBytes-total || (i == 0 && stat.Mode().Perm()&0100 == 0) {
			return nil, fmt.Errorf("%w: unsafe type/size/owner/mode for %s", ErrUnavailable, name)
		}
		total += stat.Size()
		b.files[i].info = stat
		for k := 0; k < i; k++ {
			if os.SameFile(stat, b.files[k].info) {
				return nil, fmt.Errorf("%w: aliased host input %s", ErrUnavailable, name)
			}
		}
		if !b.files[i].matchesHash(ctx) {
			return nil, fmt.Errorf("%w: exact host input hash for %s", ErrUnavailable, name)
		}
	}
	if err = b.checkLocked(ctx, "build", false); err != nil {
		return nil, err
	}
	ok = true
	return b, nil
}

func protectedBhyveInfo(i os.FileInfo, owner uint32, dir bool) bool {
	if i == nil || i.IsDir() != dir || i.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || i.Mode().Perm()&0077 != 0 || (!dir && !i.Mode().IsRegular()) {
		return false
	}
	s, ok := i.Sys().(*syscall.Stat_t)
	return ok && s.Uid == owner && ((dir && i.Mode().Perm() == 0700) || (!dir && s.Nlink == 1))
}

// Close releases handles only; SQL capacity, disk data and historical ownership
// remain untouched. Closing a handle is never a retirement observation.
func (b *BhyveInputs) Close() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := range b.files {
		if b.files[i].file != nil {
			_ = b.files[i].file.Close()
			b.files[i].file = nil
		}
	}
	if b.lock != nil {
		_ = b.lock.Close()
		b.lock = nil
	}
	if b.root != nil {
		_ = b.root.Close()
		b.root = nil
	}
}

func (b *BhyveInputs) Files(ctx context.Context, phase, tap string) (BhyveFiles, error) {
	if b == nil {
		return BhyveFiles{}, ErrUnavailable
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkLocked(ctx, phase, false); err != nil {
		return BhyveFiles{}, err
	}
	disk := 2
	if phase == "test" {
		disk = 3
	}
	f := BhyveFiles{Monitor: filepath.Join(b.path, "monitor"), Firmware: filepath.Join(b.path, "firmware"), Disk: filepath.Join(b.path, b.files[disk].name), Tap: tap, inputs: b}
	if _, err := BhyveLaunch(b.job, b.profile, phase, f); err != nil {
		return BhyveFiles{}, err
	}
	return f, nil
}

func (b *BhyveInputs) checkLocked(ctx context.Context, phase string, hash bool) error {
	if ctx.Err() != nil || b.root == nil || b.lock == nil || (phase != "build" && phase != "test") {
		return ErrUnavailable
	}
	pathInfo, err := os.Lstat(b.path)
	if err != nil || !protectedBhyveInfo(pathInfo, b.owner, true) || !os.SameFile(b.rootInfo, pathInfo) {
		return ErrUnavailable
	}
	anchored, err := b.root.Stat(".")
	if err != nil || !os.SameFile(pathInfo, anchored) {
		return ErrUnavailable
	}
	var total int64
	for i, f := range b.files {
		if f.file == nil {
			return ErrUnavailable
		}
		stat, e := f.file.Stat()
		if e != nil || !protectedBhyveInfo(stat, b.owner, false) || !os.SameFile(stat, f.info) || stat.Mode() != f.info.Mode() || stat.Size() < 1 || stat.Size() > b.profile.Limits.DiskBytes-total {
			return ErrUnavailable
		}
		total += stat.Size()
		nameInfo, e := b.root.Lstat(f.name)
		if e != nil || !os.SameFile(stat, nameInfo) || nameInfo.Mode()&os.ModeSymlink != 0 {
			return ErrUnavailable
		}
		if hash && (i < 2 || (phase == "build" && i == 2) || (phase == "test" && i == 3)) {
			if !f.matchesHash(ctx) {
				return ErrUnavailable
			}
		}
	}
	return ctx.Err()
}

func (f retainedBhyveFile) matchesHash(ctx context.Context) bool {
	before, err := f.file.Stat()
	if err != nil || before.Size() != f.info.Size() {
		return false
	}
	h := sha256.New()
	reader := io.NewSectionReader(f.file, 0, before.Size())
	buffer := make([]byte, 64<<10)
	for {
		if ctx.Err() != nil {
			return false
		}
		n, e := reader.Read(buffer)
		if n > 0 {
			_, _ = h.Write(buffer[:n])
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return false
		}
	}
	after, err := f.file.Stat()
	return err == nil && before.ModTime() == after.ModTime() && before.Size() == after.Size() && before.Mode() == after.Mode() && os.SameFile(before, after) && hex.EncodeToString(h.Sum(nil)) == f.hash
}

// RevalidateInputs checks input custody, never current DB authority or native
// confinement. The eventual host Start must recheck after any intervening wait
// and bind path reopening/exec/device identity through the actual effect.
func (l Launch) RevalidateInputs(ctx context.Context, j Job, p Profile) error {
	if l.inputs == nil {
		return ErrUnavailable
	}
	return l.inputs.revalidate(ctx, j, p, l)
}
func (b *BhyveInputs) revalidate(ctx context.Context, j Job, p Profile, l Launch) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.job != j || b.profile.ID() != p.ID() {
		return ErrUnavailable
	}
	if err := b.checkLocked(ctx, l.Phase, true); err != nil {
		return err
	}
	disk := 2
	if l.Phase == "test" {
		disk = 3
	}
	f := BhyveFiles{Monitor: filepath.Join(b.path, "monitor"), Firmware: filepath.Join(b.path, "firmware"), Disk: filepath.Join(b.path, b.files[disk].name), Tap: l.tap, inputs: b}
	expected, err := BhyveLaunch(j, p, l.Phase, f)
	if err != nil || l.Name != expected.Name || l.Binary != expected.Binary || l.ProfileID != expected.ProfileID || l.ImageSHA256 != expected.ImageSHA256 || l.Limits != expected.Limits || !slices.Equal(l.Args, expected.Args) || !slices.Equal(l.Environment, expected.Environment) {
		return errors.New("host launch data differs from retained inputs")
	}
	return nil
}
