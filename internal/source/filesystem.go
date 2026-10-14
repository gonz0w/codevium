// SPDX-License-Identifier: BSD-3-Clause
package source

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
)

// Snapshot reads a local directory without following source symlinks. Opening the
// root confines descriptor-relative reads even if a local file changes during capture.
func Snapshot(dir string) (Tree, map[string][]byte, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()
	tree := Tree{}
	blobs := map[string][]byte{}
	err = fs.WalkDir(r.FS(), ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == "." {
			return nil
		}
		if !ValidPath(p) || len(tree) >= MaxEntries {
			return errors.New("source path or count limit")
		}
		info, e := r.Lstat(p)
		if e != nil {
			return e
		}
		if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return errors.New("special source permissions")
		}
		entry := Entry{Path: p}
		var content []byte
		switch {
		case info.IsDir():
			entry.Kind = "directory"
			entry.Mode = 0755
			if info.Mode().Perm() != 0755 {
				return errors.New("directory must have source mode 0755")
			}
		case info.Mode().IsRegular():
			entry.Kind = "file"
			entry.Mode = int(info.Mode().Perm())
			f, e := r.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if e != nil {
				return e
			}
			opened, e := f.Stat()
			if e != nil {
				f.Close()
				return e
			}
			if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
				f.Close()
				return errors.New("source changed while opening")
			}
			content, e = io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
			end, statErr := f.Stat()
			closeErr := f.Close()
			if e != nil {
				return e
			}
			if statErr != nil {
				return statErr
			}
			if closeErr != nil {
				return closeErr
			}
			if len(content) > MaxFileBytes || opened.Size() != int64(len(content)) || end.Size() != opened.Size() || end.ModTime() != opened.ModTime() {
				return errors.New("source changed or exceeded size limit")
			}
		case info.Mode()&os.ModeSymlink != 0:
			// Format 1 fixes symlink mode at 0777. Native macOS link permission
			// bits vary with umask; never chmod through a link to its target.
			entry.Kind = "symlink"
			entry.Mode = 0777
			target, e := r.Readlink(p)
			if e != nil {
				return e
			}
			content = []byte(target)
		default:
			return errors.New("unsupported source file type")
		}
		if entry.Kind != "directory" {
			id := ID("blob", content)
			entry.Blob = &id
			blobs[id] = content
		}
		tree = append(tree, entry)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	slices.SortFunc(tree, func(a, b Entry) int {
		if a.Path < b.Path {
			return -1
		}
		if a.Path > b.Path {
			return 1
		}
		return 0
	})
	if err = tree.Validate(blobs); err != nil {
		return nil, nil, err
	}
	return tree, blobs, nil
}

// Populate requires a newly allocated empty private directory. The store owns
// its lifetime and removes it on failure. No input supplied path is used as output.
func Populate(dir string, tree Tree, blobs map[string][]byte) error {
	if err := tree.Validate(blobs); err != nil {
		return err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	names, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(names) != 0 {
		return errors.New("materialization target exists")
	}
	for _, e := range tree {
		switch e.Kind {
		case "directory":
			if err := r.Mkdir(e.Path, 0755); err != nil {
				return err
			}
			f, err := r.Open(e.Path)
			if err != nil {
				return err
			}
			err = f.Chmod(0755)
			closeErr := f.Close()
			if err != nil {
				return err
			}
			if closeErr != nil {
				return closeErr
			}
		case "file":
			f, err := r.OpenFile(e.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return err
			}
			_, err = f.Write(blobs[*e.Blob])
			if err == nil {
				err = f.Chmod(fs.FileMode(e.Mode))
			}
			if err == nil {
				err = f.Sync()
			}
			closeErr := f.Close()
			if err != nil {
				return err
			}
			if closeErr != nil {
				return closeErr
			}
		}
	}
	for _, e := range tree {
		if e.Kind == "symlink" {
			if err := r.Symlink(string(blobs[*e.Blob]), e.Path); err != nil {
				return err
			}
		}
	}
	return nil
}

// Disjoint compares resolved roots, including ancestor relationships.
func Disjoint(a, b string) error {
	a, err := filepath.EvalSymlinks(a)
	if err != nil {
		return err
	}
	a, err = filepath.Abs(a)
	if err != nil {
		return err
	}
	b, err = filepath.EvalSymlinks(b)
	if err != nil {
		return err
	}
	b, err = filepath.Abs(b)
	if err != nil {
		return err
	}
	for _, pair := range [][2]string{{a, b}, {b, a}} {
		relative, e := filepath.Rel(pair[0], pair[1])
		if e != nil {
			return e
		}
		if relative == "." || relative != ".." && !filepath.IsAbs(relative) && !startsParent(relative) {
			return errors.New("source and governing roots overlap")
		}
	}
	return nil
}
func startsParent(s string) bool { return len(s) > 3 && s[:3] == ".."+string(filepath.Separator) }
