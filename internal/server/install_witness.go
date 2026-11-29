// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
)

type initialWitnessPointer struct {
	Digest string `json:"digest"`
	Epoch  int64  `json:"epoch"`
	Schema string `json:"schema"`
}

// Fresh-only witness publication. There is deliberately no reset, deletion,
// truncation, older-epoch selection, arbitrary signer or durability callback.
// Independent protection/retention of this destination needs native admission;
// successful local fsync/readback alone never establishes that deployment gate.
type initialWitness struct {
	root            *os.Root
	directory, lock *os.File
	pending         string
	body, pointer   []byte
}

func ownedWitnessFile(f *os.File, directory bool) error {
	i, err := f.Stat()
	if err != nil {
		return err
	}
	s, ok := i.Sys().(*syscall.Stat_t)
	if !ok || s.Uid != uint32(os.Geteuid()) || i.Mode().Perm()&0077 != 0 || i.IsDir() != directory || !directory && (!i.Mode().IsRegular() || s.Nlink != 1) {
		return errors.New("unsafe witness owner, mode or file")
	}
	return nil
}

func openInitialWitness(ctx context.Context, path string, c FreshInstall) (*initialWitness, error) {
	if !filepath.IsAbs(path) || security.Private(path, true) != nil {
		return nil, errors.New("private existing witness directory required")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	w := &initialWitness{root: root, body: c.Witness, pending: "current-" + c.OperationID + "-" + sha256Hex(c.Witness) + ".tmp"}
	good := false
	defer func() {
		if !good {
			w.close()
		}
	}()
	w.directory, err = root.Open(".")
	if err != nil {
		return nil, err
	}
	if err = ownedWitnessFile(w.directory, true); err != nil {
		return nil, err
	}
	w.lock, err = root.OpenFile("lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	if err = ownedWitnessFile(w.lock, false); err != nil {
		return nil, err
	}
	for {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		err = syscall.Flock(int(w.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			return nil, err
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	// A replaced/unlinked lock cannot serialize writers; never recreate a second
	// lock name to make progress. Retain every artifact on any failure.
	linked, err := root.Lstat("lock")
	if err != nil {
		return nil, err
	}
	held, err := w.lock.Stat()
	if err != nil || !os.SameFile(linked, held) {
		return nil, errors.New("witness lock identity changed")
	}
	w.pointer, err = source.Canonical(initialWitnessPointer{sha256Hex(c.Witness), 1, "codevium.security-witness-pointer/v1"})
	if err != nil {
		return nil, err
	}
	if err = w.inventory(); err != nil {
		return nil, err
	}
	good = true
	return w, nil
}

func (w *initialWitness) close() {
	if w.lock != nil {
		_ = w.lock.Close()
	}
	if w.directory != nil {
		_ = w.directory.Close()
	}
	if w.root != nil {
		_ = w.root.Close()
	}
}

func (w *initialWitness) inventory() error {
	d, err := w.root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	entries, err := d.ReadDir(8)
	if err != nil && err != io.EOF {
		return err
	}
	if len(entries) > 4 {
		return errors.New("unexpected witness directory entries")
	}
	for _, entry := range entries {
		if entry.Name() != "lock" && entry.Name() != "epoch-1.json" && entry.Name() != "current.json" && entry.Name() != w.pending {
			return errors.New("unexpected or newer retained witness; fresh finish denied")
		}
	}
	return nil
}

func (w *initialWitness) read(name string, limit int64) ([]byte, error) {
	f, err := w.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err = ownedWitnessFile(f, false); err != nil {
		return nil, err
	}
	i, err := f.Stat()
	if err != nil || i.Size() > limit {
		return nil, errors.New("witness file bound exceeded")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("witness file grew beyond bound")
	}
	return b, nil
}

// An exact retained file is an interrupted publication of the same operation,
// not a fresh namespace. Conflicting/partial bytes are never overwritten.
func (w *initialWitness) immutable(name string, body []byte) error {
	f, err := w.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if errors.Is(err, os.ErrExist) {
		b, readErr := w.read(name, int64(len(body)))
		if readErr != nil || !bytes.Equal(b, body) {
			return errors.New("conflicting or partial retained witness")
		}
		f, err = w.root.OpenFile(name, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	} else if err == nil {
		if _, err = f.Write(body); err != nil {
			_ = f.Close()
			return err
		}
	}
	if err != nil {
		return err
	}
	if err = ownedWitnessFile(f, false); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func (w *initialWitness) verify() error {
	if err := w.inventory(); err != nil {
		return err
	}
	b, err := w.read("epoch-1.json", 16<<20)
	if err != nil || !bytes.Equal(b, w.body) {
		return errors.New("exact immutable witness readback unavailable")
	}
	p, err := w.read("current.json", 1024)
	if err != nil || !bytes.Equal(p, w.pointer) {
		return errors.New("exact current witness pointer unavailable")
	}
	// A stray pointer candidate is unexplained after completed publication.
	if _, err = w.root.Lstat(w.pending); !errors.Is(err, os.ErrNotExist) {
		return errors.New("pending witness pointer retained; finish denied")
	}
	return nil
}

func (w *initialWitness) publish(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	current, err := w.read("current.json", 1024)
	if err == nil {
		if !bytes.Equal(current, w.pointer) {
			return errors.New("conflicting current witness pointer")
		}
		// A complete replay still verifies both files and re-establishes durable
		// file/directory sync before permitting a new activation transaction.
		if err = w.verify(); err != nil {
			return err
		}
		if err = w.immutable("epoch-1.json", w.body); err != nil {
			return err
		}
		if err = w.immutable("current.json", w.pointer); err != nil {
			return err
		}
	} else {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err = w.immutable("epoch-1.json", w.body); err != nil {
			return err
		}
		if err = w.immutable(w.pending, w.pointer); err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = w.root.Rename(w.pending, "current.json"); err != nil {
			return err
		}
	}
	if err = w.directory.Sync(); err != nil {
		return err
	}
	if err = w.verify(); err != nil {
		return err
	}
	return ctx.Err()
}
