// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
)

// This successor protocol deliberately does not broaden fresh-install inventory
// or epoch-1 validation. It shares only safe bounded file/fsync primitives.
type adminWitness struct {
	*initialWitness
	previous, next []byte
	epoch          int64
}

func openAdminWitness(ctx context.Context, path string, previous, next, issuer []byte, floor int64) (*adminWitness, error) {
	p, err := verifySecurityEnvelope(previous, issuer, floor)
	if err != nil {
		return nil, err
	}
	n, err := verifySecurityEnvelope(next, issuer, floor)
	if err != nil {
		return nil, err
	}
	if p.Snapshot.Epoch >= int64(^uint64(0)>>1) || n.Snapshot.Epoch != p.Snapshot.Epoch+1 || n.Snapshot.Previous != sha256Hex(previous) {
		return nil, errors.New("witness successor chain rejected")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || security.Private(path, true) != nil {
		return nil, errors.New("private existing witness directory required")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	w := &adminWitness{initialWitness: &initialWitness{root: root, body: next, pending: "current-" + n.Snapshot.OperationID + "-" + sha256Hex(next) + ".tmp"}, previous: previous, next: next, epoch: n.Snapshot.Epoch}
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
	w.lock, err = root.OpenFile("lock", os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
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
	linked, err := root.Lstat("lock")
	if err != nil {
		return nil, err
	}
	held, err := w.lock.Stat()
	if err != nil || !os.SameFile(linked, held) {
		return nil, errors.New("witness lock identity changed")
	}
	w.pointer, _ = source.Canonical(initialWitnessPointer{sha256Hex(next), w.epoch, "codevium.security-witness-pointer/v1"})
	if err = w.inventoryNext(); err != nil {
		return nil, err
	}
	good = true
	return w, nil
}

func (w *adminWitness) epochName() string { return fmt.Sprintf("epoch-%d.json", w.epoch) }
func (w *adminWitness) inventoryNext() error {
	d, err := w.root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	// Bound enumeration without accepting a truncated inventory. This POSIX
	// profile needs a separate retention decision before reaching this bound.
	entries, err := d.ReadDir(65537)
	if err != nil && err != io.EOF {
		return err
	}
	if len(entries) > 65536 {
		return errors.New("witness inventory bound exceeded")
	}
	for _, e := range entries {
		name := e.Name()
		if name == "lock" || name == "current.json" || name == w.pending {
			continue
		}
		num := strings.TrimSuffix(strings.TrimPrefix(name, "epoch-"), ".json")
		epoch, parseErr := strconv.ParseInt(num, 10, 64)
		if parseErr != nil || epoch < 1 || epoch > w.epoch || name != fmt.Sprintf("epoch-%d.json", epoch) {
			return errors.New("unexpected or newer retained witness")
		}
	}
	return nil
}

func (w *adminWitness) currentNext() (bool, error) {
	if err := w.inventoryNext(); err != nil {
		return false, err
	}
	p, err := w.read("current.json", 1024)
	if err != nil {
		return false, err
	}
	previousPointer, _ := source.Canonical(initialWitnessPointer{sha256Hex(w.previous), w.epoch - 1, "codevium.security-witness-pointer/v1"})
	isNext := bytes.Equal(p, w.pointer)
	if !isNext && !bytes.Equal(p, previousPointer) {
		return false, errors.New("current witness conflicts with exact operation")
	}
	prior, err := w.read(fmt.Sprintf("epoch-%d.json", w.epoch-1), 16<<20)
	if err != nil || !bytes.Equal(prior, w.previous) {
		return false, errors.New("previous immutable witness unavailable")
	}
	if isNext {
		next, err := w.read(w.epochName(), 16<<20)
		if err != nil || !bytes.Equal(next, w.next) {
			return false, errors.New("current immutable witness differs")
		}
		if _, err = w.root.Lstat(w.pending); !errors.Is(err, os.ErrNotExist) {
			return false, errors.New("unresolved witness pointer candidate")
		}
	}
	return isNext, nil
}

// PublishPrincipalWitness accepts only already signed public bytes. Signing is
// exclusively an operator handoff, with no private key or callback in the API.
func PublishPrincipalWitness(ctx context.Context, directory string, previous, next, issuer []byte, floor int64) error {
	w, err := openAdminWitness(ctx, directory, previous, next, issuer, floor)
	if err != nil {
		return err
	}
	defer w.close()
	ready, err := w.currentNext()
	if err != nil {
		return err
	}
	if err = w.immutable(w.epochName(), next); err != nil {
		return err
	}
	if !ready {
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
	return w.syncCurrent(ctx)
}

func (w *adminWitness) syncCurrent(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ready, err := w.currentNext()
	if err != nil {
		return err
	}
	if !ready {
		return errors.New("signed successor not yet current")
	}
	// Readback alone is not durability evidence. Re-establish exact file and
	// directory synchronization under the same never-unlinked exclusive lock.
	for _, file := range []struct {
		name string
		body []byte
	}{{w.epochName(), w.next}, {"current.json", w.pointer}} {
		if err = w.immutable(file.name, file.body); err != nil {
			return err
		}
	}
	if err = w.directory.Sync(); err != nil {
		return err
	}
	ready, err = w.currentNext()
	if err != nil {
		return err
	}
	if !ready {
		return errors.New("current witness changed")
	}
	return ctx.Err()
}
