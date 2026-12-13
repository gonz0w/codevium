// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"crypto/x509"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
)

// PrepareProfile formats references to existing private files and an explicitly
// selected public server CA. It never reads certificate/key contents or validates
// a credential pair, expiry, identity or current authority. Open retains its
// certificate/key and canonical identity checks at use. No credential is
// generated, issued, refreshed or installed.
func PrepareProfile(certificatePath, keyPath, rootCAPath, endpoint string) ([]byte, error) {
	if _, err := parseClientOrigin(endpoint); err != nil {
		return nil, err
	}
	references := []string{certificatePath, keyPath}
	privateInfos := make([]os.FileInfo, len(references))
	for i, path := range references {
		if path == "" {
			return nil, errors.New("existing private certificate/key references required")
		}
		absolute, err := filepath.Abs(path)
		if err != nil || security.Private(absolute, false) != nil {
			return nil, errors.New("existing private certificate/key references required")
		}
		info, err := os.Lstat(absolute)
		if err != nil || !privateProfileReferenceInfo(info) {
			return nil, errors.New("bounded caller-owned private certificate/key references required")
		}
		privateInfos[i] = info
		references[i] = absolute
	}
	roots, err := readProfileRootCA(rootCAPath, references, privateInfos)
	if err != nil {
		return nil, err
	}
	return source.Canonical(Configuration{ClientCertificate: references[0], ClientKey: references[1], Endpoint: endpoint, RootCA: roots, Schema: "codevium.client-config/v1"})
}

func readProfileRootCA(path string, references []string, privateInfos []os.FileInfo) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("explicit bounded regular public root CA file required")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil, errors.New("bounded regular public root CA file required")
	}
	// Compare the actual opened CA file, not path spellings: hard links and
	// same-path selections must never expose designated private file contents.
	for i, reference := range references {
		if os.SameFile(info, privateInfos[i]) {
			return nil, errors.New("public root CA must be separate from private references")
		}
		current, err := os.Lstat(reference)
		if err != nil || !privateProfileReferenceInfo(current) || !os.SameFile(privateInfos[i], current) {
			return nil, errors.New("private profile reference changed before public CA read")
		}
		if os.SameFile(info, current) {
			return nil, errors.New("public root CA must be separate from private references")
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(b) == 0 || len(b) > 1<<20 {
		return nil, errors.New("public root CA unavailable or exceeds 1 MiB")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("invalid public server root CA PEM")
	}
	return b, nil
}

func privateProfileReferenceInfo(info os.FileInfo) bool {
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 65536 {
		return false
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	return ok && owner.Uid == uint32(os.Geteuid())
}
