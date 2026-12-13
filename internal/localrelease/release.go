// SPDX-License-Identifier: BSD-3-Clause

// Package localrelease defines the signed local Codevium binary distribution.
package localrelease

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"debug/buildinfo"
	"debug/macho"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/toolchain"
)

const (
	Schema       = "codevium.local-release/v1"
	Target       = "darwin/arm64"
	BinaryLimit  = 16 << 20
	envelopeName = "release.json"
	module       = "github.com/gonz0w/codevium"
)

var commandNames = [...]string{"codevium-client", "codevium-install", "codevium-server"}

func Names() [len(commandNames)]string {
	return commandNames
}

// CheckInventory requires exactly the manifest and the three signed commands.
// The caller's enumeration order is immaterial and its slice is preserved.
func CheckInventory(names []string) error {
	if len(names) != len(commandNames)+1 {
		return errors.New("invalid release bundle inventory")
	}
	required := map[string]bool{envelopeName: false}
	for _, name := range Names() {
		required[name] = false
	}
	for _, name := range names {
		seen, expected := required[name]
		if !expected || seen {
			return errors.New("invalid release bundle inventory")
		}
		required[name] = true
	}
	return nil
}

// BuildArguments is the fixed, networkless release compiler invocation.
func BuildArguments() []string {
	return []string{"build", "-trimpath", "-buildvcs=false", "-mod=readonly", "-p=2", "-ldflags=-s -w", "-o", "/work/build/release"}
}

const Proxy = "file:///module-proxy"

type File struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}
type Manifest struct {
	Evidence    string `json:"evidence"`
	Files       []File `json:"files"`
	Incarnation string `json:"incarnation"`
	IssuedUnix  int64  `json:"issued_unix"`
	Issuer      string `json:"issuer"`
	Objective   string `json:"objective"`
	Project     string `json:"project"`
	Receipt     string `json:"receipt"`
	Revision    string `json:"revision"`
	Schema      string `json:"schema"`
	Target      string `json:"target"`
	Tool        string `json:"tool"`
	Tree        string `json:"tree"`
}
type Envelope struct {
	Manifest  Manifest `json:"manifest"`
	Signature []byte   `json:"signature"`
}

func (m Manifest) ID() string {
	id, _ := source.ObjectID("local-release", m)
	return id
}

func checkBinary(name string, body []byte, signedReadback bool) error {
	if len(body) == 0 || len(body) > BinaryLimit {
		return errors.New("release executable size outside bounds")
	}
	f, err := macho.NewFile(bytes.NewReader(body))
	if err != nil || f.Cpu != macho.CpuArm64 || f.Type != macho.TypeExec {
		return errors.New("release requires a native arm64 Mach-O executable")
	}
	info, err := buildinfo.Read(bytes.NewReader(body))
	if err != nil {
		return errors.New("release executable does not match its Codevium command")
	}
	return checkBuildInfo(name, info, signedReadback)
}

// CheckBuildInfo verifies the command and compiler settings required by this release profile.
func CheckBuildInfo(name string, info *debug.BuildInfo) error {
	return checkBuildInfo(name, info, false)
}

func checkBuildInfo(name string, info *debug.BuildInfo, signedReadback bool) error {
	if info == nil || info.Path != module+"/cmd/"+name {
		return errors.New("release executable does not match its Codevium command")
	}
	if info.GoVersion != toolchain.Current && !(signedReadback && toolchain.Historical(info.GoVersion)) {
		return errors.New("unexpected local release Go compiler")
	}
	settings := map[string]string{}
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	if settings["GOOS"] != "darwin" || settings["GOARCH"] != "arm64" || settings["CGO_ENABLED"] != "0" {
		return errors.New("unexpected local release build settings")
	}
	return nil
}

func (m Manifest) check() error {
	if m.Schema != Schema || m.Target != Target || m.IssuedUnix <= 0 ||
		!source.ValidID(m.Issuer, 32) || !source.ValidID(m.Objective, 32) ||
		!source.ValidID(m.Project, 32) || !source.ValidID(m.Receipt, 32) ||
		!source.ValidID(m.Evidence, 64) || !source.ValidID(m.Incarnation, 64) ||
		!source.ValidID(m.Revision, 64) || !source.ValidID(m.Tool, 64) || !source.ValidID(m.Tree, 64) ||
		len(m.Files) != len(commandNames) {
		return errors.New("invalid local release manifest")
	}
	for index, name := range Names() {
		f := m.Files[index]
		if f.Name != name || f.Size < 1 || f.Size > BinaryLimit || !source.ValidID(f.SHA256, 64) {
			return errors.New("invalid local release file inventory")
		}
	}
	return nil
}

func Sign(m Manifest, binaries map[string][]byte, key ed25519.PrivateKey) (Envelope, error) {
	if len(key) != ed25519.PrivateKeySize || len(binaries) != len(commandNames) {
		return Envelope{}, errors.New("expected exact release command set and Ed25519 signer")
	}
	m.Files = make([]File, 0, len(commandNames))
	for _, name := range Names() {
		body := binaries[name]
		if err := checkBinary(name, body, false); err != nil {
			return Envelope{}, err
		}
		m.Files = append(m.Files, File{name, security.Fingerprint(body), len(body)})
	}
	if err := m.check(); err != nil {
		return Envelope{}, err
	}
	return Envelope{m, ed25519.Sign(key, []byte(Schema+"\x00"+m.ID()))}, nil
}

// Verify authenticates the manifest before using any of its inventory paths.
func Verify(env Envelope, cert *x509.Certificate, project, incarnation, revision string, now time.Time) error {
	m := env.Manifest
	if err := m.check(); err != nil {
		return err
	}
	issued := time.Unix(m.IssuedUnix, 0)
	if cert == nil || m.Project != project || m.Incarnation != incarnation || m.Revision != revision || issued.After(now.Add(time.Minute)) ||
		issued.Before(cert.NotBefore) || issued.After(cert.NotAfter) {
		return errors.New("release does not match target deployment or revision")
	}
	id, err := security.Identity(cert)
	key, ok := cert.PublicKey.(ed25519.PublicKey)
	if err != nil || !ok || id != m.Issuer || !ed25519.Verify(key, []byte(Schema+"\x00"+m.ID()), env.Signature) {
		return errors.New("release signature rejected")
	}
	return nil
}

func ReadCertificate(state string) (*x509.Certificate, error) {
	body, err := security.ReadPrivate(filepath.Join(state, "verifier.crt"), 65536)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(body)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid enrolled release certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// CheckExecutableMode requires an ordinary owner-executable release command.
func CheckExecutableMode(mode os.FileMode) error {
	if !mode.IsRegular() || mode.Perm()&0100 == 0 || mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errors.New("invalid release executable mode")
	}
	return nil
}

func readFixed(root *os.Root, name string, limit int64) ([]byte, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > limit {
		return nil, errors.New("invalid release input file")
	}
	if name != envelopeName {
		if err := CheckExecutableMode(stat.Mode()); err != nil {
			return nil, err
		}
	}
	body, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(body)) != stat.Size() {
		return nil, errors.New("release file changed while reading")
	}
	return body, nil
}

// Read verifies the complete signed bundle before returning bytes for installation.
func Read(dir string, cert *x509.Certificate, project, incarnation, revision string, now time.Time) (Envelope, map[string][]byte, error) {
	var env Envelope
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || security.Private(dir, true) != nil {
		return env, nil, errors.New("private absolute release bundle required")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return env, nil, err
	}
	defer root.Close()
	directory, err := root.Open(".")
	if err != nil {
		return env, nil, err
	}
	// One extra entry proves an oversized bundle without loading its directory.
	names, readErr := directory.Readdirnames(len(commandNames) + 2)
	closeErr := directory.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return env, nil, readErr
	}
	if closeErr != nil {
		return env, nil, closeErr
	}
	if err := CheckInventory(names); err != nil {
		return env, nil, err
	}

	body, err := readFixed(root, envelopeName, 16<<10)
	if err != nil || source.DecodeCanonical(body, &env) != nil {
		return env, nil, errors.New("invalid signed release envelope")
	}
	if err := Verify(env, cert, project, incarnation, revision, now); err != nil {
		return env, nil, err
	}
	binaries := make(map[string][]byte, len(commandNames))
	for _, file := range env.Manifest.Files {
		data, err := readFixed(root, file.Name, int64(file.Size))
		if err != nil || len(data) != file.Size || security.Fingerprint(data) != file.SHA256 {
			return env, nil, errors.New("release executable digest mismatch")
		}
		if err := checkBinary(file.Name, data, true); err != nil {
			return env, nil, err
		}
		binaries[file.Name] = data
	}
	return env, binaries, nil
}

func writeFile(dir, name string, body []byte, mode os.FileMode) error {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(body)
	return errors.Join(writeErr, f.Sync(), f.Close())
}

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

func Write(dir string, env Envelope, binaries map[string][]byte) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || security.Private(filepath.Dir(dir), true) != nil {
		return errors.New("private absolute release output required")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	for _, name := range Names() {
		if err := writeFile(dir, name, binaries[name], 0500); err != nil {
			return err
		}
	}
	body, err := source.Canonical(env)
	if err != nil {
		return err
	}
	if err := writeFile(dir, envelopeName, body, 0400); err != nil {
		return err
	}
	return errors.Join(syncDir(dir), syncDir(filepath.Dir(dir)))
}
