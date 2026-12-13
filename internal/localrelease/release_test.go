// SPDX-License-Identifier: BSD-3-Clause

package localrelease

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
)

func TestVerifyLocalReleaseScopeAndSignature(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	issuer := strings.Repeat("a", 32)
	uri, _ := url.Parse("urn:codevium:principal:" + issuer)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{uri}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("b", 64)
	project := strings.Repeat("c", 32)
	m := Manifest{Schema: Schema, Target: Target, Project: project, Receipt: project, Objective: project,
		Revision: id, Tree: id, Evidence: id, Tool: id, Incarnation: id, Issuer: issuer, IssuedUnix: now.Unix()}
	for _, name := range Names() {
		m.Files = append(m.Files, File{name, id, 16})
	}
	env := Envelope{m, ed25519.Sign(key, []byte(Schema+"\x00"+m.ID()))}
	if err := Verify(env, cert, project, id, id, now); err != nil {
		t.Fatal(err)
	}
	if Verify(env, cert, project, strings.Repeat("d", 64), id, now) == nil ||
		Verify(env, cert, project, id, strings.Repeat("d", 64), now) == nil {
		t.Fatal("release accepted for wrong incarnation or revision")
	}
	env.Manifest.Files[0].SHA256 = strings.Repeat("d", 64)
	if Verify(env, cert, project, id, id, now) == nil {
		t.Fatal("altered executable digest passed signature verification")
	}
}

func TestReadRejectsUnexpectedInventoryBeforeEnvelope(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{envelopeName, "codevium-client", "codevium-install", "codevium-server", "unexpected"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("invalid"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err := Read(dir, nil, "", "", "", time.Now())
	if err == nil || err.Error() != "invalid release bundle inventory" {
		t.Fatalf("unexpected files reached envelope decoding: %v", err)
	}
}

func TestCheckInventory(t *testing.T) {
	valid := []string{"codevium-server", envelopeName, "codevium-client", "codevium-install"}
	before := slices.Clone(valid)
	if err := CheckInventory(valid); err != nil || !slices.Equal(valid, before) {
		t.Fatalf("valid inventory was rejected or mutated: %v", err)
	}
	for name, values := range map[string][]string{
		"missing":    valid[:3],
		"extra":      append(slices.Clone(valid), "unexpected"),
		"duplicate":  {envelopeName, "codevium-client", "codevium-client", "codevium-server"},
		"case alias": {envelopeName, "Codevium-client", "codevium-install", "codevium-server"},
		"path alias": {envelopeName, "./codevium-client", "codevium-install", "codevium-server"},
		"empty":      {},
	} {
		t.Run(name, func(t *testing.T) {
			original := slices.Clone(values)
			if CheckInventory(values) == nil {
				t.Fatal("invalid bundle inventory accepted")
			}
			if !slices.Equal(values, original) {
				t.Fatal("caller inventory mutated")
			}
		})
	}
}

func TestReadRejectsNonExecutableBeforeBinaryParsing(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	issuer := strings.Repeat("a", 32)
	uri, _ := url.Parse("urn:codevium:principal:" + issuer)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	id, project := strings.Repeat("b", 64), strings.Repeat("c", 32)
	m := Manifest{Schema: Schema, Target: Target, Project: project, Receipt: project, Objective: project,
		Revision: id, Tree: id, Evidence: id, Tool: id, Incarnation: id, Issuer: issuer, IssuedUnix: now.Unix()}
	// Authentic metadata and exact byte digests let the executable mode check
	// reject these inputs before the intentionally invalid Mach-O is parsed.
	body := []byte("not an executable")
	for _, name := range Names() {
		m.Files = append(m.Files, File{name, security.Fingerprint(body), len(body)})
	}
	env := Envelope{m, ed25519.Sign(key, []byte(Schema+"\x00"+m.ID()))}
	if err := Verify(env, cert, project, id, id, now); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range Names() {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0500); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := source.Canonical(env)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, envelopeName), raw, 0400); err != nil {
		t.Fatal(err)
	}
	_, _, err = Read(dir, cert, project, id, id, now)
	if err == nil || err.Error() != "release requires a native arm64 Mach-O executable" {
		t.Fatalf("ordinary executable mode failed before byte parsing: %v", err)
	}
	if err := os.Chmod(filepath.Join(dir, Names()[0]), 0400); err != nil {
		t.Fatal(err)
	}
	_, _, err = Read(dir, cert, project, id, id, now)
	if err == nil || err.Error() != "release executable digest mismatch" {
		t.Fatalf("nonexecutable file reached Mach-O parsing: %v", err)
	}
}

func TestCheckExecutableMode(t *testing.T) {
	for _, mode := range []os.FileMode{0500, 0755, 0700} {
		if err := CheckExecutableMode(mode); err != nil {
			t.Fatalf("ordinary executable mode %v rejected: %v", mode, err)
		}
	}
	for name, mode := range map[string]os.FileMode{
		"no owner execute":   0400,
		"group execute only": 0450,
		"other execute only": 0401,
		"setuid":             0500 | os.ModeSetuid,
		"setgid":             0500 | os.ModeSetgid,
		"sticky":             0500 | os.ModeSticky,
		"symlink":            0500 | os.ModeSymlink,
		"directory":          0500 | os.ModeDir,
		"pipe":               0500 | os.ModeNamedPipe,
		"device":             0500 | os.ModeDevice,
		"socket":             0500 | os.ModeSocket,
	} {
		t.Run(name, func(t *testing.T) {
			if err := CheckExecutableMode(mode); err == nil {
				t.Fatalf("unsafe executable mode %v accepted", mode)
			}
		})
	}
}

func TestCheckBuildInfo(t *testing.T) {
	valid := func(name string) *debug.BuildInfo {
		return &debug.BuildInfo{GoVersion: "go1.27.5", Path: module + "/cmd/" + name,
			Settings: []debug.BuildSetting{{Key: "GOOS", Value: "darwin"}, {Key: "GOARCH", Value: "arm64"}, {Key: "CGO_ENABLED", Value: "0"}}}
	}
	for _, name := range Names() {
		info := valid(name)
		before := *info
		before.Settings = slices.Clone(info.Settings)
		if err := CheckBuildInfo(name, info); err != nil {
			t.Fatalf("valid %s metadata rejected: %v", name, err)
		}
		if !reflect.DeepEqual(before, *info) {
			t.Fatal("caller build metadata mutated")
		}
	}
	legacy := valid("codevium-client")
	for _, v := range []string{"go1.27.2", "go1.27.4"} {
		legacy.GoVersion = v
		if err := checkBuildInfo("codevium-client", legacy, true); err != nil {
			t.Fatalf("legacy signed readback for %s rejected: %v", v, err)
		}
		if CheckBuildInfo("codevium-client", legacy) == nil {
			t.Fatalf("legacy compiler %s accepted for signing", v)
		}
	}
	legacy.GoVersion = "go1.27.3"
	if checkBuildInfo("codevium-client", legacy, true) == nil {
		t.Fatal("unrecognized compiler passed signed readback")
	}
	if CheckBuildInfo("codevium-client", nil) == nil {
		t.Fatal("missing build metadata accepted")
	}
	for _, version := range []string{"", "go1.27.2", "go1.27.3", "go1.27.1", "devel go1.27.2", "go1.27.2+vendor"} {
		t.Run("compiler "+version, func(t *testing.T) {
			info := valid("codevium-client")
			info.GoVersion = version
			if CheckBuildInfo("codevium-client", info) == nil {
				t.Fatalf("unexpected compiler %q accepted", version)
			}
		})
	}
	t.Run("command mismatch", func(t *testing.T) {
		if CheckBuildInfo("codevium-client", valid("codevium-server")) == nil {
			t.Fatal("different command metadata accepted")
		}
	})
	for _, setting := range []string{"GOOS", "GOARCH", "CGO_ENABLED"} {
		for _, value := range []string{"", "unexpected"} {
			t.Run(setting+" "+value, func(t *testing.T) {
				info := valid("codevium-client")
				for i := range info.Settings {
					if info.Settings[i].Key == setting {
						info.Settings[i].Value = value
					}
				}
				if CheckBuildInfo("codevium-client", info) == nil {
					t.Fatalf("unexpected %s %q accepted", setting, value)
				}
			})
		}
	}
}
