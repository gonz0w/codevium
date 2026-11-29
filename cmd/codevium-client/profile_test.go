// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/source"
)

func profileCLIInputs(t *testing.T) (string, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(dir, "certificate-reference"), filepath.Join(dir, "key-reference")
	for _, path := range []string{cert, key} {
		if err := os.WriteFile(path, []byte("inert reference only"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ca, err := filepath.Abs("../../internal/serverclient/testdata/profile-ca.pem.txt")
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, ca, filepath.Join(dir, "profile.json")
}
func profileCLIArgs(cert, key, ca, out string) []string {
	return []string{"prepare-profile", "--client-certificate", cert, "--client-key", key, "--root-ca", ca, "--endpoint", "https://example.test:443/", "--out", out}
}

func TestClientCLIPrepareProfileCanonicalWithoutPrivateReads(t *testing.T) {
	cert, key, ca, path := profileCLIInputs(t)
	if err := os.Chmod(key, 0000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(key, 0600)
	var out, diagnostic bytes.Buffer
	if err := run(context.Background(), profileCLIArgs(cert, key, ca, path), &out, &diagnostic); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	want, err := source.Canonical(serverclient.Configuration{ClientCertificate: cert, ClientKey: key, Endpoint: "https://example.test:443/", RootCA: roots, Schema: "codevium.client-config/v1"})
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("profile differs from typed canonical configuration", err)
	}
	if err := security.Private(path, false); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("profile output mode", info, err)
	}
	keyInfo, err := os.Stat(key)
	if err != nil || keyInfo.Mode().Perm() != 0 {
		t.Fatal("preparation changed private reference", err)
	}
	if out.Len() == 0 || diagnostic.Len() != 0 {
		t.Fatal("missing successful format acknowledgment", out.String(), diagnostic.String())
	}
}

func TestClientCLIPrepareProfileRejectsInvalidBeforeOutput(t *testing.T) {
	for _, kind := range []string{"missing-cert", "missing-key", "missing-root", "missing-endpoint", "missing-out", "unsupported", "extra", "public-key", "public-cert", "symlink-key", "bad-ca", "symlink-ca", "fifo-ca", "bad-origin"} {
		t.Run(kind, func(t *testing.T) {
			cert, key, ca, path := profileCLIInputs(t)
			args := profileCLIArgs(cert, key, ca, path)
			switch kind {
			case "missing-cert":
				args[2] = ""
			case "missing-key":
				args[4] = ""
			case "missing-root":
				args[6] = ""
			case "missing-endpoint":
				args[8] = ""
			case "missing-out":
				args[10] = ""
			case "unsupported":
				args = append(args, "--config", "/missing")
			case "extra":
				args = append(args, "extra")
			case "public-key":
				if err := os.Chmod(key, 0644); err != nil {
					t.Fatal(err)
				}
			case "public-cert":
				if err := os.Chmod(cert, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink-key":
				link := key + ".link"
				if err := os.Symlink(key, link); err != nil {
					t.Fatal(err)
				}
				args[4] = link
			case "bad-ca":
				args[6] = filepath.Join(filepath.Dir(path), "bad-ca")
				if err := os.WriteFile(args[6], []byte("not PEM"), 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink-ca":
				args[6] = filepath.Join(filepath.Dir(path), "ca-link")
				if err := os.Symlink(ca, args[6]); err != nil {
					t.Fatal(err)
				}
			case "fifo-ca":
				args[6] = filepath.Join(filepath.Dir(path), "fifo")
				if err := syscall.Mkfifo(args[6], 0600); err != nil {
					t.Fatal(err)
				}
			case "bad-origin":
				args[8] = "https://example.test?secret=x"
			}
			var out, diagnostic bytes.Buffer
			if err := run(context.Background(), args, &out, &diagnostic); err == nil || out.Len() != 0 {
				t.Fatal("invalid profile invocation accepted", err)
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("invalid selection created profile", err)
			}
		})
	}
}

func TestClientCLIPrepareProfilePreservesExistingAndUnsafeOutputs(t *testing.T) {
	for _, kind := range []string{"existing", "same-key", "same-cert", "same-ca", "symlink", "relative", "public-parent"} {
		t.Run(kind, func(t *testing.T) {
			cert, key, ca, path := profileCLIInputs(t)
			output := path
			switch kind {
			case "existing":
				if err := os.WriteFile(path, []byte("retain"), 0600); err != nil {
					t.Fatal(err)
				}
			case "same-key":
				output = key
			case "same-cert":
				output = cert
			case "same-ca":
				output = ca
			case "symlink":
				if err := os.Symlink(key, path); err != nil {
					t.Fatal(err)
				}
			case "relative":
				output = "relative-profile-not-created.json"
			case "public-parent":
				parent := filepath.Join(filepath.Dir(path), "public")
				if err := os.Mkdir(parent, 0755); err != nil {
					t.Fatal(err)
				}
				output = filepath.Join(parent, "profile.json")
			}
			before := map[string][]byte{}
			for _, p := range []string{cert, key, ca, output} {
				b, err := os.ReadFile(p)
				if err == nil {
					before[p] = b
				}
			}
			var out, diagnostic bytes.Buffer
			if err := run(context.Background(), profileCLIArgs(cert, key, ca, output), &out, &diagnostic); err == nil || out.Len() != 0 {
				t.Fatal("unsafe output accepted", err)
			}
			for p, b := range before {
				got, err := os.ReadFile(p)
				if err != nil || !bytes.Equal(got, b) {
					t.Fatal("existing input/output changed", p, err)
				}
			}
			if kind == "public-parent" {
				if _, err := os.Lstat(output); !os.IsNotExist(err) {
					t.Fatal("unsafe output created", err)
				}
			}
		})
	}
}

func TestClientCLIPrepareProfileRetainsOutputOnAcknowledgmentFailure(t *testing.T) {
	cert, key, ca, path := profileCLIInputs(t)
	if err := run(context.Background(), profileCLIArgs(cert, key, ca, path), workflowFailingWriter{}, io.Discard); err == nil {
		t.Fatal("acknowledgment failure ignored")
	}
	got, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(got), `"schema":"codevium.client-config/v1"`) {
		t.Fatal("completed profile not retained", err)
	}
	if err := run(context.Background(), profileCLIArgs(cert, key, ca, path), io.Discard, io.Discard); err == nil {
		t.Fatal("retained output adopted")
	}
}

func TestClientCLIPreparationRequiresCleanAbsoluteOutputInPrivateCWD(t *testing.T) {
	publicCA, err := os.ReadFile("../../internal/serverclient/testdata/profile-ca.pem.txt")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	// Use absolute source-tree fixture path captured by the caller before Chdir.
	// The profile case below builds its own explicit public CA from that fixture.
	for _, mode := range []string{"profile", "workflow"} {
		for _, kind := range []string{"relative", "unclean-absolute"} {
			t.Run(mode+"/"+kind, func(t *testing.T) {
				output := "relative-output.json"
				if kind == "unclean-absolute" {
					output = dir + "/unused/../dirty-output.json"
				}
				var args []string
				if mode == "workflow" {
					input := privateWorkflowDraft(t, dir)
					args = []string{"prepare-workflow", "--input", input, "--out", output}
				} else {
					cert, key := filepath.Join(dir, "certificate-reference"), filepath.Join(dir, "key-reference")
					for _, p := range []string{cert, key} {
						if err := os.WriteFile(p, []byte("inert reference"), 0600); err != nil {
							t.Fatal(err)
						}
					}
					ca := filepath.Join(dir, "public-ca.pem")
					if err := os.WriteFile(ca, publicCA, 0644); err != nil {
						t.Fatal(err)
					}
					args = profileCLIArgs(cert, key, ca, output)
				}
				var out, diagnostic bytes.Buffer
				err := run(context.Background(), args, &out, &diagnostic)
				if err == nil || out.Len() != 0 || !strings.Contains(err.Error(), "absolute") {
					t.Fatal("output refused for wrong reason or accepted", err)
				}
				for _, name := range []string{"relative-output.json", "dirty-output.json"} {
					if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
						t.Fatal("refused output created", err)
					}
				}
			})
		}
	}
}
