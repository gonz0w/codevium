// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/jackc/pgx/v5"
)

// Mac fields are test-only; the historical container owner format is unchanged.
type contractOwner struct {
	Name              string   `json:"name"`
	Token             string   `json:"token"`
	Directory         string   `json:"directory"`
	Port              uint16   `json:"port"`
	Schema            string   `json:"schema"`
	DirectoryIdentity []uint64 `json:"directory_identity"`
	DataIdentity      []uint64 `json:"data_identity"`
	PID               int      `json:"pid"`
	ProcessStamp      string   `json:"process_stamp"`
	Postgres          string   `json:"postgres"`
	PostgresBuild     string   `json:"postgres_build"`
	PostgresSHA256    string   `json:"postgres_sha256"`
	SystemIdentifier  string   `json:"system_identifier"`
}

func contractPlatform(lab, goos, arch string, workflow bool) bool {
	return arch == "arm64" && ((lab == "owned-linux-arm64" && goos == "linux") ||
		(workflow && lab == "owned-darwin-arm64-component" && goos == "darwin"))
}

func contractRSSBytes(maxrss int64, goos string) int64 {
	if goos == "linux" {
		return maxrss * 1024
	}
	if goos == "darwin" {
		return maxrss
	}
	return 0 // No inferred units on another platform.
}

func contractOSLabel() string {
	if runtime.GOOS == "darwin" {
		return "Darwin component observation"
	}
	return "Linux"
}

func privateContractDirectory(path string, identity []uint64) bool {
	info, err := os.Lstat(path)
	if err != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || !info.IsDir() || info.Mode().Perm() != 0700 || len(identity) != 2 {
		return false
	}
	resolved, err := filepath.EvalSymlinks(path)
	stat, ok := info.Sys().(*syscall.Stat_t)
	return err == nil && resolved == path && ok && stat.Uid == uint32(os.Getuid()) &&
		uint64(stat.Dev) == identity[0] && uint64(stat.Ino) == identity[1]
}

func contractProcessStamp(ctx context.Context, pid int) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "/bin/ps", "-ww", "-p", strconv.Itoa(pid), "-o", "uid=", "-o", "lstart=", "-o", "command=").Output()
	return strings.TrimSpace(string(output)), err
}

func verifyMacContractOwner(t *testing.T, ctx context.Context, owner contractOwner) {
	t.Helper()
	cwd, err := os.Getwd()
	if err != nil || owner.Schema != "codevium.pgmac-owner/v1" || owner.Directory != cwd ||
		owner.Name != "codevium-b02-mac-"+owner.Token || len(owner.Token) != 16 ||
		!privateContractDirectory(cwd, owner.DirectoryIdentity) ||
		!privateContractDirectory(filepath.Join(cwd, "data"), owner.DataIdentity) || owner.PID <= 1 ||
		owner.Port < 20000 || owner.Port > 39999 || len(owner.SystemIdentifier) < 16 ||
		!filepath.IsAbs(owner.Postgres) || filepath.Base(owner.Postgres) != "postgres" {
		t.Fatal("private Mac cluster ownership unavailable")
	}
	for _, r := range owner.Token {
		if !strings.ContainsRune("0123456789abcdef", r) {
			t.Fatal("invalid Mac owner token")
		}
	}
	stamp, err := contractProcessStamp(ctx, owner.PID)
	if err != nil || stamp != owner.ProcessStamp || !strings.HasPrefix(stamp, strconv.Itoa(os.Getuid())+" ") ||
		!strings.HasSuffix(stamp, owner.Postgres+" -D "+filepath.Join(cwd, "data")) {
		t.Fatal("Mac PostgreSQL process identity changed")
	}
	body, err := os.ReadFile(owner.Postgres)
	sum := sha256.Sum256(body)
	if err != nil || hex.EncodeToString(sum[:]) != owner.PostgresSHA256 {
		t.Fatal("Mac PostgreSQL binary changed")
	}
	pidFile, err := security.ReadPrivate(filepath.Join(cwd, "data", "postmaster.pid"), 16384)
	lines := strings.Split(string(pidFile), "\n")
	if err != nil || len(lines) < 4 || lines[0] != strconv.Itoa(owner.PID) || lines[1] != filepath.Join(cwd, "data") || lines[3] != strconv.Itoa(int(owner.Port)) {
		t.Fatal("Mac postmaster cluster identity changed")
	}
}

func verifyMacContractDatabase(t *testing.T, ctx context.Context, owner contractOwner, admin *pgx.Conn) {
	t.Helper()
	verifyMacContractOwner(t, ctx, owner)
	var identifier, directory, version, build string
	err := admin.QueryRow(ctx, "SELECT system_identifier::text, current_setting('data_directory'), current_setting('server_version_num'), current_setting('server_version') FROM pg_control_system()").Scan(&identifier, &directory, &version, &build)
	if err != nil || identifier != owner.SystemIdentifier || directory != filepath.Join(owner.Directory, "data") || version != "180006" || owner.PostgresBuild != "18.6 (Homebrew)" || build != owner.PostgresBuild {
		t.Fatal("SQL/native PostgreSQL cluster identity or exact version differs")
	}
}

func setMacContractTLS(t *testing.T, ctx context.Context, owner contractOwner, admin *pgx.Conn, cert, key string) {
	t.Helper()
	verifyMacContractDatabase(t, ctx, owner, admin)
	for _, setting := range [][2]string{{"ssl_cert_file", cert}, {"ssl_key_file", key}, {"ssl", "on"}} {
		var statement string
		if admin.QueryRow(ctx, "SELECT format('ALTER SYSTEM SET %I=%L', $1::text, $2::text)", setting[0], setting[1]).Scan(&statement) != nil {
			t.Fatal("private TLS statement unavailable")
		}
		if _, err := admin.Exec(ctx, statement); err != nil {
			t.Fatal("private TLS configuration failed")
		}
	}
	if _, err := admin.Exec(ctx, "SELECT pg_reload_conf()"); err != nil {
		t.Fatal("private TLS reload failed")
	}
}

type contractAPIIdentity struct {
	stamp     string
	signalled bool
	mac       bool
	directory string
	inode     []uint64
}

var contractAPIs sync.Map

// The API child's stderr bypasses the outer supervisor's pipes. Keep its Mac
// fixture log within the same fixed 8-MiB stream limit. Consume excess output
// so os/exec keeps draining; cleanup reports overflow/write failure as test error.
const contractChildLogLimit = 8 << 20

type contractChildLog struct {
	destination io.Writer
	mu          sync.Mutex
	written     int
	overflow    bool
	writeFailed bool
}

func (log *contractChildLog) Write(body []byte) (int, error) {
	log.mu.Lock()
	defer log.mu.Unlock()
	consumed := len(body)
	remaining := contractChildLogLimit - log.written
	if len(body) > remaining {
		body = body[:remaining]
		log.overflow = true
	}
	if len(body) > 0 && !log.writeFailed {
		n, err := log.destination.Write(body)
		if n < 0 || n > len(body) {
			log.writeFailed = true
		} else {
			log.written += n
			log.writeFailed = err != nil || n != len(body)
		}
	}
	return consumed, nil
}

func (log *contractChildLog) failure() error {
	log.mu.Lock()
	defer log.mu.Unlock()
	if log.writeFailed {
		return fmt.Errorf("private API child log write failed")
	}
	if log.overflow {
		return fmt.Errorf("private API child log exceeded 8-MiB limit")
	}
	return nil
}

func rememberContractAPI(t *testing.T, ctx context.Context, cmd *exec.Cmd) {
	t.Helper()
	identity := &contractAPIIdentity{}
	contractAPIs.Store(cmd, identity)
	if os.Getenv("CODEVIUM_TEST_SERVER_LAB") == "owned-darwin-arm64-component" {
		identity.mac = true
		var err error
		body, err := security.ReadPrivate("owner.json", 16384)
		var owner contractOwner
		if err != nil || json.Unmarshal(body, &owner) != nil {
			t.Fatal("API fixture identity unavailable")
		}
		verifyMacContractOwner(t, ctx, owner)
		identity.directory, identity.inode = owner.Directory, owner.DirectoryIdentity
		identity.stamp, err = contractProcessStamp(ctx, cmd.Process.Pid)
		if err != nil || identity.stamp == "" {
			t.Fatal("owned API start identity unavailable")
		}
	}
}

func killContractAPI(cmd *exec.Cmd) error {
	value, ok := contractAPIs.Load(cmd)
	if !ok {
		return fmt.Errorf("owned API identity missing")
	}
	identity := value.(*contractAPIIdentity)
	if identity.signalled {
		return nil
	}
	if identity.mac {
		if identity.stamp == "" {
			return fmt.Errorf("owned API start identity unavailable; no signal")
		}
		if !privateContractDirectory(identity.directory, identity.inode) {
			return fmt.Errorf("owned API directory changed; no signal")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		stamp, err := contractProcessStamp(ctx, cmd.Process.Pid)
		if err != nil || stamp != identity.stamp {
			return fmt.Errorf("owned API identity changed; no signal")
		}
	}
	if err := cmd.Process.Kill(); err != nil {
		return err
	}
	identity.signalled = true
	return nil
}

func TestPostgresFixtureAdapterUnits(t *testing.T) {
	if contractRSSBytes(123, "darwin") != 123 || contractRSSBytes(123, "linux") != 123*1024 || contractRSSBytes(123, "freebsd") != 0 {
		t.Fatal("RSS platform units")
	}
	for _, test := range []struct {
		lab, goos, arch string
		workflow, want  bool
	}{
		{"owned-darwin-arm64-component", "darwin", "arm64", true, true},
		{"owned-darwin-arm64-component", "darwin", "arm64", false, false},
		{"owned-darwin-arm64-component", "linux", "arm64", true, false},
		{"owned-darwin-arm64-component", "darwin", "amd64", true, false},
		{"owned-linux-arm64", "linux", "arm64", true, true},
		{"", "darwin", "arm64", true, false},
	} {
		if contractPlatform(test.lab, test.goos, test.arch, test.workflow) != test.want {
			t.Fatalf("platform guard: %+v", test)
		}
	}
	var owner contractOwner
	if json.Unmarshal([]byte(`{"name":"historical","port":1234}`), &owner) != nil || owner.Name != "historical" || owner.Port != 1234 {
		t.Fatal("historical owner decode")
	}
}

type failingContractChildLog struct{ short bool }

func (writer failingContractChildLog) Write(body []byte) (int, error) {
	if writer.short {
		return len(body) - 1, nil
	}
	return 0, fmt.Errorf("unit secret-bearing error must not escape")
}

func TestPostgresFixtureChildLog(t *testing.T) {
	t.Run("exact boundary and overflow keep draining", func(t *testing.T) {
		var retained bytes.Buffer
		log := &contractChildLog{destination: &retained}
		body := bytes.Repeat([]byte{'x'}, contractChildLogLimit)
		if n, err := log.Write(body[:len(body)-1]); n != len(body)-1 || err != nil {
			t.Fatal("below limit did not drain")
		}
		if log.failure() != nil {
			t.Fatal("below limit failed")
		}
		if n, err := log.Write(body[:1]); n != 1 || err != nil {
			t.Fatal("exact limit did not drain")
		}
		if retained.Len() != contractChildLogLimit || log.failure() != nil {
			t.Fatal("exact limit failed")
		}
		for range 3 {
			if n, err := log.Write([]byte("discarded tail")); n != len("discarded tail") || err != nil {
				t.Fatal("overflow stopped draining")
			}
		}
		if retained.Len() != contractChildLogLimit || !log.overflow || log.failure() == nil {
			t.Fatal("overflow missing from failure report or log grew")
		}
	})
	t.Run("failed and short writes fail without blocking drain", func(t *testing.T) {
		for _, short := range []bool{false, true} {
			log := &contractChildLog{destination: failingContractChildLog{short: short}}
			for range 2 {
				if n, err := log.Write([]byte("unit body")); n != len("unit body") || err != nil {
					t.Fatal("failed log stopped draining")
				}
			}
			if failure := log.failure(); failure == nil || strings.Contains(failure.Error(), "secret-bearing") {
				t.Fatal("missing or secret-bearing log failure")
			}
		}
	})
}
