// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/gob"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/validation"
)

type laneConfig struct {
	Batch              bool
	Root, Cert, Key    []byte
	Endpoints          [2]string
	Incarnation, Cache string
	Database           DatabaseConfig
	Nonce              string
}

type laneTransfer struct {
	Route                string
	At                   int64
	Elapsed              time.Duration
	Sent, Received, Code int
}

type laneBuild struct {
	N, PID               int
	ClaimAttempts        int
	ClaimTime            time.Duration
	Peak                 int64
	Source, Blob, Digest string
	CPU                  time.Duration
	Transfers            []laneTransfer
	Failure              string
}

func (c laneConfig) client() (*http.Client, error) {
	cert, e := x509.ParseCertificate(c.Root)
	if e != nil {
		return nil, e
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	pair, e := tls.X509KeyPair(c.Cert, c.Key)
	if e != nil {
		return nil, e
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{pair}}, MaxIdleConnsPerHost: 16, DisableCompression: true}
	return &http.Client{Transport: tr, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func laneCall(c *http.Client, addr, path string, body []byte, limit int64) (data []byte, s laneTransfer, e error) {
	verb := "POST"
	if body == nil {
		verb = "GET"
	}
	start := time.Now()
	s = laneTransfer{Route: path, At: start.UnixNano(), Sent: len(body)}
	defer func() { s.Elapsed = time.Since(start) }()
	req, e := http.NewRequest(verb, addr+path, bytes.NewReader(body))
	if e != nil {
		return nil, s, e
	}
	resp, e := c.Do(req)
	if e != nil {
		return nil, s, e
	}
	defer resp.Body.Close()
	s.Code = resp.StatusCode
	data, e = io.ReadAll(io.LimitReader(resp.Body, limit+1))
	s.Received = len(data)
	if e == nil && (int64(len(data)) > limit || s.Code != 200) {
		e = fmt.Errorf("%s HTTP %d %.160q", path, s.Code, data)
	}
	return
}

// The transport artifact is a length-framed gzip stream followed by zero
// padding. Bind both the exact 4 MiB object and the actual executable digest.
func packService(exe []byte) ([]byte, error) {
	var buf bytes.Buffer
	buf.Write(make([]byte, 4))
	z, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if _, e := z.Write(exe); e != nil {
		return nil, e
	}
	if e := z.Close(); e != nil {
		return nil, e
	}
	if buf.Len() > artifactSize || len(exe) > validation.MaxArtifact {
		return nil, fmt.Errorf("artifact too large %d", buf.Len())
	}
	data := make([]byte, artifactSize)
	copy(data, buf.Bytes())
	binary.BigEndian.PutUint32(data, uint32(buf.Len()))
	return data, nil
}

func unpackService(data []byte, digest string) ([]byte, error) {
	if len(data) != artifactSize {
		return nil, fmt.Errorf("invalid transport size")
	}
	end := int(binary.BigEndian.Uint32(data))
	if end < 5 || end > len(data) || bytes.Count(data[end:], []byte{0}) != len(data)-end {
		return nil, fmt.Errorf("invalid frame")
	}
	z, e := gzip.NewReader(bytes.NewReader(data[4:end]))
	if e != nil {
		return nil, e
	}
	defer z.Close()
	exe, e := io.ReadAll(io.LimitReader(z, validation.MaxArtifact+1))
	if e != nil || len(exe) > validation.MaxArtifact || validation.Raw(exe) != digest {
		return nil, fmt.Errorf("executable mismatch")
	}
	return exe, nil
}

func TestGovernedTransport(t *testing.T) {
	raw := []byte("bounded transport")
	b, e := packService(raw)
	if e != nil {
		t.Fatal(e)
	}
	out, e := unpackService(b, validation.Raw(raw))
	if e != nil || !bytes.Equal(raw, out) {
		t.Fatal(e)
	}
	b[len(b)-1] = 1
	if _, e = unpackService(b, validation.Raw(raw)); e == nil {
		t.Fatal("corrupt padding")
	}
}

func compileFixture(ctx context.Context, b buildInput, raw []byte, cache string) ([]byte, time.Duration, error) {
	if len(raw) != 1<<20 || !bytes.Equal(raw, b.download()) {
		return nil, 0, fmt.Errorf("unreviewed fixture")
	}
	dir, e := os.MkdirTemp("", "build-")
	if e != nil {
		return nil, 0, e
	}
	defer os.RemoveAll(dir)
	for i, file := range b.tree {
		if file.Path != loadHistory().tree[i].Path {
			return nil, 0, fmt.Errorf("unreviewed path")
		}
		if e = os.WriteFile(filepath.Join(dir, file.Path), raw[i*8192:(i+1)*8192], 0600); e != nil {
			return nil, 0, e
		}
	}
	tool, e := loadTool()
	if e != nil {
		return nil, 0, e
	}
	cmd := exec.CommandContext(ctx, tool.Binary, tool.Argv...)
	cmd.Dir = dir
	cmd.Env = append(validation.Environment(), "GOCACHE="+cache, "TMPDIR="+os.TempDir())
	if output, e := cmd.CombinedOutput(); e != nil {
		return nil, 0, fmt.Errorf("go build %w %.240s", e, output)
	}
	data, e := os.ReadFile(filepath.Join(dir, "service"))
	return data, cmd.ProcessState.UserTime() + cmd.ProcessState.SystemTime(), e
}

func (r *laneBuild) execute(c *http.Client, cfg laneConfig, req laneRequest, uploads chan struct{}, beforeCompile func() error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	n := req.N
	addr := cfg.Endpoints[n%2]
	raw, s, e := laneCall(c, addr, "/load/build", fixtureJSON(req), 1<<20)
	r.Transfers = append(r.Transfers, s)
	if e != nil {
		return e
	}
	if beforeCompile != nil {
		if e = beforeCompile(); e != nil {
			return e
		}
	}
	r.Source = validation.Raw(raw)
	exe, cpu, e := compileFixture(ctx, buildFixture(n), raw, cfg.Cache)
	r.CPU = cpu
	if e != nil {
		return e
	}
	r.Digest = validation.Raw(exe)
	data, e := packService(exe)
	if e != nil {
		return e
	}
	r.Blob = fixtureID("blob", data)
	if uploads != nil {
		select {
		case uploads <- struct{}{}:
			defer func() { <-uploads }()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	start := time.Now()
	trace := &uploadTrace{}
	key := turnID(90000 + n)
	result := tracedUpload(c, addr, loadProject(n), r.Blob, key, cfg.Incarnation, start.Unix()+20, data, trace)
	r.Transfers = append(r.Transfers, laneTransfer{"upload", start.UnixNano(), time.Since(start), len(data), len(result.body), result.status})
	if result.err != nil {
		// Diagnose ambiguous responses without promoting a failed load attempt.
		state, err := resolveFixtureUpload(cfg, cfg.Endpoints[1-n%2], loadProject(n), key, data, nil)
		return fmt.Errorf("upload %v HTTP %d %s receipt=%q resolution=%v", result.err, result.status, trace, state, err)
	}
	if result.status != 200 || result.incarnation != cfg.Incarnation {
		return fmt.Errorf("upload %v HTTP %d %.180s", result.err, result.status, result.body)
	}
	return nil
}

// The trusted controller receives its runner identity and bounded worker
// login over stdin. The compiler and service get neither credential.
func TestGovernedControllerProcess(t *testing.T) {
	if os.Getenv("CODEVIUM_LOAD_CONTROLLER") != "owned" {
		t.Skip("owned load controller only")
	}
	var cfg laneConfig
	dec, enc := gob.NewDecoder(os.Stdin), gob.NewEncoder(os.Stdout)
	if e := dec.Decode(&cfg); e != nil {
		t.Fatal(e)
	}
	c, e := cfg.client()
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseIdleConnections()
	pair, e := tls.X509KeyPair(cfg.Cert, cfg.Key)
	if e != nil {
		t.Fatal("invalid runner credential")
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil {
		t.Fatal("invalid runner certificate")
	}
	if cfg.Database.Host != "127.0.0.1" || cfg.Database.User != "codevium_worker_login" || cfg.Database.Database != "codevium" {
		t.Fatal("unexpected worker target")
	}
	scheduler, e := OpenWorker(t.Context(), cfg.Database, cfg.Nonce)
	if e != nil {
		t.Fatal("worker connection")
	}
	defer scheduler.Close()
	cfg.Database = DatabaseConfig{}
	if _, e = loadTool(); e != nil {
		t.Fatal(e)
	}
	if e = enc.Encode(os.Getpid()); e != nil {
		t.Fatal(e)
	}
	if cfg.Batch {
		runBatchController(t, dec, enc, c, cfg, scheduler, leaf)
		return
	}
	slots := make(chan struct{}, 4)
	var group sync.WaitGroup
	for {
		var req laneRequest
		if e := dec.Decode(&req); e == io.EOF {
			break
		} else if e != nil {
			t.Fatal(e)
		}
		slots <- struct{}{}
		group.Go(func() {
			defer func() { <-slots }()
			result := laneBuild{N: req.N, PID: os.Getpid()}
			start := time.Now()
			selected, attempts, claimErr := claimBuild(t.Context(), scheduler, leaf, req.N, cfg.Incarnation)
			result.ClaimAttempts = attempts
			result.ClaimTime = time.Since(start)
			result.N = selected
			req.N = selected
			if claimErr != nil {
				result.Failure = fmt.Sprintf("scheduler: %v", claimErr)
			} else if e := result.execute(c, cfg, req, nil, nil); e != nil {
				result.Failure = e.Error()
			}
			var usage syscall.Rusage
			if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) == nil {
				result.Peak = int64(usage.Maxrss) * 1024
			}
			if e := enc.Encode(result); e != nil {
				t.Error(e)
			}
		})
	}
	group.Wait()
}

// Verifier and synthetic delivery each start a fresh instance from the same
// checked artifact. A transport failure never counts as an oracle mismatch.
// A concurrent fork can briefly inherit another service's writable file
// descriptor until exec, causing ETXTBSY even after the parent closes it.
// Serialize only staging through Start. The HTTP observations can overlap.
var serviceStart sync.Mutex

func startFixtureService(ctx context.Context, dir string, exe []byte) (*exec.Cmd, io.ReadCloser, error) {
	serviceStart.Lock()
	defer serviceStart.Unlock()
	path := filepath.Join(dir, "service")
	if e := os.WriteFile(path, exe, 0700); e != nil {
		return nil, nil, e
	}
	cmd := exec.CommandContext(ctx, path)
	cmd.Dir = dir
	cmd.Env = []string{"GOMAXPROCS=1"}
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return nil, nil, e
	}
	if e = cmd.Start(); e != nil {
		return nil, nil, e
	}
	return cmd, pipe, nil
}

func observeService(ctx context.Context, exe []byte, n int) (failed []string, cpu time.Duration, err error) {
	dir, e := os.MkdirTemp("", "observe-")
	if e != nil {
		return nil, 0, e
	}
	defer os.RemoveAll(dir)
	cmd, pipe, e := startFixtureService(ctx, dir, exe)
	if e != nil {
		return nil, 0, e
	}
	defer func() {
		stop := cmd.Process.Kill()
		_ = cmd.Wait()
		if stop != nil || cmd.ProcessState == nil {
			err = fmt.Errorf("service retirement: %v", stop)
			return
		}
		cpu = cmd.ProcessState.UserTime() + cmd.ProcessState.SystemTime()
	}()
	addr, e := bufio.NewReader(io.LimitReader(pipe, 64)).ReadString('\n')
	if e != nil {
		return nil, 0, e
	}
	addr = addr[:len(addr)-1]
	host, _, e := net.SplitHostPort(addr)
	if e != nil || host != "127.0.0.1" {
		return nil, 0, fmt.Errorf("invalid service address")
	}
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	failed = []string{}
	for _, check := range expectedChecks(n) {
		data, _, e := laneCall(client, "http://"+addr, check.Path, nil, 64)
		if e != nil {
			return nil, 0, e
		}
		if string(data) != check.Body {
			failed = append(failed, check.ID)
		}
	}
	slices.Sort(failed)
	return failed, 0, nil
}
