// SPDX-License-Identifier: BSD-3-Clause

// This PID 1 belongs to the disposable Codevium Linux pilot VM.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/gonz0w/codevium/internal/localrelease"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
	"github.com/gonz0w/codevium/internal/worker/localvm"
)

const uid = 65534

func ioctl(fd, request uintptr, data unsafe.Pointer) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, request, uintptr(data))
	if errno != 0 {
		return errno
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
	}
	// A successful build leaves the serial device alive until the host has
	// read the final frame and explicitly retired the VM.
	for {
		time.Sleep(time.Second)
	}
}

func run() error {
	if err := syscall.Mount("devtmpfs", "/dev", "devtmpfs", syscall.MS_NOSUID, ""); err != nil {
		return err
	}
	if err := syscall.Mount("proc", "/proc", "proc", syscall.MS_NOEXEC|syscall.MS_NOSUID|syscall.MS_NODEV, ""); err != nil {
		return err
	}
	if err := syscall.Mount("tmpfs", "/work", "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "size=384m,mode=0755"); err != nil {
		return err
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Name != "lo" {
		return errors.New("unexpected guest network devices")
	}
	wire, err := openPort()
	if err != nil {
		return err
	}
	defer wire.Close()
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return err
	}
	for _, arg := range strings.Fields(string(cmdline)) {
		switch arg {
		case "phase=build", "phase=release":
			phase := strings.TrimPrefix(arg, "phase=")
			if err := localvm.WriteFrame(wire, []byte("codevium-local-vm/v1 "+phase)); err != nil {
				return err
			}
			return build(wire, phase == "release")
		case "phase=test":
			for _, path := range []string{"/go", "/work/source"} {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					return errors.New("test VM must contain neither toolchain nor source")
				}
			}
			if err := loopback(); err != nil {
				return err
			}
			if err := localvm.WriteFrame(wire, []byte("codevium-local-vm/v1 test")); err != nil {
				return err
			}
			return test(wire)
		}
	}
	return errors.New("missing VM phase")
}

func openPort() (*os.File, error) {
	deadline := time.Now().Add(5 * time.Second)
	for {
		port, err := os.OpenFile("/dev/vport0p1", os.O_RDWR, 0)
		if !errors.Is(err, os.ErrNotExist) || time.Now().After(deadline) {
			return port, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func child(ctx context.Context, program string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	return cmd
}

func build(wire io.ReadWriter, release bool) error {
	var request localvm.Source
	if err := localvm.ReadJSON(wire, localvm.SourceLimit, &request); err != nil {
		return err
	}
	if err := os.Mkdir("/work/source", 0755); err != nil {
		return err
	}
	if err := source.ServerBounds(true).Populate("/work/source", request.Tree, request.Blobs); err != nil {
		return err
	}
	// Populate uses owner-private modes. Make the root-owned source readable by
	// the compiler without making it writable by the compiler's UID.
	for _, entry := range request.Tree {
		mode := os.FileMode(0444)
		if entry.Kind == "directory" {
			mode = 0555
		}
		if entry.Kind == "symlink" {
			continue
		}
		if err := os.Chmod("/work/source/"+entry.Path, mode); err != nil {
			return err
		}
	}
	if err := os.Mkdir("/work/build", 0700); err != nil {
		return err
	}
	if err := os.Chown("/work/build", uid, uid); err != nil {
		return err
	}
	budget := 55 * time.Second
	if release {
		budget = 105 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	if err := localvm.CheckPackages(request.Packages); err != nil {
		return err
	}
	packages := request.Packages
	if release {
		if len(packages) != 0 {
			return errors.New("release uses a fixed build plan")
		}
		for _, name := range localrelease.Names() {
			packages = append(packages, "./cmd/"+name)
		}
	}
	mode, proxy := validation.GoHTTPBuildMode(packages)
	if release {
		proxy = localrelease.Proxy
	}
	buildCommand := func(args ...string) *exec.Cmd {
		prefix := []string{"build", "-trimpath", "-buildvcs=false", mode, "-p=2"}
		if release {
			prefix = localrelease.BuildArguments()
		}
		cmd := child(ctx, "/go/bin/go", append(prefix, args...)...)
		cmd.Dir = "/work/source"
		cmd.Env = []string{"GOROOT=/go", "GOCACHE=/work/build/cache", "GOMODCACHE=/work/build/modules",
			"TMPDIR=/work/build", "HOME=/work/build", "GOENV=off", "GOWORK=off", "GOPROXY=" + proxy,
			"GOSUMDB=off", "GOTOOLCHAIN=local", "CGO_ENABLED=0", "GOMAXPROCS=4"}
		if release {
			cmd.Env = append(cmd.Env, "GOOS=darwin", "GOARCH=arm64")
		}
		return cmd
	}
	if release {
		for _, pkg := range packages {
			dst := "/work/build/release"
			if err := buildCommand(pkg).Run(); err != nil {
				return fmt.Errorf("offline release build failed: %w", err)
			}
			if err := sendBuildArtifact(wire, dst); err != nil {
				return err
			}
		}
		return nil
	}
	if len(request.Packages) != 0 {
		for _, name := range request.Packages {
			if err := buildCommand("-o", "/work/build/package", name).Run(); err != nil {
				return fmt.Errorf("offline package build failed: %w", err)
			}
		}
	}
	cmd := buildCommand("-ldflags=-s -w", "-o", "/work/build/service", ".")
	if err := cmd.Run(); err != nil {
		return err
	}
	return sendBuildArtifact(wire, "/work/build/service")
}

func sendBuildArtifact(wire io.Writer, path string) error {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "service")
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > localvm.ArtifactLimit {
		return errors.New("invalid build artifact")
	}
	artifact, err := io.ReadAll(io.LimitReader(f, localvm.ArtifactLimit+1))
	if err != nil || len(artifact) > localvm.ArtifactLimit {
		return errors.New("unable to read bounded artifact")
	}
	return localvm.WriteFrame(wire, artifact)
}

// The guest has no NIC. The trusted relay reaches the service on loopback.
func loopback() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var request struct {
		Name    [16]byte
		Flags   uint16
		Padding [22]byte
	}
	copy(request.Name[:], "lo")
	request.Flags = syscall.IFF_UP
	return ioctl(uintptr(fd), syscall.SIOCSIFFLAGS, unsafe.Pointer(&request))
}

func test(wire io.ReadWriter) error {
	artifact, err := localvm.ReadFrame(wire, localvm.ArtifactLimit)
	if err != nil {
		return err
	}
	if err := os.WriteFile("/work/service", artifact, 0555); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 24*time.Second)
	defer cancel()
	cmd := child(ctx, "/work/service")
	cmd.Dir = "/work"
	cmd.Env = []string{}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	line, err := bufio.NewReader(io.LimitReader(out, 128)).ReadString('\n')
	_ = out.Close()
	address, parseErr := netip.ParseAddrPort(strings.TrimSpace(line))
	if err != nil || parseErr != nil || address.Addr() != netip.MustParseAddr("127.0.0.1") || address.Port() == 0 {
		return errors.New("invalid guest loopback endpoint")
	}
	client := &http.Client{
		Timeout:       time.Second,
		Transport:     &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 8192},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for {
		var probe localvm.Probe
		if err := localvm.ReadJSON(wire, localvm.CheckLimit, &probe); err != nil {
			return err
		}
		path, err := url.ParseRequestURI(probe.Path)
		if err != nil || path.IsAbs() || path.Host != "" || !strings.HasPrefix(probe.Path, "/") || strings.HasPrefix(probe.Path, "//") {
			return errors.New("invalid guest HTTP request")
		}
		req, err := http.NewRequestWithContext(ctx, probe.Method, "http://"+address.String()+probe.Path, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
		resp.Body.Close()
		if err != nil || len(body) > 4096 {
			return errors.New("invalid guest HTTP response")
		}
		if err := localvm.WriteJSON(wire, localvm.Response{Status: resp.StatusCode, Body: body}, 32<<10); err != nil {
			return err
		}
	}
}
