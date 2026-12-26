// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/gonz0w/codevium/internal/localrelease"
	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/server"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

type configuration struct {
	Database         json.RawMessage     `json:"database"`
	Install          server.FreshInstall `json:"install"`
	Schema           string              `json:"schema"`
	WitnessDirectory string              `json:"witness_directory"`
}

func decodeConfiguration(body []byte) (configuration, server.DatabaseConfig, error) {
	var c configuration
	var db server.DatabaseConfig
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if len(body) > 24<<20 || d.Decode(&c) != nil {
		return c, db, errors.New("invalid private installer configuration")
	}
	canonical, err := source.Canonical(c)
	if err != nil || !bytes.Equal(canonical, body) || c.Schema != "codevium.fresh-install/v1" || wire.Decode(c.Database, &db) != nil || db.User != "codevium_installer" || !filepath.IsAbs(c.WitnessDirectory) || filepath.Clean(c.WitnessDirectory) != c.WitnessDirectory {
		return c, db, errors.New("invalid private installer configuration")
	}
	return c, db, nil
}

func retainPrepared(path string, body []byte) error {
	if !filepath.IsAbs(path) || security.Private(filepath.Dir(path), true) != nil {
		return errors.New("private output directory required")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("fresh prepared configuration path required")
	}
	// On any failure retain the partial file for inspection; never overwrite or
	// silently retry a state file whose durability is uncertain.
	_, writeErr := f.Write(body)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "local" {
		return runLocal(ctx, args[1:], out)
	}
	if len(args) > 0 && args[0] == "local-release" {
		return runLocalRelease(args[1:], out)
	}
	if len(args) > 0 && args[0] == "local-release-inspect" {
		return runLocalReleaseInspect(args[1:], out)
	}
	if len(args) > 0 && args[0] == "local-release-status" {
		return runLocalReleaseStatus(args[1:], out)
	}
	f := flag.NewFlagSet("codevium-install", flag.ContinueOnError)
	mode := f.String("mode", "", "prepare, stage, inspect or explicit finish")
	path := f.String("config", "", "private installer configuration")
	destination := f.String("out", "", "fresh private prepared configuration (prepare only)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *path == "" || f.NArg() != 0 || (*mode != "prepare" && *mode != "stage" && *mode != "inspect" && *mode != "finish") || (*mode == "prepare") != (*destination != "") {
		return errors.New("use --mode prepare|stage|inspect|finish --config PRIVATE_FILE; prepare requires --out; finish uses the prepared witness_directory")
	}
	body, err := security.ReadPrivate(*path, 24<<20)
	if err != nil {
		return errors.New("private installer input unavailable")
	}
	c, db, err := decodeConfiguration(body)
	if err != nil {
		return err
	}
	if *mode == "prepare" {
		c.Install, err = server.PrepareFreshInstall(c.Install)
		if err != nil {
			return err
		}
		body, err = source.Canonical(c)
		if err != nil {
			return err
		}
		if err = retainPrepared(*destination, body); err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, "prepared; no database connection or activation")
		return err
	}
	if *mode == "stage" || *mode == "finish" {
		err = server.ValidateFreshInstall(c.Install)
	} else {
		err = server.ValidateFreshInstallObservation(c.Install)
	}
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	conn, err := server.OpenInstaller(ctx, db)
	if err != nil {
		return errors.New("installer database unavailable")
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = conn.Close(closeCtx)
	}()
	var status server.InstallStatus
	if *mode == "stage" {
		status, err = server.StageFreshInstall(ctx, conn, c.Install)
	} else if *mode == "finish" {
		status, err = server.FinishFreshInstall(ctx, conn, c.WitnessDirectory, c.Install)
	} else {
		status, err = server.InspectFreshInstall(ctx, conn, c.Install)
	}
	if encodeErr := json.NewEncoder(out).Encode(status); encodeErr != nil {
		return encodeErr
	}
	return err
}

func runLocal(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("codevium-install local", flag.ContinueOnError)
	state := flags.String("state", "", "new private deployment directory")
	bin := flags.String("postgres-bin", "", "absolute directory containing PostgreSQL executables")
	projects := flags.Bool("projects", false, "fresh owner profile on 9443 and 9444, read 32-byte issuer seed from stdin")
	port := flags.Uint("port", 0, "loopback HTTPS port (0 chooses a free port)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *state == "" || *bin == "" || *port > 65535 || flags.NArg() != 0 {
		return errors.New("use codevium-install local --state NEW_DIRECTORY --postgres-bin DIRECTORY [--port PORT]")
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var installed server.LocalInstallation
	var err error
	if *projects {
		if *port != 9443 {
			return errors.New("projects requires --port 9443")
		}
		seed, e := io.ReadAll(io.LimitReader(os.Stdin, 33))
		if e != nil || len(seed) != 32 {
			return errors.New("expected 32-byte seed on stdin")
		}
		defer clear(seed)
		installed, err = server.InitializeProjects(ctx, *state, *bin, seed)
	} else {
		installed, err = server.InitializeLocal(ctx, *state, *bin, uint16(*port))
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(installed)
}

func runLocalRelease(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("codevium-install local-release", flag.ContinueOnError)
	state := flags.String("state", "", "existing private local deployment")
	bundle := flags.String("bundle", "", "absolute signed release bundle")
	revision := flags.String("revision", "", "expected accepted revision")
	expected := flags.String("expect-current", "", "release ID observed before activation")
	expectedBundle := flags.String("expect-release", "", "verified candidate release ID")
	if err := flags.Parse(args); err != nil {
		return err
	}
	bundleSpecified := false
	flags.Visit(func(option *flag.Flag) {
		if option.Name == "expect-release" {
			bundleSpecified = true
		}
	})
	if bundleSpecified && !source.ValidID(*expectedBundle, 64) {
		return errors.New("--expect-release requires a candidate release ID")
	}
	if !source.ValidID(*revision, 64) || *state == "" || *bundle == "" || flags.NArg() != 0 ||
		*expected != "" && !source.ValidID(*expected, 64) {
		return errors.New("use codevium-install local-release --state DIRECTORY --bundle DIRECTORY --revision ACCEPTED_ID [--expect-current RELEASE_ID] [--expect-release CANDIDATE_ID]")
	}
	activation, err := localrelease.InstallIfExpected(*state, *bundle, *revision, *expected, *expectedBundle, time.Now())
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(activation)
}

func runLocalReleaseInspect(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("codevium-install local-release-inspect", flag.ContinueOnError)
	state := flags.String("state", "", "existing private local deployment")
	bundle := flags.String("bundle", "", "absolute signed release bundle")
	revision := flags.String("revision", "", "expected accepted revision")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *state == "" || *bundle == "" || !source.ValidID(*revision, 64) || flags.NArg() != 0 {
		return errors.New("use codevium-install local-release-inspect --state DIRECTORY --bundle DIRECTORY --revision ACCEPTED_ID")
	}
	result, err := localrelease.Inspect(*state, *bundle, *revision, time.Now())
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func runLocalReleaseStatus(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("codevium-install local-release-status", flag.ContinueOnError)
	state := flags.String("state", "", "existing private local deployment")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *state == "" || flags.NArg() != 0 {
		return errors.New("use codevium-install local-release-status --state DIRECTORY")
	}
	activation, err := localrelease.Status(*state, time.Now())
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(activation)
}

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
