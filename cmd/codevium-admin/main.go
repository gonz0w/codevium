// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/server"
	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

// Separate executable/configuration: the public API and local POC do not gain
// an Admin route, login, listener or witness filesystem access by default.
type serveConfig struct {
	ActivationNonce   string             `json:"activation_nonce"`
	Admin             server.AdminConfig `json:"admin"`
	Listen            string             `json:"listen"`
	Schema            string             `json:"schema"`
	ServerCertificate string             `json:"server_certificate"`
	ServerKey         string             `json:"server_key"`
}
type publicationConfig struct {
	IssuerPublicKey  []byte `json:"issuer_public_key"`
	MinimumEpoch     int64  `json:"minimum_epoch"`
	Previous         []byte `json:"previous"`
	Schema           string `json:"schema"`
	Witness          []byte `json:"witness"`
	WitnessDirectory string `json:"witness_directory"`
}

func decodePublication(raw []byte) (publicationConfig, error) {
	var c publicationConfig
	// The two public envelopes may each reach the private 16-MiB registry cap;
	// source's ordinary 1-MiB decoder and wire's 64-KiB cap are not widened.
	if len(raw) > 48<<20 {
		return c, errors.New("publication configuration too large")
	}
	if err := decodeExact(raw, &c); err != nil || c.Schema != "codevium.admin-publication/v1" {
		return c, errors.New("invalid publication configuration")
	}
	return c, nil
}

func run(ctx context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("codevium-admin", flag.ContinueOnError)
	mode := f.String("mode", "", "serve, submit saved typed Admin request, or publish externally signed witness")
	path := f.String("config", "", "explicit private Admin configuration")
	project := f.String("project", "", "explicit target project (authority submit only)")
	request := f.String("request", "", "saved exact typed Admin body (submit only)")
	output := f.String("out", "", "fresh private result file (submit only)")
	if err := f.Parse(args); err != nil {
		return err
	}
	projectSelected := false
	f.Visit(func(option *flag.Flag) {
		if option.Name == "project" {
			projectSelected = true
		}
	})
	if *path == "" || f.NArg() != 0 || (*mode != "serve" && *mode != "publish" && *mode != "submit") || (*mode == "submit") != (*request != "" && *output != "") || (*mode != "submit" && (*request != "" || *output != "" || projectSelected)) {
		return errors.New("use codevium-admin --mode serve|publish --config PRIVATE_FILE; submit uses --config CLIENT_PROFILE --request SAVED_BODY --out FRESH_PRIVATE_FILE")
	}
	if *mode == "submit" && projectSelected && !source.ValidID(*project, 32) {
		return errors.New("authority submit requires an explicit canonical project target")
	}
	if *mode == "submit" {
		body, err := security.ReadPrivate(*request, 65536)
		if err != nil {
			return errors.New("saved private Admin request unavailable")
		}
		op, err := serverclient.ValidateAdminTargetRequest(*project, body)
		if err != nil {
			return err
		}
		if err = preflightAdminOutput(*output); err != nil {
			return err
		}
		client, err := serverclient.Open(*path)
		if err != nil {
			return err
		}
		defer client.Close()
		result, err := client.SubmitAdminTarget(ctx, *project, body)
		if err != nil {
			return err
		}
		retained, err := source.Canonical(result)
		if err != nil {
			return err
		}
		if err = writePreparedClientFile(*output, retained); err != nil {
			return fmt.Errorf("operation %s dispatched; result retention unresolved; retain original request and inspect/replay exact operation to a fresh path: %w", op, err)
		}
		_, err = fmt.Fprintf(out, "operation %s: %s; result retained in %s\n", op, result.State, *output)
		return err
	}
	limit := int64(wire.MaxCommand)
	if *mode == "publish" {
		limit = 48 << 20
	}
	raw, err := security.ReadPrivate(*path, limit)
	if err != nil {
		return errors.New("private Admin configuration unavailable")
	}
	if *mode == "publish" {
		c, err := decodePublication(raw)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err = server.PublishPrincipalWitness(ctx, c.WitnessDirectory, c.Previous, c.Witness, c.IssuerPublicKey, c.MinimumEpoch); err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, "signed witness published and synchronized; replay the exact Admin operation to reconcile activation")
		return err
	}
	var c serveConfig
	if wire.Decode(raw, &c) != nil || c.Schema != "codevium.admin-server/v1" || !source.ValidID(c.ActivationNonce, 32) {
		return errors.New("invalid separate Admin server configuration")
	}
	host, port, err := net.SplitHostPort(c.Listen)
	if err != nil || host == "" || port == "" {
		return errors.New("invalid Admin listener")
	}
	certificate, err := security.ReadPrivate(c.ServerCertificate, 65536)
	if err != nil {
		return errors.New("admin TLS certificate unavailable")
	}
	key, err := security.ReadPrivate(c.ServerKey, 65536)
	if err != nil {
		return errors.New("admin TLS key unavailable")
	}
	pair, err := tls.X509KeyPair(certificate, key)
	if err != nil {
		return errors.New("invalid Admin TLS pair")
	}
	a, err := server.OpenAdmin(ctx, c.Admin, c.ActivationNonce)
	if err != nil {
		return err
	}
	defer a.Close()
	listener, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return errors.New("admin listener unavailable")
	}
	defer listener.Close()
	h := &http.Server{Handler: a, TLSConfig: a.TLSConfig(pair), ReadTimeout: 5 * time.Second, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 35 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = h.Shutdown(shutdown)
		case <-finished:
		}
	}()
	_, _ = fmt.Fprintln(out, "Codevium separate maintenance Admin listening on", listener.Addr().String())
	err = h.Serve(tls.NewListener(listener, h.TLSConfig))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return errors.New("admin listener stopped")
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
