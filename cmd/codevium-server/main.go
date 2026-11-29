// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/server"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

type configuration struct {
	ActivationNonce   string          `json:"activation_nonce"`
	Database          json.RawMessage `json:"database"`
	Listen            string          `json:"listen"`
	Schema            string          `json:"schema"`
	ServerCertificate string          `json:"server_certificate"`
	ServerKey         string          `json:"server_key"`
}

func run(ctx context.Context, args []string) (err error) {
	flags := flag.NewFlagSet("codevium-server", flag.ContinueOnError)
	path := flags.String("config", "", "private server configuration file")
	state := flags.String("local-state", "", "private installation made by codevium-install local")
	localPOC := flags.Bool("local-poc", false, "explicit 300-second loopback Mac first-work POC")
	if e := flags.Parse(args); e != nil {
		return e
	}
	local := *state != ""
	if (*path != "") == local || flags.NArg() != 0 || (local && *localPOC) {
		return errors.New("use codevium-server --config PRIVATE_FILE or --local-state DIRECTORY")
	}
	if local {
		resolved, err := filepath.EvalSymlinks(*state)
		if err != nil || resolved != *state || security.Private(*state, true) != nil {
			return errors.New("private absolute local installation required")
		}
		*path = filepath.Join(*state, "server.json")
	}
	if *localPOC {
		if e := localPOCPlatform(runtime.GOOS, runtime.GOARCH); e != nil {
			return e
		}
		var cancel context.CancelFunc
		ctx, cancel = localPOCContext(ctx)
		defer cancel()
	}
	body, e := security.ReadPrivate(*path, wire.MaxCommand)
	if e != nil {
		return errors.New("private server configuration unavailable")
	}
	var config configuration
	if wire.Decode(body, &config) != nil || config.Schema != "codevium.server-config/v1" || !source.ValidID(config.ActivationNonce, 32) {
		return errors.New("invalid server configuration")
	}
	var database server.DatabaseConfig
	if wire.Decode(config.Database, &database) != nil {
		return errors.New("invalid database configuration")
	}
	host, port, e := net.SplitHostPort(config.Listen)
	if e != nil || host == "" || port == "" {
		return errors.New("invalid listener configuration")
	}
	// Scope comes from the private config; its inline DB password has already
	// been read. Reject before separate TLS files, DB access or listener binding.
	if *localPOC {
		if e = localPOCGuard(runtime.GOOS, runtime.GOARCH, config.Listen, database); e != nil {
			return e
		}
	}
	certificate, e := security.ReadPrivate(config.ServerCertificate, 65536)
	if e != nil {
		return errors.New("private server certificate unavailable")
	}
	key, e := security.ReadPrivate(config.ServerKey, 65536)
	if e != nil {
		return errors.New("private server key unavailable")
	}
	pair, e := tls.X509KeyPair(certificate, key)
	if e != nil {
		return errors.New("invalid server certificate/key")
	}
	if *state != "" {
		if host != "127.0.0.1" || database.Host != "127.0.0.1" || database.Database != "codevium_local" {
			return errors.New("local installation requires loopback server and database")
		}
		startCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		stop, startErr := server.StartLocalDatabase(startCtx, *state)
		cancel()
		if startErr != nil {
			return startErr
		}
		defer func() { err = errors.Join(err, stop()) }()
	}
	api, e := server.Open(ctx, database, config.ActivationNonce)
	if e != nil {
		return e
	}
	defer api.Close()
	if *localPOC && ctx.Err() != nil {
		return errors.New("local POC lifetime ended")
	}
	listener, e := net.Listen("tcp", config.Listen)
	if e != nil {
		return errors.New("API listener unavailable")
	}
	defer listener.Close()
	fmt.Fprintln(os.Stdout, "Codevium API listening on", listener.Addr().String())
	httpServer := &http.Server{Handler: api, TLSConfig: api.TLSConfig(pair), ReadTimeout: 5 * time.Second, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	if *localPOC || local {
		httpServer.Handler = api.LocalPOCHandler()
		if local {
			httpServer.Handler = api.LocalDeploymentHandler()
		}
		httpServer.BaseContext = func(net.Listener) context.Context { return ctx }
	}
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpServer.Shutdown(shutdown)
		case <-finished:
		}
	}()
	e = httpServer.Serve(tls.NewListener(listener, httpServer.TLSConfig))
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return errors.New("API listener stopped")
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if e := run(ctx, os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
