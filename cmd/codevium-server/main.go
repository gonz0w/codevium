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

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("codevium-server", flag.ContinueOnError)
	path := flags.String("config", "", "private server configuration file")
	if e := flags.Parse(args); e != nil {
		return e
	}
	if *path == "" || flags.NArg() != 0 {
		return errors.New("use codevium-server --config PRIVATE_FILE")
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
	api, e := server.Open(ctx, database, config.ActivationNonce)
	if e != nil {
		return e
	}
	defer api.Close()
	listener, e := net.Listen("tcp", config.Listen)
	if e != nil {
		return errors.New("API listener unavailable")
	}
	defer listener.Close()
	fmt.Fprintln(os.Stdout, "Codevium API listening on", listener.Addr().String())
	httpServer := &http.Server{Handler: api, TLSConfig: api.TLSConfig(pair), ReadTimeout: 5 * time.Second, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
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
