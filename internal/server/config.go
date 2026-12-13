// SPDX-License-Identifier: BSD-3-Clause
// Package server implements the admitted PostgreSQL control API directly.
package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"errors"
	"net"
	"os"
	"strings"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The installer owns migration. An ordinary API never creates roles or tables.
//
//go:embed schema.sql
var schemaSQL string

// DatabaseConfig contains only installer-selected settings. It is never accepted
// from an agent request. Credentials belong in a private configuration file.
type DatabaseConfig struct {
	Database   string `json:"database"`
	Host       string `json:"host"`
	Password   string `json:"password"`
	Port       uint16 `json:"port"`
	RootCA     []byte `json:"root_ca"`
	ServerName string `json:"server_name"`
	User       string `json:"user"`
}

func poolConfig(c DatabaseConfig) (*pgxpool.Config, error) {
	return databasePoolConfig(c, false)
}
func workerPoolConfig(c DatabaseConfig) (*pgxpool.Config, error) { return databasePoolConfig(c, true) }
func databasePoolConfig(c DatabaseConfig, worker bool) (*pgxpool.Config, error) {
	expectedUser := "codevium_api"
	if worker {
		expectedUser = "codevium_worker_login"
	}
	// pgx intentionally consults process PG* defaults; an empty service parameter
	// still triggers service-file lookup. Refuse ambient settings before parsing
	// rather than mutate shared process environment or inherit another authority.
	for _, entry := range os.Environ() {
		key, value, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "PG") && value != "" {
			return nil, errors.New("ambient PG settings are not accepted; use explicit configuration")
		}
	}

	if c.Database == "" || len(c.Database) > 63 || c.Host == "" || strings.ContainsAny(c.Host, "/, \t\r\n\x00") || c.Port == 0 || c.User != expectedUser || c.Password == "" || c.ServerName == "" || len(c.RootCA) > 1<<20 {
		return nil, errors.New("invalid explicit database configuration")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(c.RootCA) {
		return nil, errors.New("invalid database root CA")
	}
	// Parse the driver's required base without real credentials, TLS file lookup,
	// service or passfile inheritance. Replace transport/session policy explicitly;
	// ambient PG* values cannot redirect the final connection or weaken its TLS.
	cfg, e := pgxpool.ParseConfig("host=127.0.0.1 port=5432 dbname=codevium user=codevium password=unused sslmode=disable connect_timeout=5 passfile='' options=''")
	if e != nil {
		return nil, errors.New("database configuration unavailable")
	}
	cfg.ConnConfig.Host = c.Host
	cfg.ConnConfig.Port = c.Port
	cfg.ConnConfig.Database = c.Database
	cfg.ConnConfig.User = c.User
	cfg.ConnConfig.Password = c.Password
	cfg.ConnConfig.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: c.ServerName}
	cfg.ConnConfig.Fallbacks = nil
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	cfg.ConnConfig.DialFunc = (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	cfg.ConnConfig.LookupFunc = net.DefaultResolver.LookupHost
	cfg.ConnConfig.SSLNegotiation = "postgres"
	cfg.ConnConfig.ChannelBinding = "prefer"
	cfg.ConnConfig.RequireAuth = "scram-sha-256"
	cfg.ConnConfig.ValidateConnect = nil
	cfg.ConnConfig.AfterConnect = nil
	cfg.ConnConfig.MaxProtocolMessageBodyLen = (32 << 20) + (1 << 20)
	cfg.ConnConfig.RuntimeParams = map[string]string{"application_name": "codevium-api", "search_path": "pg_catalog", "statement_timeout": "5000", "lock_timeout": "1000", "idle_in_transaction_session_timeout": "5000"}
	cfg.MinConns = 0
	cfg.MaxConns = 16
	cfg.MaxConnLifetime = time.Hour
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		var safe bool
		e := conn.QueryRow(ctx, `SELECT current_user='codevium_api' AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcreatedb AND NOT rolcreaterole AND NOT has_schema_privilege(current_user,'codevium','CREATE') AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('codevium','codevium_anchor') AND c.relowner=(SELECT oid FROM pg_roles WHERE rolname=current_user)) FROM pg_roles WHERE rolname=current_user`).Scan(&safe)
		if e != nil || !safe {
			return errors.New("unsafe runtime database role")
		}
		return nil
	}
	if worker {
		cfg.MaxConns = 4
		cfg.ConnConfig.RuntimeParams["application_name"] = "codevium-worker"
		cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
			return workerConnectionSafe(ctx, conn, "codevium_worker_login")
		}
	}
	return cfg, nil
}

// Open requires verified DB TLS and the installer's independently pinned nonce.
// It cannot initialize or activate a restored database.
func Open(ctx context.Context, c DatabaseConfig, nonce string) (*Server, error) {
	return openDatabase(ctx, c, nonce, false)
}

// OpenWorker uses a separately provisioned restricted login. It creates no role,
// grant or credential and registers no host, public route or native facility.
func OpenWorker(ctx context.Context, c DatabaseConfig, nonce string) (*Server, error) {
	return openDatabase(ctx, c, nonce, true)
}
func openDatabase(ctx context.Context, c DatabaseConfig, nonce string, worker bool) (*Server, error) {
	if !source.ValidID(nonce, 32) {
		return nil, errors.New("invalid activation configuration")
	}
	cfg, e := databasePoolConfig(c, worker)
	if e != nil {
		return nil, e
	}
	pool, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		return nil, errors.New("database unavailable")
	}
	if e = pool.Ping(ctx); e != nil {
		pool.Close()
		return nil, errors.New("database unavailable")
	}
	s := newServer(pool, nonce)
	s.worker = worker
	return s, nil
}
func (s *Server) Close() { s.pool.Close() }

// TLSConfig verifies current trust both at
// handshake and again per request, including on established TLS connections.
func (s *Server) TLSConfig(certificate tls.Certificate) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, ClientAuth: tls.RequireAnyClientCert, NextProtos: []string{"http/1.1"}, VerifyConnection: func(state tls.ConnectionState) error {
		if !s.admit("") {
			return errors.New("client admission unavailable")
		}
		defer s.release("")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		tx, _, e := s.authenticate(ctx, state.PeerCertificates, "", "")
		if e != nil {
			return errors.New("client identity denied")
		}
		if tx.Commit(ctx) != nil {
			return errors.New("client identity unavailable")
		}
		return nil
	}}
}
