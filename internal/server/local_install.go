// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
)

const localDatabase = "codevium_local"

type LocalInstallation struct {
	Project     string            `json:"project"`
	Incarnation string            `json:"incarnation"`
	Profiles    map[string]string `json:"profiles"`
	Server      string            `json:"server"`
}

type localDatabaseProcess struct {
	Bin    string `json:"bin"`
	Schema string `json:"schema"`
}

func localWrite(path string, body []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(body)
	return errors.Join(writeErr, f.Sync(), f.Close())
}

func localWriteJSON(path string, value any) error {
	body, err := source.Canonical(value)
	if err != nil {
		return err
	}
	return localWrite(path, body)
}

func localPort(ctx context.Context) (uint16, error) {
	var config net.ListenConfig
	l, err := config.Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return uint16(l.Addr().(*net.TCPAddr).Port), nil
}

func localPG(ctx context.Context, bin, dir, program string, args ...string) error {
	cmd := exec.CommandContext(ctx, filepath.Join(bin, program), args...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "TZ=UTC"}
	// PostgreSQL writes its bounded-install diagnostics to the private log.
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s failed in %s: %w", program, dir, err)
	}
	return nil
}

func runLocalDatabase(ctx context.Context, state, bin string) (func() error, error) {
	if security.Private(state, true) != nil {
		return nil, errors.New("private local state directory required")
	}
	f, err := os.OpenFile(filepath.Join(state, "postgres.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("local installation is already in use")
	}
	data := filepath.Join(state, "db")
	if err := localPG(ctx, bin, state, "pg_ctl", "-D", data, "-l", filepath.Join(state, "postgres.log"), "-w", "-t", "15", "start"); err != nil {
		f.Close()
		return nil, err
	}
	return func() error {
		stopCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return errors.Join(localPG(stopCtx, bin, state, "pg_ctl", "-D", data, "-w", "-t", "15", "-m", "fast", "stop"), f.Close())
	}, nil
}

// StartLocalDatabase opens the PostgreSQL cluster installed in this private
// local directory. PostgreSQL is stopped when the owning server shuts down.
func StartLocalDatabase(ctx context.Context, state string) (func() error, error) {
	if !filepath.IsAbs(state) || filepath.Clean(state) != state || security.Private(state, true) != nil {
		return nil, errors.New("absolute private local deployment directory required")
	}
	raw, err := security.ReadPrivate(filepath.Join(state, "postgres.json"), 65536)
	var p localDatabaseProcess
	if err != nil || source.DecodeCanonical(raw, &p) != nil || p.Schema != "codevium.local-postgres/v1" || !filepath.IsAbs(p.Bin) {
		return nil, errors.New("local installation has not finished")
	}
	return runLocalDatabase(ctx, state, p.Bin)
}

type localCertificate struct {
	cert *x509.Certificate
	pem  []byte
	key  crypto.Signer
}

func issueLocalCertificate(parent *localCertificate, host, principal string, now time.Time) (localCertificate, error) {
	var result localCertificate
	// PostgreSQL SCRAM channel binding derives its hash from the server
	// certificate signature. Use an ECDSA issuer and keep distinct Ed25519
	// client keys for signing governing evidence.
	var private crypto.Signer
	var err error
	if parent == nil {
		private, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	} else {
		_, private, err = ed25519.GenerateKey(rand.Reader)
	}
	if err != nil {
		return result, err
	}
	number, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return result, err
	}
	cert := &x509.Certificate{
		SerialNumber: number, Subject: pkix.Name{CommonName: "Codevium local " + host},
		NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
	}
	if parent == nil {
		cert.IsCA = true
		cert.KeyUsage |= x509.KeyUsageCertSign
		parent = &localCertificate{cert: cert, key: private}
	} else if principal == "" {
		cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		cert.DNSNames = []string{"localhost", host}
		cert.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	} else {
		cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		cert.URIs = []*url.URL{{Scheme: "urn", Opaque: "codevium:principal:" + principal}}
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, parent.cert, private.Public(), parent.key)
	if err != nil {
		return result, err
	}
	result.cert, err = x509.ParseCertificate(der)
	result.pem = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	result.key = private
	return result, err
}

func saveLocalCertificate(dir, name string, cert localCertificate) (string, string, error) {
	certPath, keyPath := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	pkcs, err := x509.MarshalPKCS8PrivateKey(cert.key)
	if err != nil {
		return "", "", err
	}
	err = errors.Join(localWrite(certPath, cert.pem), localWrite(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs})))
	return certPath, keyPath, err
}

func localRegistry(state, origin string, ca localCertificate, now time.Time, projects bool) (securityRegistry, LocalInstallation, string, error) {
	out := LocalInstallation{Profiles: map[string]string{}}
	reg := securityRegistry{Schema: "codevium.security-registry/v1"}
	rootID := security.Fingerprint(ca.cert.Raw)
	reg.Roots = []registryRoot{{CertificatePEM: string(ca.pem), Fingerprint: rootID, RootEpoch: 1, RootID: rootID}}
	var err error
	out.Project, err = source.NewID()
	if err != nil {
		return reg, out, "", err
	}
	until := now.AddDate(1, 0, 0).Unix()
	projectActions := []string{"checkpoint", "claim", "compose", "content:read", "content:write", "create-objective", "heartbeat", "inspect", "project:discover", "publish-evidence", "publish-revision"}
	if projects {
		projectActions = append(projectActions, "project:authority")
		slices.Sort(projectActions)
	}
	reg.Projects = []registryProject{{AuthorityVersion: 1, ID: out.Project, Name: "local", PolicyEpoch: 1,
		QuotaBytes: 512 << 20, SourceProfile: source.ServerSourceProfile, Charter: charter{Actions: projectActions, Paths: []string{"."}, Budget: 1024, Deadline: until}}}
	var controller string
	for _, role := range []string{"controller", "agent-a", "agent-b", "verifier"} {
		id, err := source.NewID()
		if err != nil {
			return reg, out, "", err
		}
		cert, err := issueLocalCertificate(&ca, role, id, now)
		if err != nil {
			return reg, out, "", err
		}
		certPath, keyPath, err := saveLocalCertificate(state, role, cert)
		if err != nil {
			return reg, out, "", err
		}
		type clientProfile struct {
			ClientCertificate string `json:"client_certificate"`
			ClientKey         string `json:"client_key"`
			Endpoint          string `json:"endpoint"`
			RootCA            []byte `json:"root_ca"`
			Schema            string `json:"schema"`
		}
		out.Profiles[role] = filepath.Join(state, role+".json")
		if err := localWriteJSON(out.Profiles[role], clientProfile{certPath, keyPath, origin, ca.pem, "codevium.client-config/v1"}); err != nil {
			return reg, out, "", err
		}
		p := registryPrincipal{CertificatePEM: string(cert.pem), Class: "agent", CredentialEpoch: 1, Fingerprint: security.Fingerprint(cert.cert.Raw), GlobalActions: []string{}, NotAfter: cert.cert.NotAfter.Unix(), PrincipalID: id}
		actions := localAgentActions()
		switch role {
		case "controller":
			controller, p.Class = id, role
			p.GlobalActions = []string{"server:recover"}
			p.ControllerCharter = &controllerCharter{Deadline: until, DelegableGlobalActions: p.GlobalActions, MaxProjectQuotaBytes: 512 << 20, MaxTotalProjects: 1, ProjectActions: projectActions, Schema: "codevium.controller-charter/v1"}
			if projects {
				p.GlobalActions = []string{"server:projects:create", "server:recover"}
				p.ControllerCharter.DelegableGlobalActions = p.GlobalActions
				p.ControllerCharter.MaxTotalProjects = 8
			}
			actions = projectActions
		case "verifier":
			p.Class = role
			p.EvidencePublicKey = cert.cert.PublicKey.(ed25519.PublicKey)
			actions = localVerifierActions()
		}
		reg.Principals = append(reg.Principals, p)
		if projects && role == "agent-b" {
			continue
		}
		reg.Memberships = append(reg.Memberships, registryMembership{actions, 1, id, out.Project, false})
	}
	slices.SortFunc(reg.Principals, func(a, b registryPrincipal) int { return strings.Compare(a.PrincipalID, b.PrincipalID) })
	slices.SortFunc(reg.Memberships, func(a, b registryMembership) int { return strings.Compare(a.PrincipalID, b.PrincipalID) })
	return reg, out, controller, nil
}

func localWitness(reg securityRegistry, controller string, seed []byte) (FreshInstall, error) {
	issuer, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return FreshInstall{}, err
	}
	if seed != nil {
		if len(seed) != ed25519.SeedSize {
			return FreshInstall{}, errors.New("invalid issuer seed")
		}
		private = ed25519.NewKeyFromSeed(seed)
		issuer = private.Public().(ed25519.PublicKey)
	}
	op, err := source.NewID()
	if err != nil {
		return FreshInstall{}, err
	}
	registry, err := source.Canonical(reg)
	if err != nil {
		return FreshInstall{}, err
	}
	snapshot := securitySnapshot{BodyDigest: source.ID("local-install-registry", registry), ControllerID: controller, Epoch: 1, OperationID: op, Registry: reg}
	payload, err := source.Canonical(snapshot)
	if err != nil {
		return FreshInstall{}, err
	}
	witness, err := source.Canonical(securityEnvelope{"codevium.security-witness/v1", ed25519.Sign(private, payload), snapshot})
	if err != nil {
		return FreshInstall{}, err
	}
	return PrepareFreshInstall(FreshInstall{BodyDigest: snapshot.BodyDigest, IssuerPublicKey: issuer, OperationID: op, SchemaDigest: FreshSchemaDigest(), Witness: witness})
}

func bootstrapLocalRoles(ctx context.Context, socket string, port uint16, bootstrapPassword, apiPassword, installerPassword string) (*pgx.Conn, error) {
	u := url.URL{Scheme: "postgresql", User: url.UserPassword("codevium_local", bootstrapPassword), Path: "/postgres",
		RawQuery: url.Values{"host": {socket}, "port": {strconv.Itoa(int(port))}, "sslmode": {"disable"}, "passfile": {""}}.Encode()}
	conn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		return nil, err
	}
	// Role names are fixed to this new cluster. The password is generated hex.
	ddl := "CREATE ROLE codevium_admin NOLOGIN NOINHERIT; CREATE ROLE codevium_worker NOLOGIN NOINHERIT;" +
		"CREATE ROLE codevium_api LOGIN NOINHERIT PASSWORD '" + apiPassword + "';" +
		"CREATE ROLE codevium_installer LOGIN NOINHERIT PASSWORD '" + installerPassword + "';" +
		"GRANT codevium_admin TO codevium_installer"
	if _, err := conn.Exec(ctx, ddl); err != nil {
		conn.Close(context.Background())
		return nil, err
	}
	for _, q := range []string{"CREATE DATABASE " + localDatabase, "GRANT CREATE ON DATABASE " + localDatabase + " TO codevium_installer"} {
		if _, err := conn.Exec(ctx, q); err != nil {
			conn.Close(context.Background())
			return nil, err
		}
	}
	conn.Close(context.Background())
	u.Path = "/" + localDatabase
	return pgx.Connect(ctx, u.String())
}

// InitializeLocal installs a new loopback-only deployment in an unused private
// directory, using only the specified PostgreSQL distribution.
func InitializeLocal(ctx context.Context, state, postgresBin string, apiPort uint16) (LocalInstallation, error) {
	return initializeLocal(ctx, state, postgresBin, apiPort, nil)
}

// InitializeProjects provisions the separate loopback Admin profile on a new host.
func InitializeProjects(ctx context.Context, state, postgresBin string, seed []byte) (LocalInstallation, error) {
	if len(seed) != ed25519.SeedSize {
		return LocalInstallation{}, errors.New("issuer seed required")
	}
	return initializeLocal(ctx, state, postgresBin, 9443, seed)
}

func initializeLocal(ctx context.Context, state, postgresBin string, apiPort uint16, seed []byte) (out LocalInstallation, err error) {
	state, err = filepath.Abs(state)
	if err != nil || len(filepath.Join(state, "socket")) > 83 || strings.ContainsAny(state, "\r\n'\\") {
		return out, errors.New("short absolute local state path without quotes required")
	}
	if security.Private(filepath.Dir(state), true) != nil {
		return out, errors.New("local state parent must be private and owned by this user")
	}
	bin, err := filepath.EvalSymlinks(postgresBin)
	if err != nil || !filepath.IsAbs(bin) {
		return out, errors.New("absolute PostgreSQL bin directory required")
	}
	for _, key := range os.Environ() {
		name, value, _ := strings.Cut(key, "=")
		if strings.HasPrefix(name, "PG") && value != "" {
			return out, errors.New("ambient PostgreSQL configuration is unsupported")
		}
	}
	if err := os.Mkdir(state, 0700); err != nil {
		return out, fmt.Errorf("create a new local installation: %w", err)
	}
	for _, name := range []string{"socket", "witness"} {
		if err := os.Mkdir(filepath.Join(state, name), 0700); err != nil {
			return out, err
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	ca, err := issueLocalCertificate(nil, "CA", "", now)
	if err != nil {
		return out, err
	}
	databaseTLS, err := issueLocalCertificate(&ca, "postgres", "", now)
	if err != nil {
		return out, err
	}
	pgCert, pgKey, err := saveLocalCertificate(state, "postgres", databaseTLS)
	if err != nil {
		return out, err
	}
	apiTLS, err := issueLocalCertificate(&ca, "server", "", now)
	if err != nil {
		return out, err
	}
	apiCert, apiKey, err := saveLocalCertificate(state, "server", apiTLS)
	if err != nil {
		return out, err
	}
	if apiPort == 0 {
		apiPort, err = localPort(ctx)
		if err != nil {
			return out, err
		}
	}
	port, err := localPort(ctx)
	if err != nil || port == apiPort {
		return out, errors.New("distinct local database/API ports required")
	}
	listen := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(apiPort)))
	reg, out, controller, err := localRegistry(state, "https://"+listen, ca, now, seed != nil)
	if err != nil {
		return out, err
	}
	install, err := localWitness(reg, controller, seed)
	if err != nil {
		return out, err
	}
	password, err := source.NewID()
	if err != nil {
		return out, err
	}
	apiPassword, err := source.NewID()
	if err != nil {
		return out, err
	}
	installerPassword, err := source.NewID()
	if err != nil {
		return out, err
	}
	pwfile := filepath.Join(state, "bootstrap-password")
	if err := localWrite(pwfile, []byte(password+"\n")); err != nil {
		return out, err
	}
	data, socket := filepath.Join(state, "db"), filepath.Join(state, "socket")
	if err := localPG(ctx, bin, state, "initdb", "-D", data, "--username=codevium_local", "--pwfile="+pwfile,
		"--auth-local=scram-sha-256", "--auth-host=scram-sha-256", "--no-locale", "--encoding=UTF8"); err != nil {
		return out, err
	}
	conf := fmt.Sprintf("listen_addresses = '127.0.0.1'\nport = %d\nunix_socket_directories = '%s'\nssl = on\nssl_cert_file = '%s'\nssl_key_file = '%s'\npassword_encryption = 'scram-sha-256'\n",
		port, socket, pgCert, pgKey)
	f, err := os.OpenFile(filepath.Join(data, "postgresql.conf"), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return out, err
	}
	_, writeErr := f.WriteString("\n" + conf)
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return out, err
	}
	hba := "local all codevium_local scram-sha-256\n" +
		"hostssl codevium_local codevium_api,codevium_installer 127.0.0.1/32 scram-sha-256\n"
	if seed != nil {
		hba += "hostssl codevium_local codevium_admin_login 127.0.0.1/32 scram-sha-256\n"
	}
	if err := os.WriteFile(filepath.Join(data, "pg_hba.conf"), []byte(hba), 0600); err != nil {
		return out, err
	}
	stop, err := runLocalDatabase(ctx, state, bin)
	if err != nil {
		return out, err
	}
	defer func() { err = errors.Join(err, stop()) }()
	bootstrap, err := bootstrapLocalRoles(ctx, socket, port, password, apiPassword, installerPassword)
	if err != nil {
		return out, err
	}
	defer bootstrap.Close(context.Background())
	installer := DatabaseConfig{Database: localDatabase, Host: "127.0.0.1", Password: installerPassword, Port: port, RootCA: ca.pem, ServerName: "postgres", User: "codevium_installer"}
	// Retain the exact signed installation identities before the first schema write.
	if err := localWriteJSON(filepath.Join(state, "authority.json"), install); err != nil {
		return out, err
	}
	conn, err := OpenInstaller(ctx, installer)
	if err != nil {
		return out, err
	}
	defer conn.Close(context.Background())
	if _, err := StageFreshInstall(ctx, conn, install); err != nil {
		return out, err
	}
	if _, err := FinishFreshInstall(ctx, conn, filepath.Join(state, "witness"), install); err != nil {
		return out, err
	}
	// The local distribution initializes exactly two agent slots on its new,
	// empty project. Normal production installation still starts at one.
	tag, err := bootstrap.Exec(ctx, "UPDATE codevium.project_queue SET active_limit=2 WHERE project_id=$1 AND ready=0 AND active=0 AND active_limit=1", out.Project)
	if err != nil || tag.RowsAffected() != 1 {
		return out, errors.New("initialize the two local agent slots")
	}
	if seed != nil {
		password, err := source.NewID()
		if err != nil {
			return out, err
		}
		if _, err = bootstrap.Exec(ctx, "CREATE ROLE codevium_admin_login LOGIN NOINHERIT PASSWORD '"+password+"'; GRANT codevium_admin TO codevium_admin_login WITH ADMIN FALSE, INHERIT FALSE, SET TRUE; GRANT CONNECT ON DATABASE codevium_local TO codevium_admin_login"); err != nil {
			return out, err
		}
		adminDB := installer
		adminDB.User, adminDB.Password = "codevium_admin_login", password
		cfg := map[string]any{"activation_nonce": install.ActivationNonce, "admin": AdminConfig{Database: adminDB, IssuerPublicKey: install.IssuerPublicKey, MinimumEpoch: 1, WitnessDirectory: filepath.Join(state, "witness")}, "listen": "127.0.0.1:9444", "schema": "codevium.admin-server/v1", "server_certificate": apiCert, "server_key": apiKey}
		if err = localWriteJSON(filepath.Join(state, "admin.json"), cfg); err != nil {
			return out, err
		}
	}
	installer.User, installer.Password = "codevium_api", apiPassword
	out.Incarnation, out.Server = install.ResourceIncarnation, filepath.Join(state, "server.json")
	type config struct {
		ActivationNonce   string         `json:"activation_nonce"`
		Database          DatabaseConfig `json:"database"`
		Listen            string         `json:"listen"`
		Schema            string         `json:"schema"`
		ServerCertificate string         `json:"server_certificate"`
		ServerKey         string         `json:"server_key"`
	}
	if err := localWriteJSON(out.Server, config{install.ActivationNonce, installer, listen, "codevium.server-config/v1", apiCert, apiKey}); err != nil {
		return out, err
	}
	if err := localWriteJSON(filepath.Join(state, "installation.json"), out); err != nil {
		return out, err
	}
	return out, localWriteJSON(filepath.Join(state, "postgres.json"), localDatabaseProcess{bin, "codevium.local-postgres/v1"})
}

func localAgentActions() []string {
	return []string{"checkpoint", "claim", "content:read", "content:write", "heartbeat", "inspect", "project:discover", "publish-revision"}
}

func localVerifierActions() []string {
	return []string{"content:read", "content:write", "inspect", "project:discover", "publish-evidence"}
}
