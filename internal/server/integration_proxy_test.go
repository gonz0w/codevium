// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A private lab TLS bridge preserves verified TLS on both database legs. It
// withholds a backend-confirmed COMMIT, rather than guessing from client timing.
// It is never linked into the product binary or exposed as a fault-injection API.
func commitBridge(t *testing.T, ctx context.Context, database DatabaseConfig, certPEM, keyPEM []byte) (uint16, *atomic.Bool, <-chan struct{}) {
	return commitBridgeTarget(t, ctx, database, certPEM, keyPEM, "")
}

// A selected SQL marker prevents Admin TLS authentication COMMITs from consuming
// a fault intended for the later security-activation transaction. Empty marker
// preserves every existing publication/installation bridge assertion.
func commitBridgeTarget(t *testing.T, ctx context.Context, database DatabaseConfig, certPEM, keyPEM []byte, marker string) (uint16, *atomic.Bool, <-chan struct{}) {
	t.Helper()
	pair, e := tls.X509KeyPair(certPEM, keyPEM)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(database.RootCA)
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	var armed atomic.Bool
	observed := make(chan struct{}, 1)
	var mu sync.Mutex
	connections := map[net.Conn]bool{}
	track := func(c net.Conn) { mu.Lock(); defer mu.Unlock(); connections[c] = true }
	var workers sync.WaitGroup
	workers.Add(1)
	go func() {
		defer workers.Done()
		for {
			incoming, err := listener.Accept()
			if err != nil {
				return
			}
			track(incoming)
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer incoming.Close()
				_ = incoming.SetDeadline(time.Now().Add(120 * time.Second))
				var ssl [8]byte
				if _, err := io.ReadFull(incoming, ssl[:]); err != nil || binary.BigEndian.Uint32(ssl[:4]) != 8 || binary.BigEndian.Uint32(ssl[4:]) != 80877103 {
					return
				}
				if _, err := incoming.Write([]byte("S")); err != nil {
					return
				}
				client := tls.Server(incoming, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13})
				if client.HandshakeContext(ctx) != nil {
					return
				}
				upstream, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(database.Host, strconv.Itoa(int(database.Port))))
				if err != nil {
					return
				}
				track(upstream)
				defer upstream.Close()
				_ = upstream.SetDeadline(time.Now().Add(120 * time.Second))
				if _, err = upstream.Write(ssl[:]); err != nil {
					return
				}
				var reply [1]byte
				if _, err = io.ReadFull(upstream, reply[:]); err != nil || reply[0] != 'S' {
					return
				}
				backend := tls.Client(upstream, &tls.Config{RootCAs: roots, ServerName: database.ServerName, MinVersion: tls.VersionTLS13})
				if backend.HandshakeContext(ctx) != nil {
					return
				}
				// Initial StartupMessage has no type octet. Afterwards all frames do.
				var size [4]byte
				if _, err = io.ReadFull(client, size[:]); err != nil {
					return
				}
				n := binary.BigEndian.Uint32(size[:])
				if n < 8 || n > 16384 {
					return
				}
				startup := make([]byte, n)
				copy(startup, size[:])
				if _, err = io.ReadFull(client, startup[4:]); err != nil {
					return
				}
				if _, err = backend.Write(startup); err != nil {
					return
				}
				var drop atomic.Bool
				sent := make(chan struct{})
				go func() {
					target := contractCommitTarget{}
					defer close(sent)
					defer upstream.Close()
					for {
						frame, err := pgFrame(client)
						if err != nil {
							return
						}
						if contractCommitFault(frame, marker, &target, &armed) {
							drop.Store(true)
						}
						if _, err = backend.Write(frame); err != nil {
							return
						}
					}
				}()
				committed := false
				for {
					frame, err := pgFrame(backend)
					if err != nil {
						break
					}
					if drop.Load() && frame[0] == 'C' && bytes.Equal(frame[5:], []byte("COMMIT\x00")) {
						committed = true
						continue
					}
					if committed && frame[0] == 'Z' {
						observed <- struct{}{}
						break // EOF without CommandComplete/ReadyForQuery: actual lost acknowledgment.
					}
					if _, err = client.Write(frame); err != nil {
						break
					}
				}
				_ = incoming.Close()
				_ = upstream.Close()
				<-sent
			}()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		for c := range connections {
			_ = c.Close()
		}
		mu.Unlock()
		workers.Wait()
	})
	return uint16(listener.Addr().(*net.TCPAddr).Port), &armed, observed
}
func pgFrame(reader io.Reader) ([]byte, error) {
	var header [5]byte
	if _, e := io.ReadFull(reader, header[:]); e != nil {
		return nil, e
	}
	n := binary.BigEndian.Uint32(header[1:])
	if n < 4 || n > 34<<20 {
		return nil, io.ErrUnexpectedEOF
	}
	frame := make([]byte, int(n)+1)
	copy(frame, header[:])
	_, e := io.ReadFull(reader, frame[5:])
	return frame, e
}

// Connection-local identity for the fixture's explicit transactions. Named
// prepared statements survive COMMIT/ROLLBACK; bound portals do not. This only
// selects a fault: the existing backend COMMIT response remains its proof.
type contractCommitTarget struct {
	seen       bool
	statements map[string]bool
	portals    map[string]string
}

// Pure frontend selection; no SQL values, credentials or prepared query bodies
// are retained. Parse identifies a statement, Bind identifies its portal, and
// Execute establishes that the marker was used, including pgx cached Bind reuse.
func contractCommitFault(frame []byte, marker string, target *contractCommitTarget, armed *atomic.Bool) bool {
	if len(frame) < 5 || uint64(binary.BigEndian.Uint32(frame[1:5])) != uint64(len(frame)-1) {
		return false
	}
	body := frame[5:]
	switch frame[0] {
	case 'P':
		name, rest, ok := bytes.Cut(body, []byte{0})
		if !ok {
			return false
		}
		sql, types, ok := bytes.Cut(rest, []byte{0})
		if !ok || len(types) < 2 || len(types) != 2+4*int(binary.BigEndian.Uint16(types[:2])) {
			return false
		}
		key := string(name)
		if marker != "" && bytes.Contains(sql, []byte(marker)) {
			if target.statements == nil {
				target.statements = map[string]bool{}
			}
			target.statements[key] = true
		} else {
			delete(target.statements, key)
		}
	case 'B':
		portal, rest, ok := bytes.Cut(body, []byte{0})
		if !ok {
			return false
		}
		statement, tail, ok := bytes.Cut(rest, []byte{0})
		if !ok || len(tail) < 6 {
			return false
		}
		if target.statements[string(statement)] {
			if target.portals == nil {
				target.portals = map[string]string{}
			}
			target.portals[string(portal)] = string(statement)
		} else {
			delete(target.portals, string(portal))
		}
	case 'E':
		portal, tail, ok := bytes.Cut(body, []byte{0})
		if !ok || len(tail) != 4 {
			return false
		}
		if _, ok := target.portals[string(portal)]; ok {
			target.seen = true
		}
	case 'C':
		if len(body) < 2 {
			return false
		}
		name, tail, ok := bytes.Cut(body[1:], []byte{0})
		if !ok || len(tail) != 0 {
			return false
		}
		if body[0] == 'S' {
			delete(target.statements, string(name))
			for portal, statement := range target.portals {
				if statement == string(name) {
					delete(target.portals, portal)
				}
			}
		} else if body[0] == 'P' {
			delete(target.portals, string(name))
		}
	case 'Q':
		sql, tail, ok := bytes.Cut(body, []byte{0})
		if !ok || len(tail) != 0 {
			return false
		}
		// A simple Query destroys the unnamed statement and unnamed portal, while
		// preserving named prepared statements for later transactions on this socket.
		delete(target.statements, "")
		delete(target.portals, "")
		if marker != "" && bytes.Contains(sql, []byte(marker)) {
			target.seen = true
		}
		if bytes.EqualFold(sql, []byte("rollback")) {
			target.seen = false
			clear(target.portals)
		}
		if bytes.EqualFold(sql, []byte("commit")) {
			selected := marker == "" || target.seen
			target.seen = false
			clear(target.portals)
			return selected && armed.CompareAndSwap(true, false)
		}
	}
	return false
}
