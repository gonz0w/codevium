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
					defer close(sent)
					defer upstream.Close()
					for {
						frame, err := pgFrame(client)
						if err != nil {
							return
						}
						if frame[0] == 'Q' && bytes.Equal(frame[5:], []byte("commit\x00")) && armed.CompareAndSwap(true, false) {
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
