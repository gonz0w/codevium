// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/gonz0w/codevium/internal/server"
)

func localPOCPlatform(goos, arch string) error {
	if goos != "darwin" || arch != "arm64" {
		return errors.New("local POC requires Darwin/arm64")
	}
	return nil
}
func localPOCGuard(goos, arch, listen string, database server.DatabaseConfig) error {
	if err := localPOCPlatform(goos, arch); err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil || host != "127.0.0.1" || port == "" || database.Host != "127.0.0.1" || database.Database != "codevium_poc" || database.User != "codevium_api" {
		return errors.New("local POC requires literal loopback listener/database codevium_poc/codevium_api")
	}
	return nil
}
func localPOCContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, 300*time.Second)
}
