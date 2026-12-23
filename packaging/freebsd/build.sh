#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Run at the repository root. Never package the staging directory itself.
set -eu
test "$#" -eq 1 && test ! -e "$1" && test ! -L "$1" || {
    echo "usage: sh packaging/freebsd/build.sh NEW_ARCHIVE.tar.gz" >&2
    exit 1
}
go=${GO:-go}
test "$("$go" env GOVERSION)" = go1.27.5 || exit 1
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 GOAMD64=v1 "$go" build -trimpath -buildvcs=false \
    -o "$stage/" ./cmd/codevium-install ./cmd/codevium-server ./cmd/codevium-client ./cmd/codevium-admin
cp packaging/freebsd/install.sh packaging/freebsd/codevium "$stage/"
COPYFILE_DISABLE=1 tar --format=ustar -czf "$1" -C "$stage" install.sh codevium codevium-install codevium-server codevium-client codevium-admin
