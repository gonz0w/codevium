#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Run as root from a private, trusted bundle directory on a clean host.
set -eu
umask 077
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin
export PATH
fail() { echo "codevium: $*" >&2; exit 1; }
test "$(id -u)" = 0 && test "$(uname -sm)" = "FreeBSD amd64" || fail "requires root on FreeBSD amd64"
test "$(freebsd-version -u)" = 15.1-RELEASE || fail "expected FreeBSD 15.1-RELEASE"
test "$(/usr/local/bin/postgres --version)" = 'postgres (PostgreSQL) 18.7' || fail "expected PostgreSQL 18.7"
cd "$(dirname "$0")"
bundle=$PWD
base=/var/db/codevium
manifest=/usr/local/etc/codevium.sha256
rc=/usr/local/etc/rc.d/codevium
bins='codevium-install codevium-server codevium-client codevium-admin'
owner=/var/db/codevium-owner.seed
test "$#" -eq 0 || { test "$#" -eq 1 && test "$1" = --projects; } || fail "usage: install.sh [--projects]"
projects=${1:-}
absent() { test ! -e "$1" && test ! -L "$1"; }
secure() {
    test ! -L "$1" && test "$(stat -f '%Su:%Sg:%Lp' "$1")" = "$2" || fail "unsafe $1"
}
as_service() { /usr/bin/su -m codevium -c "$1"; }
inventory() {
    if test -n "$projects"; then sha256 "$owner" || return 1; fi
    # Do not follow service-controlled paths as root.
    # shellcheck disable=SC2016
    as_service 'set -e; cd /var/db/codevium/state
        for f in installation.json server.json postgres.json server.crt server.key postgres.crt postgres.key controller.json controller.key controller.crt agent-a.json agent-a.key agent-a.crt agent-b.json agent-b.key agent-b.crt verifier.json verifier.key verifier.crt '"${projects:+admin.json}"'; do
            test -f "$f" && test ! -L "$f" && test "$(stat -f "%Su:%Lp" "$f")" = codevium:600 || exit 1
            sha256 "$f"
        done
        test "$(cat db/PG_VERSION)" = 18'
}
for file in $bins codevium; do
    test -f "$file" && test ! -L "$file" || fail "missing bundle file $file"
done
if ! absent "$manifest"; then
    test -f "$manifest" || fail "invalid installation record"
    secure "$manifest" root:wheel:600
    secure "$base" codevium:codevium:700
    test "$(id -u codevium)" -gt 0 || fail "invalid service UID"
    test "$(pw usershow codevium | cut -d: -f9,10)" = "$base:/usr/sbin/nologin" || fail "account changed"
    test "$(id -Gn codevium)" = codevium || fail "unexpected group membership"
    secure "$rc" root:wheel:555
    cmp -s codevium "$rc" || fail "service changed"
    for file in $bins; do
        secure "/usr/local/bin/$file" root:wheel:555
        cmp -s "$file" "/usr/local/bin/$file" || fail "binary changed"
    done
    cd /
    # shellcheck disable=SC2016
    as_service 'set -e; for path in /var/db/codevium/state /var/db/codevium/state/db; do
        test -d "$path" && test ! -L "$path" && test "$(stat -f "%Su:%Lp" "$path")" = codevium:700 || exit 1
    done' || fail "unsafe state directory"
    if test -n "$projects"; then secure "$owner" root:wheel:600; else absent "$owner" || fail "use --projects"; fi
    actual=$(inventory) || fail "incomplete state"
    test "$actual" = "$(cat "$manifest")" || fail "identity or configuration changed"
    test "$(sysrc -n codevium_enable)" = YES || fail "service disabled"
    echo "Codevium installation verified, no changes"
    exit 0
fi
for file in "$owner" "$base" "$rc" /var/log/codevium.log /var/run/codevium.pid; do
    absent "$file" || fail "refusing existing $file"
done
for file in $bins; do
    absent "/usr/local/bin/$file" || fail "refusing existing $file"
done
if pw usershow codevium >/dev/null 2>&1 || pw groupshow codevium >/dev/null 2>&1 || sysrc -qn codevium_enable >/dev/null; then
    fail "account, group or rc configuration already exists"
fi
pw groupadd codevium
pw useradd codevium -g codevium -d "$base" -s /usr/sbin/nologin -w no
install -d -o codevium -g codevium -m 700 "$base"
for file in $bins; do
    install -o root -g wheel -m 555 "$file" "/usr/local/bin/$file"
done
cd /
init='/usr/local/bin/codevium-install local --state /var/db/codevium/state --postgres-bin /usr/local/bin --port 9443'
if test -n "$projects"; then
    dd if=/dev/random of="$owner" bs=32 count=1
    secure "$owner" root:wheel:600
    as_service "$init --projects" < "$owner"
else
    as_service "$init"
fi
inventory > "$manifest"
install -o root -g wheel -m 555 "$bundle/codevium" "$rc"
sysrc codevium_enable=YES
service codevium start
