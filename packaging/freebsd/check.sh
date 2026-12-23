#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Non-destructive repeat-install and service checks. Run as root in the guest.
set -eu
test "$#" -ge 1 && test -f "$1/install.sh" || exit 1
cd "$1"
shift
test "$#" -eq 0 || { test "$#" -eq 1 && test "$1" = --projects; } || exit 1
test -f /usr/local/etc/codevium.sha256
before=$(sha256 -q /usr/local/etc/codevium.sha256)
pid=$(cat /var/run/codevium.pid)
sh install.sh "$@"
test "$before" = "$(sha256 -q /usr/local/etc/codevium.sha256)"
test "$pid" = "$(cat /var/run/codevium.pid)"
service codevium status
test "$(sysrc -n codevium_enable)" = YES
test "$(pgrep -x -U codevium codevium-server | wc -l | tr -d ' ')" = 1
sockstat -4 -6 -l | awk '
    $1 != "codevium" { next }
    $6 !~ /^127[.]0[.]0[.]1:/ { bad = 1 }
    $6 == "127.0.0.1:9443" { api++ }
    $2 == "postgres" { db++ }
    END { exit (bad || api != 1 || db != 1) }'
cd /
su -m codevium -c '/usr/local/bin/codevium-client projects --config /var/db/codevium/state/agent-a.json'
