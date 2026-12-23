# FreeBSD amd64 private server alpha

[Scope and acceptance](../../docs/milestones/L-single-server/README.md) ·
[Focused VM results](../../docs/implementation/freebsd-service.md)

Use a disposable FreeBSD 15.1-RELEASE amd64 guest with the PostgreSQL 18.7
client and server packages under `/usr/local`. The installer expects the
base release and refuses other userland versions. Do not downgrade a patched
server to run this experiment. Use a clean machine with trusted system paths,
no existing codevium account or service, and TCP port 9443 free on loopback.
The service owns a private cluster. Leave the system PostgreSQL service alone.

## Build on a development machine

From the repository root with the pinned Go 1.27.5 toolchain, run

```sh
GO="$PWD/.tools/go/bin/go" sh packaging/freebsd/build.sh codevium-freebsd.tar.gz
shasum -a 256 codevium-freebsd.tar.gz
```

Transfer the archive over a trusted channel and compare its SHA-256 with the
builder's result before extraction. This is an unsigned development bundle.
Use only your own trusted build. The host needs neither Go nor a checkout.

## Install as root in the guest

```sh
umask 077
sha256 -q codevium-freebsd.tar.gz
mkdir -m 700 /root/codevium-bundle
tar -xzf codevium-freebsd.tar.gz -C /root/codevium-bundle
sh /root/codevium-bundle/install.sh
service codevium status
sysrc codevium_enable
tail /var/log/codevium.log
```

Run one installer at a time. Repeating the same command verifies the existing
files, account and configuration without reinitializing or starting a stopped
service. If installation fails, preserve the state and logs. Inspect
`/var/db/codevium/state/postgres.log` and system logs as well. For a partial
install, recover a matching offline backup or rebuild the disposable guest.
Do not delete the data directory and retry on a server holding real work.

The root-owned rc.d script starts a FreeBSD daemon supervisor. The API and
its PostgreSQL processes run as the unprivileged `codevium` account. Startup
checks authenticated project discovery. Use `service codevium stop` for a
graceful API and database shutdown and `service codevium start` to resume.
Use `sysrc codevium_enable=NO` to disable automatic startup. Unexpected
process death requires checking database ownership and logs before restart.
The supervisor deliberately avoids automatic crash retries.

## Connect from a workstation

Keep port 9443 private. Have the administrator deliver only the assigned
agent's certificate, key and profile from `/var/db/codevium/state` through a
private channel. Never transfer the whole directory. For agent A, stage
`agent-a.crt`, `agent-a.key` and `agent-a.json` in a new mode-0700 directory
on the workstation, owned by the client user with mode-0600 files. The
original profile contains server-local paths. Build a workstation profile
with its public CA and the local end of an authenticated SSH tunnel.

In one terminal use your normal authorized SSH account and keep the tunnel open.

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:29513:127.0.0.1:9443 user@server
```

In the private directory, with the matching workstation build of
`codevium-client` on PATH, run

```sh
umask 077
python3 -c 'import base64,json; open("ca.pem","xb").write(base64.b64decode(json.load(open("agent-a.json"))["root_ca"],validate=True))'
codevium-client prepare-profile --root-ca "$PWD/ca.pem" \
  --client-certificate "$PWD/agent-a.crt" --client-key "$PWD/agent-a.key" \
  --endpoint https://127.0.0.1:29513 --out "$PWD/client.json"
codevium-client projects --config "$PWD/client.json"
```

Use a separate account/profile for each role. The bundled client is for
FreeBSD amd64. Build the workstation client with `go build ./cmd/codevium-client`
on its own platform. No worker or provider runs as part of this installation.
