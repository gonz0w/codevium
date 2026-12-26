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

## Multiple private projects

For a **fresh** installation use `sh install.sh --projects` for both installation
and repeat verification. For the separate service probe, run
`sh check.sh /root/codevium-bundle --projects`. Reserve loopback 9444 too. The original single-project
installation has no retained issuer and cannot be upgraded in place. The new
profile starts with controller, agent A and verifier on `local`. Agent B has
no access. New projects are controller-only until granted. The ceiling is
eight projects, each with a 512 MiB quota. The initial project has two active
slots. Newly created projects retain the server default of one.

Use a trusted bootstrap host. Root creates a private 32-byte issuer seed at
`/var/db/codevium-owner.seed` and passes it once to the installer on stdin.
Only the public pin enters service configuration. Keep a protected backup
of the seed and signed epochs. Root and the bootstrap process are trusted
in this alpha. Never give the seed, controller profile, Admin configuration
or other roles' credentials to an agent. The operator needs no database login.

Build the workstation tools with Go 1.27.5 using
`go build -o "$HOME/bin/" ./cmd/codevium-owner ./cmd/codevium-admin ./cmd/codevium-client`.
Use the profile instructions above separately for each role. On the owner's
workstation, in a private directory, securely stage the root seed as `issuer`
and the original signed `state/witness/epoch-1.json` as `epoch-1.json`.
Keep these files mode 0600. Prepare a second controller profile called
`admin.json` pointing at https://127.0.0.1:29514. Use the same controller
certificate and CA as the public API profile. Never copy the server's
`state/admin.json` to the workstation.

### Owner maintenance window

On the host as root run the separate foreground service during changes only.

```sh
su -m codevium -c '/usr/local/bin/codevium-admin --mode serve --config /var/db/codevium/state/admin.json'
```

Forward 29514 to host loopback 9444 in an owner-only SSH tunnel. Serialize
changes. A pending change puts the service into recovery until published and
reconciled. In a private physical working directory on the workstation, select
the last **completed** epoch and a fresh operation directory. Use the target
project ID for both submissions and signing on grant or revoke. Example for
create, with alternatives in comments.

```sh
set -eu
umask 077
epoch=1
prev="$PWD/epoch-$epoch.json"
op="$PWD/change-$epoch"
mkdir "$op"
set --
codevium-owner create --name tools --seed "$PWD/issuer" --previous "$prev" --out "$op/request"
# For a later change, replace the preceding two lines with
# set -- --project "$project"
# codevium-owner grant "$@" --role agent-b --seed "$PWD/issuer" --previous "$prev" --out "$op/request"
# Use revoke instead of grant to remove access.
codevium-admin --mode submit --config "$PWD/admin.json" "$@" --request "$op/request" --out "$op/pending"
codevium-owner sign "$@" --seed "$PWD/issuer" --previous "$prev" \
  --request "$op/request" --pending "$op/pending" --out "$op/publication"
```

The owner returns JSON with `action` and `file`. The request contains
`request_id` and, for creation, `project_id`. Submit within 55 seconds.
The signer checks the previous signature and recomputes the entire proposed
snapshot against the locally retained request. Transfer only the signed
`publication` to the operator. On the host, with that file on stdin, publish
as the service account using a fresh private file.

```sh
su -m codevium -c 'set -eu; umask 077; cd /var/db/codevium/state
    file=$(mktemp "$PWD/publication.XXXXXXXX")
    cat > "$file"
    /usr/local/bin/codevium-admin --mode publish --config "$file"' < publication
```

Back on the workstation in the same shell, replay the original request.

```sh
codevium-admin --mode submit --config "$PWD/admin.json" "$@" --request "$op/request" --out "$op/result"
python3 - "$op" <<'PY'
import base64, json, pathlib, sys
op = pathlib.Path(sys.argv[1])
pending, result, publication = [json.loads((op/k).read_text()) for k in ('pending','result','publication')]
keys = ('operation_id','security_epoch','planned_snapshot_digest')
if result['state'] != 'complete' or any(result[k] != pending[k] for k in keys):
    raise SystemExit('unresolved change')
with open('epoch-%d.json' % result['security_epoch'], 'xb') as f:
    f.write(base64.b64decode(publication['witness'], validate=True))
PY
```

Admin stdout is diagnostic. Use its private result file as JSON. A timeout
requires exact replay to a fresh output path under the same identity, even
after expiry. Resume from the reported pending state with the same files.
Never invent a new ID to resolve uncertainty. Stop the maintenance listener
and close the owner tunnel after completion.

### Workstation commands

Use `codevium-client projects --config "$profile"` to obtain
`current_incarnation` and `page.projects[]`. Pin the incarnation and project
ID. Inspect one visible record with `codevium-client project --project "$project" --config "$profile"`.
Each role uses a distinct private directory with absolute profile paths.
The certificate determines access. The task slot selects the work item.

```sh
set -- --project "$project" --incarnation "$inc" --work "$PWD/work.json"
codevium-client local onboard "$@" --config "$controller" --source "$PWD/source" --paths-a name.go --paths-b go.mod
# Deliver the work JSON privately to the authorized agent. In its own session
# set the same project and incarnation and use its local copy of the work file.
codevium-client local claim "$@" --config "$agent" --agent agent-a
codevium-client local task-status "$@" --config "$agent" --as agent-a --agent agent-a
codevium-client local propose "$@" --config "$agent" --agent agent-a --resume-claim "$claim" \
  --baseline "$PWD/source" --source "$PWD/edited"
codevium-client local task-status "$@" --config "$agent" --as agent-a --agent agent-a --receipt "$publication_request"
```

Onboard a clean snapshot (ordinary files 0644, directories 0755). It returns
`baseline`, `objective`, `task_a` and `task_b`. Claim returns `receipt` for
`claim`. For the publication request use the saved `publish-revision` command's
`request_id` matching that objective and task in the agent profile directory's
`requests/`. Task status reports the verified baseline, task owner, epoch,
version, lease deadline, state, attempts and checkpoint. With a matching
receipt it also reports `publication.revision` from the committed result.
A null publication means no proof was requested. Publication alone does
not finish the task. Use `local status` for objective acceptance.

After an interrupted mutation, inspect `receipt --config "$profile" --project "$project" --request "$id"`
or use `workflow --config "$profile" --project "$project" --command-file "$saved"`
with the exact retained bytes. Check `replayed` and `response.data`. Do not
rerun onboard to retry a single operation. Recovery of the entire multi-step
import remains manual.
