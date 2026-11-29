# N02 retained host input custody — source implementation contract

Admitted by the authorized Codevium project agent within N02 #60 and the adopted
N01 dedicated FreeBSD/bhyve boundary. This is input enforcement source, not a
host registration, execution profile, privileged helper or new authority store.

`OpenBhyveInputs` reads an already prepared protected root supplied by trusted host
admission, never by candidate source. The root contains fixed `monitor`,
`firmware`, `build.disk` and `test.disk` inputs. Its explicit admitted owner UID
owns every private regular file; special modes and extra hard links are refused.
Open through a retained `os.Root`, no-follow/nonblocking file descriptors and an
exclusive nonblocking advisory root lock. Retain exact descriptor/inode identity.
Monitor must have owner execute permission; no file is executed by this step.

Verify exact profile monitor/firmware/build/test hashes by bounded streaming under
the supplied context. Both phase disks must be different files. The aggregate
logical size of all four pinned inputs must fit the unchanged `DiskBytes` limit.
That is a necessary input floor: logs, artifacts, allocated blocks, retained
images, monitor/guest resources and cleanup still need aggregate host enforcement
inside that same admitted facility budget. No capacity or profile is adopted.

`Files` supplies the existing launch path. `BhyveLaunch` retains that custody
binding; `Run` revalidates it after current authority and immediately before its
existing `Reservation.Start` handoff. Refuse missing/closed/wrong-job pins,
changed root/file inode, unsafe owner/mode/link, altered launch data, input growth
or changed monitor/firmware/current fresh phase-disk bytes. The retired build
disk may contain legitimate guest writes before test; it remains inode-bound
and counted, but is not required to equal its pre-build image hash again.
Both phases must use the same retained object/root; a second valid root cannot
substitute for the original disk identities or expand the per-job input sum.

Closing releases descriptors/lock only. It deletes no file, releases no SQL
allocation and proves no native retirement. Failure preserves existing data and
UNKNOWN/capacity; reopening inputs cannot authorize a replacement effect.

This preflight does not make pathname argv descriptor-bound native execution.
The actual launcher must bind exec/disk/device identity through effect under the
protected-directory invariant, enforce resource/network/descendant limits, use
fresh original DB authority/start intent and obtain attributable retirement.
Advisory locks exclude cooperating custody openers, not a privileged host writer.
Context checks bound streaming work between reads; only native supervision can
establish a hard deadline during blocked disk IO. No callback boolean can stand
in for these controls. The concrete host adapter remains unregistered.

Portable tests use literal nonexecutable temporary data and intercept every
process/network/VM boundary. No real image is inspected/prepared, guest started,
security/network configured or credential created. Actual native/DB equality,
capacity, containment, issuer, activation and publication gates remain held.

The approved fixed-root-supervisor continuation keeps these actual retained
objects in the privileged process. The unprivileged SQL worker obtains the same
original remote HostInputs session, never opens the root-private files, and
cannot supply paths/argv/configuration through IPC. Root independently rebuilds
the fixed launch, binds writable disk reopening to retained inode identity and
passes descriptor-bound monitor/firmware/disk inputs to its fixed child. This
source change does not qualify descriptor behavior or install a supervisor.
