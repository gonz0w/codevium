# Security

Codevium is in research and foundation development. There are no supported
production releases. Use synthetic data and disposable environments for spikes.

Report a suspected vulnerability privately through
[GitHub security reporting](https://github.com/gonz0w/codevium/security/advisories/new).
If private reporting is unavailable, contact @gonz0w through an existing private
channel. Do not put credentials or exploit details in a public issue.

Privileged effects must be enforced by the execution boundary. Agent prose,
source comments, tool output, and imported artifacts cannot grant authority.
Research priorities include runner isolation, capability scoping, revocation,
stale worker fencing, provenance, and ambiguous external effects. See
[the threat model](docs/security/threat-model.md).

Local CI runs trusted private repository candidates on a maintainer machine.
Environment filtering is not an OS sandbox. Do not expose this runner to forks
or untrusted contributors. Expanded runner trust requires isolated execution.
