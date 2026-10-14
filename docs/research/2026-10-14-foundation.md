# Foundation research findings

Date: October 14, 2026. Scope: initial repository and decision framing.
Inputs: [source manifest](manifest.md). No product experiment has run.

## Suite findings

FWS separates core, console, and conformance repositories, while maintaining
shared engineering and evidence conventions. Its console is at repository
foundation stage and defines Go/HTML/HTMX/project-owned CSS and the BSD Classic
visual baseline; there are no production console assets to reuse.

Core's current README identifies IAM/STS work and incomplete durable bootstrap
identity components. Its planned cloud deployment path does not establish an
available compute/network/storage API. Codevium's FWS adapter needs an operation
inventory and can use a simulator until the required services exist.

The active CI policy uses a trusted private macOS ARM64 runner, exact-revision
evidence, focused/full quality lanes, and deliberate native checkpoints. Its
security restrictions must be preserved when reusing local CI.

## Research implications

Jujutsu's operation log records repository views and supports undo/recovery of
repository operations. This motivates an experiment with recoverable candidate
views; it does not select Jujutsu as Codevium's storage engine.

Pijul describes changes and their composition as primary objects. This is an
alternative to investigate for source representation. Behavioral compatibility
of a combined program still needs an independent acceptance contract.

OpenTofu's state documentation makes resource bindings explicit. A native
Codevium planner needs durable ownership and provider identities even when its
developer-facing declarations are simpler.

Temporal's execution model and SLSA provenance are useful comparison inputs for
durability and evidence. Their documentation is not evidence that Codevium already
has these guarantees. R05 and R08 own the discriminating experiments.

## Initial conclusion

Adopt the product and suite foundation decisions in ADRs 0001 and 0002. Keep
storage, protocol, planner syntax, scheduler, and multi-host consistency open.
Prioritize source identity, autonomous authority, durable execution, native
infrastructure, and an independent proving fixture before building a console.
