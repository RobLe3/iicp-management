# IICP Management Foundation

This repository contains implementation-neutral management contracts, a
deterministic Rust evaluator and planner, and project-owned conformance
fixtures for IICP domains. It is Apache-2.0 software and is separate from the
IICP wire protocol and from optional management clients and operator interfaces.

The foundation is an early development surface. It includes a headless
domain-local controller and bounded synthetic and runtime-configuration
adapters. It does not include a remote administration service, service restart
authority or production deployment.

For a bounded five-minute evaluation, packaged-crate rules and the offline
bundle procedure, see the
[`0.11 developer-preview installation guide`](docs/DEVELOPER_PREVIEW_INSTALLATION.md).

## Engineering status

Management was the domain-local control component in the [original PRE-1 integration campaign](https://github.com/RobLe3/iicp-qualification/blob/2741222c39e9b6574ac758287a52e662f47819d5/reports/FINAL-QUALIFICATION-SUMMARY.md). That result applies to the frozen candidate and its assigned configurations. It does not authorize remote administration.
For changes after the frozen campaign, see the [September–November engineering report](https://github.com/RobLe3/iicp-qualification/blob/main/reports/QUALITY-PROGRESS-2026-09-TO-2026-11.md).

[The Unix controller correction](https://github.com/RobLe3/iicp-management/pull/172) preserves exclusive ownership through graceful shutdown and restart. Retaining state across restarts does not, by itself, prove that only one controller owns the endpoint. Separately, [external-evaluator conformance vectors](https://github.com/RobLe3/iicp-management/pull/171) exercise the proposed interface without activating an evaluator or transferring local authorization. These are development-source changes, not deployment evidence or a qualified successor.

## Why this foundation exists

An administrator should be able to describe an operational requirement in
plain terms: keep confidential finance work in the EU, prefer approved local
capacity, permit a trusted federation fallback and record why each decision
was made. The management layer should translate that requirement into typed,
reviewable state without requiring the administrator to configure protocol
internals or bind the application permanently to one model or provider.

The following future workflow concept shows how an SAP CAP application could
be attached to that environment. It follows policy composition and validation,
effective-policy inspection, provider selection and receipt reporting. These
steps are intended to use the same public management contracts as CLI, API and
automation clients, while the domain-local controller retains final authority.

[![Terminal view showing an effective finance policy and its eligible, fallback and denied execution paths](https://raw.githubusercontent.com/RobLe3/iicp-management/f522cfdd5b17ebdb6a9652b7d7842437d6bef57c/media/showcases/iicp-management-sap-cap-future-workflow-poster.jpg)](https://raw.githubusercontent.com/RobLe3/iicp-management/f522cfdd5b17ebdb6a9652b7d7842437d6bef57c/media/showcases/iicp-management-sap-cap-future-workflow.mp4)

*Select the image to open the 2 minute 17 second video. The recording is a
design concept, not a released SAP connector, production deployment or stable
command interface. `IIOS` is a provisional user-experience name for the IICP
Management Environment. SAP is an illustrative integration and no endorsement,
certification or protocol dependency is implied.*

## State model

The contracts keep four states distinct:

- **desired state** is a portable proposal;
- **accepted state** is the generation authorized by the domain-local authority;
- **observed state** is what a target reports or a verifier measures;
- **effective state** is the evidence-backed convergence result.

Plans are deterministic functions of a validated desired-state bundle and an
accepted-state snapshot. Digests use RFC 8785 JSON Canonicalization Scheme
bytes. Approval binds the exact bundle digest, plan digest, audience and
expected generation. Portable artifacts contain secret references rather than
secret values.

## Typed policy evaluator

The `typed-v0` evaluator has no dependency on Cedar, CEL, OPA or another policy
engine. It keeps eligibility separate from ranking, applies explicit deny
precedence and returns stable reason codes. Unknown or stale evidence, adapter
failures and missing apply authority fail closed.

The policy-lifecycle v1 contracts add immutable policy revisions, policy sets,
one-to-many application bindings and generation-bound activation. Stored and
active policy remain separate. Effective policy, simulation and decision
explanation are deterministic projections rather than editable policy state.
CLI, API, automation and optional graphical clients consume the same typed
contracts; command text is not canonical state.

The profile bounds serialized policy and context sizes, rule and syntax-tree
size, expression and named-reference depth, collection size, deterministic
fuel and host execution time. An implementation may advertise lower local
limits but cannot silently raise the profile maximum. Named rules are resolved
with cycle detection before evaluation.

## Test and conformance commands

```bash
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo run --locked --bin iicp-management-conformance
python3 tools/run_management_conformance.py fixtures/management-portable-conformance-v1.json
python3 tools/run_policy_lifecycle_conformance.py fixtures/policy-lifecycle-conformance-v1.json
python3 tools/run_progressive_authority_conformance.py fixtures/progressive-authority-conformance-v1.json
python3 tools/run_adapter_inspection_conformance.py fixtures/adapter-inspection-conformance-v1.json
python3 tools/run_resolution_inspection_conformance.py fixtures/resolution-inspection-conformance-v1.json
python3 tools/run_runtime_observation_conformance.py fixtures/runtime-observation-conformance-v1.json
cargo test --locked --test routing_enforcement
```

Release-readiness runs use an isolated Cargo target with incremental
compilation disabled and retain release assets under `release-artifacts/`, not
inside volatile build output. Set `IICP_KEEP_FAILED_CARGO_TARGET=1` only when a
failed target is needed for diagnosis. Ordinary interactive Cargo commands are
unchanged.

Before committing a GitHub Actions change, run:

```bash
./scripts/check_ci_workflows.sh
```

The check uses a pinned semantic workflow linter. A workflow that produces no
jobs is a failure, not an empty green check set.

The conformance runner accepts an optional fixture path:

```bash
cargo run --locked --bin iicp-management-conformance -- path/to/fixture.json
```

It writes a deterministic JSON report. Exit status `0` means every case passed,
`1` means at least one result differed and `2` means the input or invocation was
invalid. The built-in report is project evidence. It is not independent
interoperability evidence.

See [CONFORMANCE.md](CONFORMANCE.md) for the language-neutral EM-1 fixture pack,
clean-room instructions and result-bundle requirements.

The next foundation layer provides a headless domain-local controller and
capability-scoped adapters. See [LOCAL_AUTHORITY.md](LOCAL_AUTHORITY.md) for its
authority, IPC, persistence and deployment boundaries.

## Read-only operator CLI

The `iicp-management` binary projects the typed contracts into a compact
operator surface. It validates and plans desired state, shows policy inventory
and effective policy, simulates policy changes, explains decisions, verifies
receipts and inspects a local controller database without opening it for
writing. Human-readable output is the default; place `--json` before the
command for deterministic automation output. Exported controller snapshots are
local evidence projections and explicitly carry no mutation authority.

Runtime-health inspection reads only a supplied local snapshot, removes process identifiers and never authorizes lifecycle changes. See [the runtime-observation workflow](docs/RUNTIME_OBSERVATION_WORKFLOW.md).

```bash
cargo run --locked --bin iicp-management -- validate desired-state.json
cargo run --locked --bin iicp-management -- --json plan desired-state.json accepted-state.json
cargo run --locked --bin iicp-management -- show effective-policy workspace.json facts.json binding:example
cargo run --locked --bin iicp-management -- show runtime-health runtime-health.json --target node:local --brief
cargo run --locked --bin iicp-management -- show application application:example policy brief \
  --binding binding:example --workspace workspace.json --facts facts.json
cargo run --locked --bin iicp-management -- show routing urn:iicp:intent:rules:evaluate:v1 \
  --binding binding:example --workspace workspace.json --facts facts.json --brief
cargo run --locked --bin iicp-management -- show routing urn:iicp:intent:finance:invoice-analysis:v1 \
  --binding binding:finance --workspace workspace.json \
  --candidates candidate-evidence.json --brief
cargo run --locked --bin iicp-management -- controller status controller.db
```

The facts-based routing view remains a single counterfactual policy projection.
The candidate-aware form evaluates a bounded inventory snapshot and reports
each candidate as eligible, ineligible or unresolved. Discovery evidence is not
trust, eligibility is not ranking, and the command performs no selection,
dispatch or mutation. Expired evidence remains visible and unresolved rather
than being presented as current eligibility.

## Process-local client enforcement

An active policy can be projected into the Rust client's existing hard routing
boundary through `RoutingEnforcementProjectionV1` and `ManagedIicpClient`.
Management binds the active generation, policy and routing digests and a fresh,
content-free candidate-evidence snapshot. It limits both evidence and projection
validity to five minutes and refuses unresolved evidence or any active constraint
it cannot represent without loss. The wrapper revalidates the generation before
every request, intersects caller policy rather than replacing it, and checks the
client's opaque eligible references before delegating external ranking, retries,
tickets and dispatch to `IicpClient`.

The v1 projection supports region, remote-executor, encryption, policy-manifest,
no-retention and manifest-identity constraints. Contradictory constraints refuse
all routes instead of becoming an unrestricted policy. It is process-local and
contains no prompt, response, credential, endpoint or full node identifier; its
candidate references are one-way, content-free hashes. It is not a protocol
message, Directory record, remote Management service or deployment authority.

See [`examples/finance`](examples/finance/README.md) for a complete disposable
workflow. These commands do not authorize or apply changes. Command text and
formatted output are projections; JSON management artifacts remain canonical.

Adapter hosts can emit `adapter-inspection-v1` evidence containing bounded
capabilities, observation digests, generations and convergence receipts. The
CLI can combine this artifact with the controller's read-only snapshot:

```bash
iicp-management controller status controller.db adapter-inspection.json
iicp-management evidence export controller.db adapter-inspection.json
```

Missing adapter evidence remains `not_reported`. Observation without a receipt
is not called convergence, generation disagreement remains visible, and the
combined projection never carries apply authority.

## Exact local plan submission

`submit-plan` is the first deliberately state-changing operator command. It
sends a pre-signed `iicp.management-plan-submission.v1` artifact to the existing
owner-protected local controller endpoint:

```bash
iicp-management --json submit-plan \
  /run/user/$(id -u)/iicp-management.sock submission.json
```

The CLI does not load or create a signing key. The submission binds the exact
canonical plan digest, desired-state bundle digest, resource identifiers,
audience, administrative domain, action, generation, expiry and nonce. The
controller rechecks those bindings before accepting the next generation.

An accepted receipt always reports `target_effect: not_attempted` and
`convergence: not_evaluated`. Acceptance records controller state only; it does
not invoke an adapter, alter a target, restart a service or prove convergence.
Exit status `0` means accepted, `3` means rejected and `5` means deferred.
Deterministic input or authorization failures are never converted into a
deferred result.

## Apply preview and progressive authority

An apply request remains separate from plan acceptance and target execution.
The `iicp.management-apply-gate.v1` artifact binds one accepted plan and one
capability-scoped operation to progressive-authority evidence and a separately
signed authorization record. The authorization signature covers the exact
plan, operation, policy generation, facts, audience, domain, mode and expiry.

Preview is always non-mutating:

```bash
iicp-management preview-apply apply-request.json
```

Confirmation mode requires the exact operation identifier. There is no implicit
yes flag:

```bash
iicp-management request-apply /run/user/$(id -u)/iicp-management.sock \
  apply-request.json --confirm operation:finance
```

`automatic_within_policy` is the only non-interactive mode and requires the
same signed authorization artifact:

```bash
iicp-management request-apply /run/user/$(id -u)/iicp-management.sock \
  apply-request.json --non-interactive
```

Observation and recommendation evidence cannot request apply. A successful
request records controller authorization and returns the operation and authority
digests, but still reports `target_effect: not_attempted` and
`convergence: not_evaluated`. Adapter execution belongs to a later lifecycle
stage.

## Staged multi-target convergence

The rollout contract coordinates exact local apply gates across an immutable target set. Batch zero is a required canary; later batches advance only from durable per-target receipts. The coordinator grants no target authority, retries are explicit, and partial convergence remains visible even when an operator signs an acceptance record.

See [the staged rollout runbook](docs/STAGED_ROLLOUT_RUNBOOK.md) and [ADR-005](docs/ADR-005-staged-rollout-coordination-is-non-authorizing.md). No production deployment is included.

## Drift detection and bounded reconciliation

Terminal rollouts can import fresh adapter-inspection evidence and compare it with the last verified target receipt. Detection is non-authorizing, missing evidence remains unknown, and only explicitly classified safe metadata or capability/runtime drift can produce a bounded proposal. Execution still requires a fresh exact local apply gate. See [the runbook](docs/DRIFT_AND_RECONCILIATION_RUNBOOK.md) and [ADR-006](docs/ADR-006-drift-detection-default-reconciliation-bounded.md).

## Authority boundary

The contracts do not grant management authority. A future domain-local
controller must authenticate and authorize an exact plan before any adapter can
apply it. IICP membership, discovery, dispatch tickets and provider reputation
do not substitute for management authorization.

Other services may consume these contracts but cannot widen domain-local policy
or become undeclared IICP protocol authority. Product workflows, analytics, IAM
integrations, managed operations and product-specific interfaces remain outside
this repository.

## Direct-controller compatibility profile

The controller exposes a deterministic, non-authorizing profile through its
owner-protected local transport. Clients can validate a profile, calculate the
required compatibility intersection or query the configured controller:

```bash
iicp-management profile verify profile.json
iicp-management profile intersect profile.json requirement.json
iicp-management profile controller /run/user/$(id -u)/iicp-management.sock
```

The profile advertises only configured and compiled behavior. It does not grant
trust or permission to apply a change, and it does not add a Directory field or
network administration endpoint. See
[`docs/MANAGEMENT_PROFILE.md`](docs/MANAGEMENT_PROFILE.md) and
[`ADR-007`](docs/ADR-007-management-profile-is-non-authorizing.md).

## Progressive adoption

Observation, recommendation and execution are separate management claims.
Shadow evaluation must not mutate accepted or target state, and a recommendation
does not carry apply authority. See
[`docs/ADR-002-progressive-operational-authority.md`](docs/ADR-002-progressive-operational-authority.md).
The `progressive-authority-v1` contract records the operating mode, policy
generation and evidence provenance. `may_request_apply` means only that the
projection has the required plan, authorization evidence and satisfied policy
boundary; the domain-local controller still makes the apply decision.

### Administrator trial evidence

The trial harness records content-minimized usability observations around any
management interface. It does not execute the tested workflow or authorize a
change:

```bash
iicp-management trial start definition.json --output session.json
iicp-management trial event session.json event.json
iicp-management trial finish session.json outcome.json --output evidence.json
iicp-management trial verify evidence.json
iicp-management trial summarize evidence-*.json --output summary.json
```

Failed, abandoned and assisted attempts remain in the aggregate. Meeting the
documented numerical coverage threshold is reported as evidence only;
`release_gate_authorized` is always false. See
[`docs/ADMINISTRATOR_TRIAL_WORKFLOW.md`](docs/ADMINISTRATOR_TRIAL_WORKFLOW.md)
and [ADR-010](docs/ADR-010-administrator-trial-evidence-is-non-authorizing.md).

### Authorized local execution

Execution is a second, explicit step. Start the controller with one narrowly
configured target adapter, authorize the exact apply gate, and then submit that
same gate for execution:

```bash
iicp-management-controller serve-executor \
  /run/user/$(id -u)/iicp-management.sock controller.db operator.pub \
  controller:local domain:local runtime-config-v1 runtime:primary runtime.json

iicp-management request-apply /run/user/$(id -u)/iicp-management.sock \
  apply-request.json --confirm operation:finance

iicp-management execute-apply /run/user/$(id -u)/iicp-management.sock \
  apply-request.json --confirm operation:finance
```

The controller persists the exact operation and authority-context digests when
it authorizes the request. Execution resumes only that stored authorization;
it does not consume the nonce or advance controller generation again. Controller
generation and target generation are separate concurrency domains.

Every attempt produces separate controller-authorization, adapter and
independent verification evidence. A timeout, I/O interruption or unknown
adapter outcome is observed before any retry decision and is reported as
`deferred`; this slice never retries an apply automatically. Full crash recovery,
rollback orchestration and fleet deployment remain separate later milestones.

### Truthful recovery

Recovery requires a new signed authorization at the current controller and
target generations. `preview-recovery`, `request-recovery`, and
`execute-recovery` use `iicp.management-local-recovery.v1`; an earlier apply
authorization cannot be reused. Exact reversal is available only when the
selected adapter retained bounded prior-state material and an independent
readback verifies the previous digest.

The contract also names compensation and safing without pretending they are
generic rollback. An adapter that has no explicit implementation returns a
typed failure and a safe next action. Receipts distinguish `reversed`,
`compensated`, `safed`, `partially_recovered`, `deferred`, and `failed`.
Externally visible effects remain part of history even after compensation.

For the disposable restart and recovery rehearsal, see
[`docs/AUTHORIZED_LOCAL_APPLY_RUNBOOK.md`](docs/AUTHORIZED_LOCAL_APPLY_RUNBOOK.md).

## Portable bootstrap and diagnostics

Bootstrap assessment is deliberately non-authorizing. It records fresh
observations, recommendations and decisions that still require an operator;
discovered components remain candidates until their evidence is verified.

```bash
iicp-management bootstrap assess assessment.json
iicp-management --json bootstrap from-runtime-config runtime-config.json \
  --resource-id runtime:local > assessment.json
iicp-management --json bootstrap prepare runtime-config.json \
  --resource-id runtime:local \
  --operator-id operator:local \
  --controller-id controller:local \
  --controller-generation 0 > preparation.json
iicp-management doctor assessment.json controller.db adapter-inspection.json
iicp-management bootstrap proposal assessment.json operator:local controller:local 0
iicp-management bootstrap import desired-state.json
iicp-management bootstrap sandbox
```

### End-to-end local evaluation

The authorized sandbox exercises the full local management path without
contacting a directory, changing a system service, or activating external
state:

```bash
iicp-management bootstrap sandbox --exercise authorized-local
```

It assesses a disposable environment, previews the change, binds an exact
authorization to the plan, applies it through the in-memory synthetic adapter,
verifies the observed result, and records bounded evidence. The result is a
project rehearsal, not representative deployment evidence.

Failure and restart behavior can be inspected deterministically:

```bash
iicp-management bootstrap sandbox --exercise authorized-local \
  --scenario verification-failure
iicp-management bootstrap sandbox --exercise authorized-local \
  --scenario interrupted-resume
```

Use `--json` for the stable machine-readable projection. None of these commands
authorizes a real target, and an uncertain result is never retried
automatically. See
[`docs/LOCAL_MANAGEMENT_EVALUATION.md`](docs/LOCAL_MANAGEMENT_EVALUATION.md) for
the clean-install and evidence guide.

`doctor` reports `PASS`, `WARN`, `FAIL` and `NOT_AVAILABLE` from explicit local
inputs. Import and proposal creation do not activate state. The sandbox uses
disposable synthetic evidence and labels its friction record as a project
rehearsal, not representative administrator evidence.

An existing Rust node can supply a canonical, secret-free configuration without
giving the management process access to its identity file:

```bash
iicp-node config migrate-node --node local > runtime-config.json
iicp-management --json bootstrap from-runtime-config runtime-config.json \
  --resource-id runtime:local > assessment.json
iicp-management doctor assessment.json
iicp-management bootstrap proposal assessment.json \
  operator:local controller:local 0 > desired-state.json
```

Add paired `--runtime-health` and `--runtime-target` options to bind a supplied
runtime snapshot to the same resource. The command does not execute another
program, contact a Directory, read node credentials or activate the generated
proposal. At most one input may use standard input.

`bootstrap prepare` composes the same assessment, doctor projection and
desired-state proposal in one typed, non-authorizing envelope. It records the
source digests and omits a proposal unless the assessment is ready. The output
still requires the existing local authorization and apply workflow; successful
preparation is not activation or target convergence. `iicp-management
--version` reports the exact installed package version for installation checks.

Create a portable support record from the same validated inputs:

```bash
iicp-management diagnostics create assessment.json --controller controller.db --adapter adapter-inspection.json --profile management-profile.json --output diagnostic.json
# Add both runtime flags to emit the backward-compatible v2 extension:
iicp-management diagnostics create assessment.json --runtime-health runtime-health.json --runtime-target node:local --output runtime-diagnostic.json
iicp-management diagnostics show diagnostic.json
iicp-management diagnostics verify diagnostic.json
```

The bundle contains states, counts, stable reason codes and source digests rather
than raw policies, configuration, identifiers or private topology. Missing
optional inputs remain visible. Supplied invalid or stale evidence fails bundle
creation. See [the diagnostic workflow](docs/DIAGNOSTIC_BUNDLE_WORKFLOW.md) and
[ADR-009](docs/ADR-009-diagnostic-bundles-are-minimized-evidence.md).

## Policy templates and impact preview

Reference templates are inputs to the existing policy lifecycle, not a second
policy engine. List or inspect the catalog, then render an explicit request:

```bash
iicp-management template list
iicp-management template show eu-processing
iicp-management template render render-request.json
iicp-management impact preview impact-request.json
```

The initial catalog contains `internal-only`, `eu-processing`,
`maximum-privacy` and `high-availability`. Rendering produces normal policy
revision and application-binding objects with `authorizes_activation=false`.
Impact preview evaluates only supplied candidate facts. Cost, latency, quality
and capacity are reported as `NOT_AVAILABLE` unless the request supplies fresh,
integrity-bound observations. Neither operation changes accepted or target
state.

A copy-and-paste walkthrough and deterministic fixtures are available in
[`docs/POLICY_TEMPLATE_WORKFLOW.md`](docs/POLICY_TEMPLATE_WORKFLOW.md).

## Shell completion

Generate completion for the management CLI without reading policy or controller state:

```bash
iicp-management completion bash
iicp-management completion zsh
iicp-management completion fish
iicp-management completion powershell
```

The generated script delegates only to the static `__complete` endpoint. It does not enumerate managed objects or expose policy data.
