# Supgang agent guide

Read the Agenxy [values](https://github.com/Agenxy/.github/blob/main/VALUES.md) and
[engineering standards](https://github.com/Agenxy/.github/blob/main/ENGINEERING.md) before changing this repository.

## Non-negotiable properties

- GPL-3.0-or-later licensing, with a separate commercial licence from Agenxy (see COMMERCIAL-LICENSING.md).
  Releases up to and including 0.1.0 stay Apache-2.0.
- No telemetry, analytics, account, public discovery service, vendor relay, forced update, or remote kill switch.
- Strict mode must make no unexpected public connection.
- No unauthenticated input may change durable membership, revocation, sequence, generation, or endpoint state.
- No self-claimed address may be shown as independently observed reachability.
- Every input size, allocation, queue, retry loop, task, candidate set, and relay flow is bounded.
- No secret or peer address enters ordinary logs, command arguments, URLs, crash reports, or telemetry.
- Warnings and quality-gate failures are errors. Never weaken a gate to make a build pass.

## Development

The released artifact is one `supgang` binary. Keep protocol and durable-state types independent from the selected QUIC
implementation. Supgang-owned portable code forbids `unsafe`; isolate unavoidable platform bindings behind a small,
reviewed module.

Run the complete local gate with `cargo run --locked --package supgang-quality -- all` once that gate is available. Run
focused tests while iterating, then the complete gate before reporting completion.

A milestone is not complete merely because the build-tree binary passes. Run `make install`, then from outside this
repository verify `command -v supgang`, the installed artifact hash, `supgang --help`, `supgang --json doctor`, and the
milestone's user-facing behavior. When a milestone changes the fleet protocol or runtime, install the same release
artifact on every configured physical acceptance peer and repeat the applicable cross-host checks.

## Merging and releases

- The agent that owns a pull request gates it, takes one independent review pass when the change warrants one, and
  merges it itself once its required checks are green. No pull request waits on the owner's review, and "awaiting
  review" is never a blocker. A held pull request names its concrete blocker in one line.
- `main` takes squash merges only, and its ruleset requires the checks to pass. Never bypass them with administrator
  merges, and never weaken a check to get a merge through.
- Two steps still need the owner's direct word: a public release (the rehearsal-to-public step, meaning the crates.io
  publish and the GitHub release), and any licence change.
- A release is rehearsed first, through a rehearsal channel that serves the exact packaged bytes. It is published from
  the same commit on `main` that was rehearsed, because each packaged crate records the commit it was built from.
