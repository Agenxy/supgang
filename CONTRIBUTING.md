# Contributing to Supgang

Supgang accepts security-sensitive network and filesystem input. A change is complete only when its
failure behavior, resource bounds, documentation, and tests are complete too.

## Contribution licensing

Supgang is licensed under GPL-3.0-or-later, and Agenxy offers a separate commercial licence
(see [COMMERCIAL-LICENSING.md](COMMERCIAL-LICENSING.md)). Before an outside contribution can be
merged, its contributor must sign a contributor licence agreement (CLA) or a copyright assignment
that lets Agenxy distribute the contribution under both GPL-3.0-or-later and commercial terms.
Agenxy will send the agreement on request. Third-party code keeps its own licence and must be
recorded in [NOTICE](NOTICE).

## Before changing code

Read `AGENTS.md`, the architecture decision, and the repository-backed threat model. For protocol,
identity, state, transport, local-control, or release changes, state which invariant and threat are
affected before implementation.

Do not add telemetry, an account, a hosted dependency, a vendor relay, a public bootstrap default,
a remote kill switch, or a proprietary component. A user-owned optional component must remain
replaceable and disabled unless deliberately configured.

## Engineering rules

- Use the pinned Rust toolchain and exact direct dependency versions.
- Keep warnings as errors. Do not suppress a finding without a narrow written security rationale.
- Keep portable Supgang source free of `unsafe` Rust and shell-owned application logic.
- Bound every frame, collection, allocation derived from input, queue, stream, connection set, and
  retry.
- Persist authoritative state before publishing it.
- Reject non-canonical or trailing input and preserve deterministic merge behavior.
- Do not print secrets or peer addresses in ordinary logs, errors, tests, or issue reports.
- Add a regression test for every fixed defect.
- Update the threat model and architecture record when the trust boundary changes.

## Local verification

Run focused tests while iterating, then the complete gate:

```text
cargo test --locked --package supgang-core TEST_NAME
make check
uv run --offline --script tools/cargo_cache.py --profile release -- cargo build --locked --workspace --release
uv run --offline --script tools/cargo_cache.py --profile release -- cargo run --locked --package supgang --release -- --version
```

`make check` selects a shared Cargo output lane keyed to the pinned compiler, host, profile, and
build flags. Compatible worktrees can reuse compiled dependencies. The wrapper uses sccache 0.18.0
when it is already installed, and logs the selected lane. It does not change another project's
toolchain. An explicit `CARGO_TARGET_DIR` overrides the lane selection. The quality gate reuses
passing receipts for identical source, toolchain, and environment inputs for up to 24 hours, and
runs changed packages and their dependents. Set `SUPGANG_QUALITY_CACHE=off` for a fresh full run;
CI and release validation do this. `make cache-sweep` previews idle lanes older than 30 days.
See [cache maintenance](docs/development/cache.md) for the bounded cleanup and optional weekly
schedule template.

Protocol or service changes also need a real multi-process test. Exercise startup order, connection,
state-owner CLI access, interruption, restart, and the relevant failure path. Report the exact
platform and any target not tested.

The [network test lab design](docs/architecture/0002-network-test-lab.md) selects K7-managed
macOS and Linux guests for repeatable network-transition testing. That integration is not yet
an implemented acceptance gate. Keep model, Linux-kernel, macOS-guest, and physical-WAN
evidence separate; neither an isolation flag nor a successful local test proves WAN recovery.

## Dependency changes

Prefer no new dependency. When one is necessary:

1. Verify the current stable version from its primary source.
2. Pin it exactly and disable unused default features.
3. Inspect normal, build, development, macOS, and Linux graphs.
4. Run RustSec and licence checks. The only allowed advisory exception is the existing
   maintenance-only `RUSTSEC-2024-0436`, explained in `docs/security/dependency-exceptions.md`:

   ```text
   cargo install --locked --version 0.22.2 cargo-audit
   cargo install --locked --version 0.20.2 cargo-deny
   cargo audit --deny warnings --ignore RUSTSEC-2024-0436
   cargo deny check advisories licenses sources
   ```

5. Document any duplicate package identity in `docs/security/dependency-exceptions.md`.
6. Explain why the capability cannot be implemented safely with the existing graph.

## Security reports

Follow `SECURITY.md`. Do not place real keys, bundles, addresses, or another person's data in a
public issue or test fixture.
