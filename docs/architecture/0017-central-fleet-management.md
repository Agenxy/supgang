# ADR 0017: Central management of a sovereign fleet

Status: Proposed. P1 (root operations through the running service, and #85) is implemented;
P2 to P5 are not. Each phase below is independently shippable; none after P1 is scheduled until
the owner accepts this direction.

Date: 2026-12-15

## Context

The owner's request (2026-12-15), verbatim:

> anything that makes our fleet centrally manageable sense now we have more than just a few
> computers but a proper lab and various devices that will continue to scale, so we needs supgang
> and its capabilities to gracefully and elegantly scale the solutions needed from it.

The hive was designed for a handful of the owner's computers. It now holds a laptop, Solis,
MacMarine (the root holder), a Mac mini, the K3 (riscv64), and device guests such as a NanoKVM
(ADR 0008, ADR 0012), with more lab machines coming. Enrolling the Mac mini on 13 Dec showed where
the per-host model stops scaling:

- Enrolment took about ten manual steps across two machines: `join-request`, an out-of-band node
  check, `invite`, `join`, `name set`, `service install`, three `expose` calls, then `publish` and
  `import` of contact files in both directions. `invite`, `publish` and `import` each take
  exclusive state ownership (ADR 0001, "Storage and local control"), so the root holder's
  service had to be stopped for each.
- After all that, the new member still did not connect to the root holder until its service
  restarted (issue #85).
- Exposures, names and service mode are set by hand, per host, over SSH.
- There is no single view of the fleet: which member runs which release, with which exposures and
  roles. ADR 0013 shows only connected peers' self-reported releases.
- Releases are distributed by hand: `scp` of a signed binary, then `service refresh` on each host.
  `supgang update send` exists (secure-updates.md) but needs the root holder to push to each
  receiver, and receipt still needs a local `update apply`.

Work planned in parallel, which this ADR references and does not redesign:

- **ADR 0014, gang names:** an owner-signed map from `NodeId` to a DNS label.
- **ADR 0015, caller-identity preamble:** an opt-in per-exposure preamble naming the calling node.
- **ADR 0016, member relay:** opt-in relaying by a member under signed grants.
- **Snapshot control reads:** the running service answers read-only control requests from an
  immutable snapshot instead of its live state.

## What "centrally manageable" means for a sovereign hive

Central describes the owner's experience, not the topology. The fleet is centrally manageable
when the owner, sitting at **any root-authorized machine**, can:

1. see every member, its release, roles, exposures and drift in one view;
2. state the intended configuration of the whole fleet once, and have each member converge on its
   own part of it;
3. admit a new computer with one command on each side and one out-of-band comparison;
4. roll a signed release across the fleet in staged waves, peer to peer.

These properties hold at the same time:

- **There is no central server.** No member is a controller. The desired state is a signed
  document that every member stores and forwards, like the revocation snapshot. The machine that
  signed it can go offline, and the fleet keeps converging on what it signed.
- **There is no vendor service.** No account, hosted control plane, telemetry, public discovery,
  vendor relay or default Internet source is added. Strict mode makes no new public connection.
- **Each member keeps a local consent boundary.** A signed desired state can ask a member to do
  only what its local owner has allowed. No remote input can widen that allowance.
- **Reading is open to every member, writing is not.** Any member can show the fleet view from
  the documents it holds. Only a root-authorized machine can sign a new desired state or admit a
  computer.

"Root-authorized machine" means, today, the computer holding the file-held hive root (ADR 0001).
Once ADR 0004's threshold root is live, it means any shareholder able to coordinate a signing
session. A narrower **fleet-steward role** that can sign desired state without root power is a
later option (see "Later work"), not part of P1 to P5.

## Decision

Add four pieces, delivered in five phases:

1. **Root operations through the running service.** Every root and state-changing command is
   delegated to the running service over the owner-only control socket, instead of stopping the
   service to take exclusive ownership. Newly known or newly authorized peers enter the dial
   scheduler at once. This fixes #85.
2. **One-command enrolment.** `supgang enroll` on the new machine and `supgang admit` on a
   root-authorized member replace the ten-step flow. The out-of-band confirmation stays; the
   contact exchange becomes automatic.
3. **Fleet view and member reports.** `supgang fleet` and the MCP `fleet` tool show every member
   from device-signed member reports plus local session evidence.
4. **Fleet desired state and staged release rollout.** A root-signed, versioned document states
   each member's intended configuration and pinned release. Each member reconciles toward its own
   entry within its local consent and reports what it observed.

```mermaid
flowchart LR
    O["Owner at a root-authorized machine"] -->|"supgang fleet plan / sign"| R["Root-signed fleet index"]
    R -->|"prioritized anti-entropy, like revocations"| M1["Member"]
    R --> M2["Member"]
    M1 -->|"reconcile own entry within local consent"| L1["Local state"]
    M1 -->|"device-signed member report"| M2
    M2 -->|"pull pinned artifact from a peer"| M1
    M2 --> V["supgang fleet on any member"]
```

## 1. Root operations through the running service

Today `status`, `doctor`, `peers`, `resolve`, `revoke`, `expose`, `tunnel-limits` and
`endpoint add-mapped` and `update send` already reach the running service through bounded
`ControlRequest` variants. `invite`, `publish`, `import`, `name set`, `advertise` and `unadvertise` still require the
service to be stopped.

**Decision.** Each of those commands gets a bounded control request. The CLI validates arguments
and reads owner-only files locally, then sends the canonical bytes over the mode-0600 socket with
the same-UID check. The service performs the same validation again as state owner, appends and
syncs its journals, and returns the result. File outputs, such as a join bundle, are returned in
the bounded response and written by the CLI with owner-only permissions, never overwriting an
existing path. When no service runs, the existing exclusive-lock path is unchanged.

Bounds: one root operation in flight per service; a request at most 16 KiB; a bundle response at
most 32 KiB, within the existing 64 KiB response ceiling. A second concurrent root request is
refused with a stable error code, not queued.

**Issue #85.** A peer that becomes known (contact import, admit) or newly authorized while the
service runs must be dialled within the normal shared retry window. The directory change notifies
the recovery scheduler directly. A never-connected peer starts in a fresh, eligible recovery state;
it cannot inherit a stuck "reconnecting" state from a session that never existed. `connect` to a
never-connected peer reports "not yet connected", not "reconnecting". This is part of P1 because
automatic contact exchange in P2 depends on it.

This piece adds no new authority. The control socket still protects against other local users and
not against malware running as the owner (ADR 0001). Delegation does not make a non-root member
able to invite; it removes the need to stop the root holder's service.

## 2. One-command enrolment

### Commands

On the new machine:

```text
supgang enroll mini --role gateway --service
```

On any root-authorized member, with its service running:

```text
supgang admit
```

`enroll` creates the identity if absent, sets the signed display name, creates the recipient-bound
join request, records the requested roles, and opens a single-use **enrolment listener**. It prints
a code as text and as a QR code. `admit` reads the code from a TTY prompt or from an owner-only file
given with `--code-file`. The code carries a one-time secret and local socket hints, so it is never
accepted as a command argument (AGENTS.md: no secret or peer address in arguments). This is the
one deliberate change from the owner's sketch of `supgang admit <code>`.

### The code

The code is canonical, versioned and checksummed: a 128-bit one-time secret, the new machine's
`NodeId`, and at most four local socket hints. As text it is a base32 string of at most 96
characters with a version prefix and checksum. It expires ten minutes after `enroll` prints it.

### The exchange

1. `admit` dials a socket hint over QUIC with a distinct enrolment ALPN. The new machine presents
   its self-signed transport certificate.
2. Both sides prove knowledge of the secret with a MAC over the TLS exporter, both node identities
   and the code version. The secret has 128 bits of entropy, so no PAKE is needed: there is no
   low-entropy password to guess offline.
3. The new machine sends its join request. `admit` checks that the request's `NodeId` equals the
   code's and that the requested roles are from the closed set.
4. **Out-of-band confirmation stays.** Both screens show six EFF words derived from the hive ID,
   the new `NodeId`, the admitting `NodeId` and the exporter, as in ADR 0004's founding channel.
   The owner compares them and types `yes` on the admitting side. The new machine shows the full
   hive fingerprint, and `enroll --expect-hive` may pin it in advance.
5. The admitting service issues the membership through the delegated root operation of piece 1.
   It returns the bundle, its own signed contact, up to eight fresh signed contacts chosen to
   prefer anchors and the root holder, and the current fleet index and the new member's entry if
   one exists (piece 4).
6. The new machine installs the bundle and contacts, applies its local consent (below) and, with
   `--service`, installs and starts the service. The admitting service imports the new member's
   contact live, which schedules an immediate dial (piece 1). Normal gossip spreads the new
   contact to every other member.

`admit` may propose a fleet entry from the requested roles. That entry takes effect only when the
owner signs a new desired state, which `admit --sign-entry` does in the same step.

### Enrolment listener bounds

- one listener per machine, one session at a time, closed after success, expiry, or three failed
  secret proofs, after which a new code is needed;
- its own admission class with a two-session global cap, never shared with member handshakes;
- before the secret proof, it accepts only the enrolment handshake; after it, only the request,
  confirmation and bundle frames, each with a fixed byte ceiling (request 4 KiB, response 32 KiB);
- nothing received before step 5 changes durable state on either side; an aborted exchange leaves
  only the new machine's identity, which `enroll` reuses;
- it binds only the existing UDP port and the interfaces it already uses. It makes no public
  connection, LAN broadcast or discovery query. A machine on another network needs the owner to
  carry a reachable hint, as with contact files today.

`join-request`, `invite`, `join`, `publish` and `import` remain for offline and air-gapped
enrolment.

### Local consent at enrolment

`enroll` asks the local owner, at the new machine, which desired-state fields the fleet may manage
there and which loopback ports it may expose (piece 4, "Local consent"). Defaults are shown before
anything is written. `--role` records a request, not a grant: roles still need a signed desired
state, and the relay role still needs an ADR 0016 grant.

## 3. Fleet view and member reports

### Member report

Each member signs a small **member report** with its device key about its own observed state.
It is a new gossiped record, separate from the endpoint record, for the reasons ADR 0013 gives
for not changing endpoint records.

`MemberReport/v1` is canonical CBOR under domain `supgang/member-report/v1\0`:

| Field | Meaning |
| --- | --- |
| `hive_id`, `node_id` | Cross-hive and signer binding. |
| `report_seq` | Monotonic per node; latest wins. Equal sequence with different content is equivocation. |
| `issued_at`, `expires_at` | Expiry at most 24 hours after issuance. |
| `release` | Version, source commit, OS and architecture, active artifact SHA-256, update state (`idle`, `staged`, `pending`, `committed`, `reverted-unhealthy`, `reverted-no-peer`, `held-by-owner`). |
| `service_mode` | `device` or `anchor`, as running. |
| `roles_active` | Roles actually in force. |
| `exposures` | At most 16 `(name, port, preamble)` triples, as running. |
| `tunnel_limits` | Effective `per_peer`, `total`, `idle_seconds`. |
| `applied` | Fleet index sequence and digest last reconciled, or null. |
| `items` | At most 48 per-field results: `applied`, `refused-by-consent`, `unsupported`, `pending`, `failed`, each with a stable reason code. |
| `consent` | A summary bitset of which fields this member accepts; never the allowlist itself. |

A report is at most 2 KiB. It never contains an address, secret, request body or log text. It is
re-signed when its content changes, at most once per minute, and otherwise every 15 minutes while
the service runs. Members keep only the latest valid report per current, unrevoked member: at most
256 reports, 512 KiB. Reports ride the same bounded anti-entropy pages as contacts, at lower
priority than revocations and the fleet index.

A report is a **self-claim**. It proves that the member's device key signed it, not that it is
true (secure-updates.md, "Authenticated peer reports"). The fleet view labels it as reported.

### `supgang fleet`

```text
supgang fleet
supgang fleet mini
supgang --json fleet
```

One row per member: name and short fingerprint, roles (desired and active), release (reported
version and commit, and pinned version), exposures, drift, and two time columns kept separate:

- **session**: when this computer last held an authenticated session with that member, or
  `connected` now. This is the only column based on local evidence.
- **reported**: the member's own `issued_at`, labelled as reported.

Drift is computed per field: desired value, reported value, and the item result. Fields the
desired state leaves unmanaged show no drift. A member with no report shows `no report`, never
`offline`. No address appears in the default view, and no self-claimed address is ever shown as
observed reachability.

The existing MCP `fleet` tool gains the same columns as additive, `#[serde(default)]` fields, with
an updated `outputSchema` in `assets/mcp-tools.json` and synchronized transcript fixtures. MCP
stays read-only: no tool signs, plans or applies desired state.

The control response for `fleet` is paged at 32 members per page to stay within the 64 KiB
response ceiling, and is answered from the snapshot-read work, so a 256-member view cannot delay
the service's network work.

## 4. Fleet desired state

### Shape

The desired state is two kinds of object:

- a root-signed **fleet index**, small enough to gossip with priority;
- content-addressed **fleet entries**, one per managed member, bound by digest in the index and
  fetched on demand.

The index signature covers each entry through its digest, so entries need no signature of their
own. A member needs only the index and its own entry to reconcile; the fleet view fetches the rest.

`FleetIndex/v1` is canonical CBOR, signed by the hive root under `supgang/fleet-index/v1\0`, in a
`[1, content, signature]` envelope of at most 24 KiB:

| Field | Meaning |
| --- | --- |
| `hive_id` | Exact hive. |
| `epoch` | Starts at 1. Advances only through a root reset (below). |
| `sequence` | Strictly increasing within an epoch. |
| `predecessor` | SHA-256 of the previous index content, or null at sequence 1. |
| `issued_at` | Signing time. Desired state does not expire; it is intent, and latest wins. |
| `names_ref` | ADR 0014 name-map sequence and digest this index was authored against, or null. |
| `releases` | At most two pinned releases: `release_id`, SemVer version, and per target at most eight `(os-arch, sha256, length)` triples. |
| `rollout` | Null, or at most eight waves, each with `not_before`, minimum soak and success quorum (section 5). |
| `entries` | At most 256 `(node_id, entry_digest)` pairs, strictly ascending by `node_id`. |

`FleetEntry/v1` is canonical CBOR of at most 2 KiB:

| Field | Meaning |
| --- | --- |
| `hive_id`, `node_id` | Exact member. |
| `gang_name` | ADR 0014 DNS label, or null. Must match the label in the referenced name map. |
| `roles` | Sorted subset of `anchor`, `relay`, `gateway`; or null. |
| `service_mode` | `device` or `anchor`, or null. `anchor` requires the `anchor` role. |
| `exposures` | At most 16 `(name, target, preamble)` entries, or null. `target` is `["tcp4-loopback", port]`; `["unix", socket_name]` is reserved until Unix-socket exposure exists. |
| `tunnel_limits` | `(per_peer, total, idle_seconds)` within the existing 1..64, 1..128, 60..86400 ranges, or null. |
| `release` | A `release_id` from the index and a wave number, or null. |
| `guests` | Gateway members only: at most 32 device-guest declarations (key fingerprint, consumer, services). |
| `relay_grant` | ADR 0016 grant ID, or null. |

**Null means unmanaged.** The member leaves that field to its local owner. An owner can manage only
release pins across the fleet, for example, and leave everything else per host.

`device-guest` is not a member role. A device guest never receives the index, entries, reports or
peer lists (ADR 0008). Guests appear only inside their gateway's entry, and the gateway reconciles
them against ADR 0008's issuer policy, which can only narrow.

Unknown versions, fields, roles or target kinds, duplicate or unsorted sets, noncanonical bytes and
oversized objects fail to decode, as for every other Supgang record.

### Authoring

```text
supgang fleet plan ./fleet.toml
supgang fleet sign ./fleet.toml --expect-sequence 41
supgang fleet set mini --expose ssh=22 --expose preview=14331 --role gateway
```

`plan` reads an owner-only file, converts it to canonical objects, and prints the diff against the
latest index this computer holds. `sign` requires `--expect-sequence` to equal that index's
sequence, so a stale author cannot silently overwrite a newer intent. `set` is a shorthand for a
one-member edit through the same plan and sign path. Signing goes through the running service as a
delegated root operation (piece 1).

### Distribution

The latest index rides every bounded anti-entropy page beside the revocation snapshot and is
offered on admission, with priority below revocations. Entries are pulled by digest over a new
typed bidirectional stream, at most eight per request, from any member that holds them. Members
store the latest valid index, the entries it names, and the previous index for diff. A member
stores no entry whose digest no index names.

Every member forwards the index and entries whether or not it is managed. The signer is not a
server: once one other member holds a signed index, the signer can go offline.

### Sequence, forks and resets

- A member accepts an index only if its signature verifies under the current hive root, its
  hive matches, and its `(epoch, sequence)` is greater than the one held. Older or equal sequences
  are ignored; a replay cannot roll a member back.
- A successor whose `predecessor` is not the held index's digest is still accepted if its sequence
  is higher: the author has seen a newer state. This keeps a member that missed versions able to
  catch up.
- Two valid indexes with the same `(epoch, sequence)` and different content are **equivocation**.
  A single file-held root cannot produce this by accident, because signing is serialized by the
  root holder's service, so it indicates a fault. Members keep the last applied entry, stop
  reconciling, retain both as evidence, and report `fleet-equivocation`. A higher sequence from
  the root resolves it.
- The root may start a new `epoch` at sequence 1 to recover from a lost signing state. This is a
  deliberate act; members show the epoch change in `fleet` and `doctor`.
- An entry for a revoked or expired member is ignored, and authors drop it. Revocation never waits
  on the desired state.

### Local consent

Each member keeps an owner-only **fleet consent** document in protected state. It is changed only
by the local CLI (`supgang config fleet ...`) or by `enroll` at the machine. It is never
synchronized, never carried in a bundle, and no signed desired state, peer, tunnel or MCP call can
change it.

| Setting | Meaning | Default |
| --- | --- | --- |
| `managed` | Whether this member reconciles at all. | `off` for existing members; chosen at `enroll` |
| `accept` | Which fields may be managed: `name`, `roles`, `service-mode`, `exposures`, `tunnel-limits`, `guests`. | empty |
| `expose-ports` | At most 16 inclusive loopback TCP port ranges the fleet may expose. | empty |
| `tunnel-ceiling` | Highest `per_peer` and `total` the fleet may set. | current local values |
| `release` | `hold`, `stage`, or `apply`. | `stage` |

A member **refuses**, item by item, and reports the refusal:

- any managed field not in `accept`;
- an exposure whose port is outside `expose-ports`, or a target kind it does not implement;
- a preamble flag when its binary lacks ADR 0015 support (`unsupported`);
- tunnel limits above `tunnel-ceiling`;
- the `relay` role without a valid ADR 0016 grant naming it, or `anchor` service mode without
  `service-mode` consent;
- guests beyond its ADR 0008 issuer policy;
- a release pin lower than its durable version floor (secure-updates.md); downgrade is never
  possible through the desired state;
- any release activation when `release` is `hold` or `stage`.

The reconciler tracks provenance per exposure. It removes or changes only exposures that it
created. An exposure the local owner created with `supgang expose` is never touched by the fleet;
a conflicting desired exposure of the same name is refused with `local-owner-conflict`.

The consent document is protected like other owner state. It defends against a compromised or
mistaken signer of desired state and against every remote party. It does not defend against
malware already running as the local owner, which could change consent directly (ADR 0001).

### Reconciliation

On a newly accepted index, at most once per 30 seconds, the service compares its entry with its
running state and applies each permitted difference through the same internal paths the local CLI
uses: name, roles, exposures and limits through their existing journals; `service_mode` through a
supervised restart; release through section 5.

- Items are independent. One failed item does not block the others. Each item has its own result
  and reason code in the next member report.
- A failed item is retried with exponential backoff from 30 seconds to one hour, at most eight
  times per index sequence, then stays `failed` until a new sequence.
- Exposure changes keep ADR 0003's rule: existing streams under a removed exposure are cancelled
  before the change is acknowledged.
- Reconciliation never blocks revocation, sync, tunnels or local control. A member that cannot
  reconcile keeps serving with its current configuration.
- Turning `managed` off stops reconciliation at once and leaves the current configuration in
  place; nothing is rolled back.

### Composition with ADRs 0014 to 0016

- **ADR 0014.** The name map stays the only authority for gang names. The fleet entry's
  `gang_name` is validated against the map at `names_ref`; a mismatch refuses that item. `fleet
  sign` writes both objects in one operation when a name changes. Names never become
  authorization.
- **ADR 0015.** The `preamble` flag sets the per-exposure preamble only where the binary supports
  it and the exposure is accepted. The preamble's own semantics are unchanged.
- **ADR 0016.** The `relay` role requests relaying; the ADR 0016 signed grant authorizes it, with
  that ADR's bounds. The desired state cannot substitute for, extend or create a grant.
- **Snapshot reads.** `fleet`, `plan` diffs and MCP reads use the snapshot path.

## 5. Signed release rollout

### Pinning

The owner adds a release to the index: version plus, per target, OS and architecture, SHA-256 and
length. Each entry names the `release_id` and its wave. The root's signature over that pin replaces
today's per-receiver five-minute peer-delivery authorization (secure-updates.md) as the statement
"these exact bytes may be carried to these members". It does not replace TUF: every received
bundle is still verified by the receiver's own pinned TUF root, with its thresholds, expiry,
rollback and target-name rules. Hive authority and update authority stay separate.

### Peer fetch

A managed member whose entry pins a release it does not run pulls the bundle from a connected
member that reports holding the exact target digest, over the existing update stream in a new
pull direction. The serving member checks the request against the signed pin; the receiver checks
the streamed bytes against the pinned length and SHA-256, then runs the TUF verifier and stages.
Only peers serve; there is no vendor or Internet source. A **depot** is any member that holds
bundles for other targets: `supgang update stage --keep-for-fleet` retains a verified bundle that
does not match local OS and architecture, so the owner can seed one always-on machine, such as an
anchor, with linux-riscv64, linux-arm64, linux-amd64 and macOS bundles.

Bounds: one inbound fetch per member at a time; two concurrent uploads per member and four on a
depot; at most four retained fleet bundles; the existing 160 MiB bundle and 128 MiB target
ceilings; fetch retries with backoff from one minute to one hour.

### Waves

Each member acts on its own entry's wave without a coordinator:

- Wave 1 may activate once `not_before` has passed.
- Wave `k + 1` may activate only after wave `k`'s minimum soak (at least 10 minutes), and only when
  the member holds fresh reports from at least the wave's quorum of wave `k` members showing
  `committed` for the pinned digest, and none showing `reverted-unhealthy` or `reverted-no-peer`
  for it.
- Any reported revert for the pinned digest halts every later wave fleet-wide. Members that have
  not activated stay staged and report `rollout-halted`. The owner resumes by signing a new index,
  normally with a fixed release.

### Rollback

Rollback is the existing local mechanism. The A/B supervisor's 30-second probation and the
two-minute connected-peer check (secure-updates.md) return a failing candidate to the known-good
payload and record `reverted-unhealthy` or `reverted-no-peer`. That report is what halts later
waves. The desired state cannot request a downgrade, so fleet-wide recovery from a bad release is a
new, higher release.

### Never forced

- A member with `release = hold` neither fetches nor activates and reports `held-by-owner`.
- With `release = stage`, the member fetches, verifies and stages, then waits for a local
  `supgang update apply`. The fleet view shows `staged, awaiting local apply`.
- Only `release = apply`, set locally, lets the reconciler request activation, through the same
  preflight and supervisor path as `update apply`.
- No remote input can change these settings, skip TUF verification, or bypass the version floor.

### Trust in reports

A wave gate trusts self-claimed reports. A compromised member that falsely reports `committed`
can advance the rollout, but every later member still verifies TUF bytes and runs its own
probation. One that falsely reports a revert can halt it. Both effects are bounded, visible in
`fleet`, and change no durable state on other members.

## Scaling targets and bounds

These are design targets for this ADR; each phase proves its part in `simnet` and on physical
acceptance peers.

| Quantity | Bound |
| --- | --- |
| Managed members per fleet index | 256 (matches ADR 0005's 256-entry active sets) |
| Exposures per member | 16 (existing `MAX_EXPOSURES`) |
| Exposures per fleet | 4,096 |
| Device guests per gateway entry | 32 (ADR 0008 shipped default) |
| Fleet index | 24 KiB signed envelope |
| Fleet entry | 2 KiB; all entries at most 512 KiB |
| Member report | 2 KiB; at most 256 retained, 512 KiB |
| Pinned releases per index | 2, each with at most 8 targets |
| Rollout waves | 8 |
| Entries per fetch request | 8 |
| Device-mode neighbors | 8 (unchanged) |
| Anchor-mode neighbors | 64 by default; owner-configurable up to 256 |
| Enrolment listeners | 1 per machine, 2 sessions global, 10-minute code lifetime |
| Root operations in flight | 1 per service |
| Fleet control page | 32 members |

**Gossip and fan-out.** A device holds at most eight neighbors. A 256-member fleet therefore needs
anchors: the target is at least two anchors, each with a 256-neighbor ceiling, so every member is
within two hops of every other. The index travels with priority on every page, so it crosses one
hop per exchange. Target: a new index reaches every connected member within two minutes, and a
changed member report within ten minutes, with two reachable anchors. Contacts and reports page at
eight per exchange as today; a full 256-member exchange takes 32 pages per neighbor round.

**Anchor caps.** Raising the anchor ceiling to 256 requires stating per-session memory: each
session reserves its QUIC windows (2 MiB connection receive window) plus actor state, so 256
sessions need a measured budget, stated in `doctor`, before the ceiling ships. Admission budgets per
source address and `/64` stay as in ADR 0001.

**Journal growth.** The fleet journal keeps the latest index, its entries and the previous index.
It is compacted with the existing owner-only replace, sync and rename procedure when it reaches
twice its live size, and is capped at 2 MiB. Reports are a bounded table, not a journal. Name,
exposure and limit changes driven by the fleet append to their existing journals at the
reconciliation rate limit, so a flapping author cannot grow them faster than one pass per 30
seconds.

## Delivery plan

Each phase is independently shippable and complete on its own. Each ends with the full quality
gate, `make install`, the installed-artifact checks in AGENTS.md, and, where it changes protocol or
runtime, the same artifact on every configured physical acceptance peer.

### P1: Root operations through the running service, and #85

- Control requests for `invite`, `publish`, `import`, `name set`, `advertise`, `unadvertise`.
- Directory changes notify the recovery scheduler; fresh state for never-connected peers.

Acceptance:

- Invite, publish and import on the root holder with its service running; no stop is needed.
- A member imported while both services run is connected within one shared retry window, with no
  restart. A `simnet` regression test reproduces #85's order of events and fails before the fix.
- `connect` to a never-connected peer reports "not yet connected".
- A second concurrent root request is refused with a stable code; the stopped-service path is
  unchanged; a different-UID caller is refused.
- Physical: repeat the Mac mini enrolment order of #85 between MacMarine and a new member.

### P2: One-command enrolment

- `enroll`, `admit`, the enrolment listener and code, six-word confirmation, automatic contact
  exchange and seed contacts, local consent at enrolment.

Acceptance:

- Physical: enrol a fresh Linux machine (the next lab box or a re-enrolled K3) with `enroll` and
  `admit` and one word comparison; it connects to the root holder and at least one other member
  without restart or contact files.
- Refusal tests: wrong secret, expired code, reused code, three failed proofs, mismatched `NodeId`,
  mismatched words, unknown role, oversized frames, a flood at the enrolment admission cap leaving
  member handshakes unaffected.
- The code never appears in argv, logs, crash output or `ps`; it is accepted only from a TTY or an
  owner-only file.
- Strict mode: packet capture shows no public connection during enrolment.
- Nothing durable changes on either side before confirmation.

### P3: Fleet view and member reports

- `MemberReport/v1`, its gossip and bounded table; `supgang fleet`; additive MCP `fleet` fields.

Acceptance:

- Codec vectors and negative tests: cross-hive, wrong signer, equal-sequence equivocation,
  expired, oversized, unknown field, revoked member.
- A 256-member `simnet` with two anchors converges on every member's report within the target.
- MCP schema and transcript fixtures updated; no address in any `fleet` output or report.
- Older peers ignore the new record without closing sessions.
- Physical: `supgang fleet` on the laptop shows every acceptance peer's release and exposures.

### P4: Fleet desired state and reconciliation

- `FleetIndex/v1`, `FleetEntry/v1`, distribution, `fleet plan`, `fleet sign`, `fleet set`, local
  consent, reconciliation of names, roles, service mode, exposures, tunnel limits and guests;
  drift in `fleet`.

Acceptance:

- Codec vectors and adversarial tests: cross-hive index, non-root signer, replayed and lower
  sequence, equal-sequence equivocation, oversized index or entry, entry digest mismatch, unknown
  role or target, entry for a revoked member, `names_ref` mismatch.
- Consent tests: every refusal listed under "Local consent" refuses that item only and reports it;
  `managed = off` applies nothing; a fleet exposure never removes a locally created one; no remote
  path can change consent.
- Partial failure: one failing item leaves the rest applied and is retried within its bound.
- A 256-member `simnet` reaches the index propagation target and 4,096 exposures fit within the
  stated sizes.
- Physical: one signed index changes an exposure on Solis and the mini and a name on the K3, and
  `fleet` shows no drift afterwards.

### P5: Signed release rollout

- Release pins and waves in the index, peer pull fetch, `--keep-for-fleet` depots, wave gates,
  halt on revert, `hold`/`stage`/`apply` consent.

Acceptance:

- A two-wave rollout across the laptop, Solis, the mini and the K3 (riscv64) from a depot, with no
  `scp` and no Internet source.
- A deliberately unhealthy candidate in wave 1 reverts locally and wave 2 never activates.
- `hold` refuses fetch; `stage` stages and waits for a local apply; a lower pinned version is
  refused by the version floor.
- Fetched bytes with a wrong digest or a TUF failure are rejected before staging.
- Strict mode: no public connection during the rollout.

## Non-goals

- A central controller, server, broker or always-on management node. The anchor stays a meeting
  point, not a controller.
- Any vendor service, account, telemetry, metrics history, public discovery, LAN broadcast or
  default Internet update source.
- Remote shell, arbitrary command execution, or managing software other than Supgang itself.
- Forced updates, remote kill switches, remote uninstall, or downgrades through the desired state.
- Remote change of a member's local consent, exposure allowlist, TUF root, hive pin, or service
  installation scope.
- Admission without the out-of-band word comparison, or by a member that is not
  root-authorized.
- Promoting a device guest to a member, or giving guests fleet documents, reports or peer lists.
- Replacing ADR 0014's name map, ADR 0015's preamble, ADR 0016's grants, or ADR 0005's
  owner-action authority.
- Federation of several hives, or management of more than 256 members in one index.
- Exposures of non-loopback targets or arbitrary sockets.

## Later work

- **Fleet-steward role.** A typed root operation, in the ADR 0005 and ADR 0007 family, granting
  one to three device-held keys the power to sign fleet indexes and nothing else. It would let the
  owner manage from machines that hold no root share. It needs ADR 0004's threshold root or ADR
  0005's status lease first, so that revoking a steward has a bounded effect, and it must define
  how a steward fork is resolved by the root.
- **Owner presence for rollouts.** Binding release pins to an ADR 0005 carried-device assertion,
  once that authority is available.
- **Unix-socket exposures** behind their own local allowlist of exact socket names.

## Consequences

Positive:

- Enrolment drops from about ten steps on two machines to two commands and one comparison, with no
  service stops.
- The owner states fleet intent once and sees drift, release and exposures for every member from
  any member.
- Releases reach Linux, RISC-V and macOS members peer to peer in waves, with local rollback and a
  fleet-wide halt.
- Every member keeps a local boundary that no signer can cross, and the fleet keeps working with
  the signer offline.

Costs:

- Two new gossiped object types and one new pre-membership listener, which is reachable before
  authentication and needs the same fuzzing and bounded-input coverage as the member handshake.
- Member reports and wave gates rest on self-claims; a compromised member can mislead the view and
  advance or halt a rollout within the stated bounds.
- A 256-member fleet depends on anchors, and the anchor ceiling increase needs a measured memory
  budget before it ships.
- Today only the root holder can sign desired state or admit, so the root holder's availability
  still bounds how quickly intent can change, though not whether the fleet keeps converging.
