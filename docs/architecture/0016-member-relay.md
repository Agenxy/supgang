# ADR 0016: Member relay

Status: Proposed. Part 1 (the signed relay grant, its CLI and its sync) is implemented on
`feat/member-relay`. Part 2 (the relay data path, selection, path labelling and the owner's local
opt-out) is implemented on `feat/member-relay-path`. Physical acceptance is pending.

Date: 2026-12-15

## Context

The owner, 25 Nov 2026: "supgang should be able to relay traffic if configured for such". This
pulls ADR 0001's M3 "user-owned constrained control relay" forward and widens it from control
frames to service traffic.

The lab has several members: a travelling laptop, two lab Macs (`pro`, `mini`), a heavily loaded
compute Mac (Solis), and a RISC-V Linux box (K3). From outside the lab LAN the laptop reached Solis,
the only member with a WAN forward, but could not reach `pro` on the same LAN. Direct, mapped,
introduced and synchronized attempts all need a UDP path to the target; a member with no public UDP
path is unreachable from outside its LAN even while a lab member it can reach is online.

Owner constraints, 25 Nov 2026:

- Solis is never the relay or the lab gateway. It is often overloaded.
- The relay role is never the default for the busiest compute member.
- A load or byte-rate guard makes a busy relay shed relayed flows before its own work suffers.

## Decision

A member may relay traffic between two other members only while it holds a current
root-signed **relay grant**. A relayed path is the last resort after every direct path method has
failed. The relay splices two authenticated QUIC streams and never sees plaintext: the two end
members run an ordinary, complete Supgang session (pinned TLS 1.3 plus the device-signed
channel-bound session proof) end to end through the splice. Output always says a path is relayed
and names the relay.

What this does not add: no public relay, no relay for non-members, no automatic choice of relay
by the software, no TURN-style allocation, no relay of anything but member-to-member Supgang
sessions, no change to strict mode's connection set.

## 1. The relay grant

### Record

A relay grant list is a root-signed, monotonic snapshot, built like the revocation snapshot
(`revocation.rs`) and implemented in `relay_grant.rs`:

```text
RelayGrantList = [
  version: u16 = 1,
  hive_id: bstr(32),
  serial: u64,              ; 0 only for the implicit empty list
  issued_at: u64,           ; UNIX seconds, never decreases across serials
  grants: [* RelayGrant],   ; strictly sorted by node_id, at most 16
]
RelayGrant = [
  node_id: bstr(32),        ; the member allowed to relay
  not_after: u64,           ; grant lapses after this time
  max_flows: u16,           ; 1..=32 concurrent relayed flows at this relay
  max_bytes_per_second: u64 ; 64 KiB/s ..= 125 MB/s, both directions summed
]
SignedRelayGrants = [ version: u16 = 1, payload: bstr(canonical RelayGrantList), signature: bstr(64) ]
```

The signature is Ed25519 by the hive root over the canonical payload under the domain
`supgang/relay-grants/v1\0`. Encoding is canonical definite-length CBOR; decoders re-encode and
reject any difference, trailing bytes, unknown versions, unsorted or duplicate nodes, more than 16
grants, a grant that outlives `issued_at` by more than 366 days, a zero serial with grants, or a
signed form above 2 KiB.

There is no implicit grant. A member with no grant entry relays nothing, so the relay role is never
the default for any member, the busiest compute member included. The grant names an exact node; the
CLI has no "pick a relay" mode.

### Semantics

- **Newer replaces older.** A higher serial replaces the whole list, so revoking is issuing a list
  without that node. Unlike revocation, a grant can be removed.
- **Equivocation is refused.** The same serial with different bytes is an error, logged as a root
  equivocation and never applied.
- **Rollback is refused.** A lower serial, or a higher serial whose `issued_at` is earlier than the
  held list's, is ignored.
- **A grant is current** only when all hold: the list verifies against this hive's root; the entry
  exists; `now <= not_after`; the node holds an unexpired membership; and the node is not in the
  current root revocation snapshot. Device revocation therefore ends a grant without a new grant
  list.
- Only the root holder can issue. A member cannot grant itself, and a relay cannot widen its own
  limits: the limits travel inside the signed entry.

### Storage

The held list is one canonical signed file, `relay-grants.cbor`, in the protected state directory,
replaced atomically through the same bounded owner-only artifact writer the tunnel policy uses. It
is not an authoritative journal event: an older binary replaying the journal must still open state
after a downgrade, and the grant needs no ordering against membership serials. An absent file is the
empty list at serial 0. The file is authenticated by the root signature, not by its location; a
tampered file fails verification and the service starts with the empty list and says so.

### CLI

```text
supgang relay grant PEER [--days 1..366 (30)] [--max-flows 1..32 (8)] [--max-mbit 1..1000 (20)]
supgang relay revoke PEER
supgang relay status
```

`grant` and `revoke` need the hive root (the same holder as `supgang revoke`). With the service
running they go through the owner socket so the running service owns the file and announces the new
serial at once; without it they take the state lock and write the file. Re-granting an existing node
replaces its entry. `status` lists the serial, each grant's node, signed name, expiry, limits and
whether it is current now, and works on any member, root or not. All three take `--json`
(`supgang.relay-status/v1`, `supgang.relay-grant/v1`).

### Sync

Grant lists spread over authenticated sessions without breaking older runtimes:

1. **Announce.** Each session sends a datagram on admission, whenever the held serial changes, and
   every 60 s: canonical CBOR `[version: u8 = 1, kind: u8 = 4, serial: u64, digest: bstr(32)]`,
   at most 64 bytes, where `digest` is SHA-256 of the signed bytes. Kind 4 is distinct from
   rendezvous request (1), offer (2) and release identity (3). Older runtimes discard unknown
   datagrams without closing the session (the property ADR 0013 relies on).
2. **Pull.** A member that receives an announcement with a higher serial than it holds opens typed
   stream kind 6 (`RelayGrants`) to the announcer. It
   only ever opens kind 6 toward a peer that announced, so it never sends an unknown stream kind to
   an older runtime (which would close the session). Request: `[version: u8 = 1, have_serial: u64]`.
   Reply: `[version: u8 = 1, signed: bstr / null]`, null when the announcer holds nothing newer.
   Both frames are length-prefixed (u32 big-endian) and bounded at 4 KiB; the exchange has a 5 s
   deadline. At most one pull per session per 10 s.
3. **Merge.** The puller verifies the signature and the merge rules above, persists, and its own
   sessions then announce the new serial, so a grant made on the root holder reaches members that
   never connect to it directly. Every received list stays untrusted until verified against the
   locally pinned root.

## 2. The relay data path (part 2)

### Roles

- **A**, the requester, holds a live authenticated session to relay **R**.
- **R** holds a current grant and a live authenticated session to target **T**.
- **T** is the member A wants.

### Wire protocol

A new typed bidirectional stream kind 7 (`Relay`) carries both legs. A opens it on its A-R session
only after seeing R announce relay-grant support (any kind-4 datagram), for the same compatibility
reason as kind 6. R opens it on its R-T session only when T has announced too.

```text
open (A -> R)      = [version: u16 = 1][msg: u8 = 1][target: 32 bytes][flow_id: 16 bytes]
incoming (R -> T)  = [version: u16 = 1][msg: u8 = 2][source: 32 bytes][flow_id: 16 bytes]
reply              = [version: u16 = 1][status: u8][detail: u8]
```

All three are fixed-size (51, 51 and 4 bytes) and must arrive within 5 s. `flow_id` is random,
chosen by A, used only for correlation in counters; it is never a capability. After an `accepted`
reply on both legs, each stream carries only inner-session bytes.

Status codes, also exposed as local-control error codes:

| status | name | meaning | retry |
| --- | --- | --- | --- |
| 0 | `accepted` | splice established | |
| 1 | `relay_not_granted` | R holds no current grant | final until a grant arrives |
| 2 | `target_not_connected` | R has no live session to T | retry later |
| 3 | `relay_at_capacity` | relayed-flow budget full | retry later |
| 4 | `relay_shedding` | byte-rate or load guard tripped | retry later |
| 5 | `not_member` | A or T is not a current, unrevoked member | final |
| 6 | `unsupported_version` | unknown preface version | final |
| 7 | `target_refused` | T refused; `detail` carries T's status | per detail |
| 8 | `invalid_target` | T is A or R | final |
| 9 | `relay_idle` | an accepted flow carried no bytes for 120 s (reset code only) | retry later |
| 10 | `relay_disabled_locally` | R's owner turned relay serving off, grant or not | final until the owner turns it on |

A refusal is always an explicit reply followed by a clean finish. A flow ended by the relay after it
was accepted is ended with a QUIC stream reset whose application code is the status (`3`, `4`, or
`9 = idle`), never a bare FIN, so the end members can tell shedding from a closed session.

### What each party checks

R, before opening the second leg: its owner has not turned relay serving off
(`supgang config set --relay-serving off`, a local setting no remote input can change, checked
again every 5 s for running flows, which end with code 10); its own grant is current; A's session is authorized now and A is
not revoked; T is not A or R; R has a live, authorized session to T; the flow budget and the
byte-rate guard have room. T, before accepting: R holds a current grant in T's own held list (an
ungranted member cannot push relayed flows at T); A has a current membership in T's directory and is
not revoked; T's relayed-inbound budget (4 flows) has room.

### The inner session

The spliced byte stream carries QUIC packets, each framed `[length: u16][packet]`, at most 1452
bytes per packet. Each end runs a second Quinn endpoint over a virtual socket (Quinn's
`AsyncUdpSocket`, as `simnet` already does). The virtual socket gives each relayed flow a synthetic
address in the RFC 6666 discard prefix `100::/64`; that address is local bookkeeping only, is never
signed, gossiped, stored in the directory, or printed.

A dials T with `pinned_client_config(T's transport key)` taken from T's verified signed contact, and
both sides then run the existing `authenticate_outbound` / `authenticate_inbound` exchange, whose
proofs are bound to the TLS exporter of the inner connection. The result is an ordinary
authenticated connection, admitted through the same peer-actor path as any other, so tunnels, sync,
revocation notices and release gossip work over it unchanged. The virtual socket's queues are
bounded (64 packets each way per flow); overflow drops packets, which QUIC treats as loss.

### Trust analysis

A malicious or compromised relay **can**:

- refuse, drop, delay, reorder or truncate relayed bytes, and so deny service on the relayed path;
- observe metadata: that A talks to T, when, for how long, packet sizes and timing, and total
  volume;
- end flows at will, with or without a correct status code;
- lie in its own refusal codes.

It **cannot**:

- read or alter tunnel bytes: the inner QUIC connection is TLS 1.3 between A and T; altered packets
  fail AEAD and are dropped;
- impersonate T to A or A to T: A pins T's transport key from T's root-chained signed contact, and
  each side proves its device identity with a signature over the inner TLS exporter, which the relay
  cannot produce or replay into another connection;
- substitute a different target: the pinned key and device proof name T exactly;
- relay for non-members, or keep relaying after revocation: both ends check membership and
  revocation, and T checks R's grant itself;
- widen its own limits or extend its grant: limits and expiry are inside the root signature;
- make a self-claimed address appear as observed reachability: relayed connections carry no
  observed address and produce no reachability claims.

The inner session's authentication failures (wrong key, failed proof) end the attempt and are
reported as `relay_session_failed`, never retried through the same relay within the same round.

### Selection order

A member attempts, in order, for a peer with no live session:

1. direct signed candidates (interface, then historical);
2. owner-mapped and gateway-mapped candidates;
3. an introduced observed address from an `INTRODUCER` member;
4. the hive-synchronized bilateral retry round;
5. only then, and only after two consecutive retry rounds have failed for that peer, one relayed
   attempt through a connected member that holds a current grant, chosen by rotating through such
   members by retry round. A member is never chosen as a relay merely because it is connected or
   reachable.

Direct attempts continue on the normal schedule while relayed. A direct session to the same peer
replaces the relayed one through the existing preferred-replaces-fallback admission, and the relayed
flow is closed with code 0 after the replacement is admitted.

### Bounds and load shedding

Every relay resource is bounded, separately from the tunnel budgets of ADR 0003:

| bound | value |
| --- | --- |
| concurrent relayed flows at a relay | the grant's `max_flows`, hard ceiling 32 |
| relayed flows per requester at a relay | 4 |
| relayed inbound flows at a target | 4 |
| byte rate | the grant's `max_bytes_per_second`, one token bucket over both directions of all flows |
| setup deadline | 5 s per leg |
| idle timeout | 120 s with no bytes in either direction |
| copy buffer | 16 KiB per direction per flow |

A relayed flow occupies a bidirectional stream on each session, not a tunnel slot, so relaying never
consumes the per-peer tunnel cap the owner set for direct use.

**Byte-rate guard.** Splice copies take tokens before forwarding; an empty bucket applies
backpressure. If demand keeps the bucket empty for 10 s, the relay is shedding: new opens get
`relay_shedding` and the newest flow is reset with code 4, one per 10 s, until demand fits.

**Load guard.** The relay samples its own runtime's timer lag every 250 ms (a portable,
unprivileged measure of how starved the host's CPU is for this process). If the lag stays above
100 ms for 5 s, the relay stops accepting relayed flows and sheds as above; it resumes after 30 s
below the threshold. Shedding never touches the relay's own sessions or tunnels.

Owner policy on top of the mechanism: Solis gets no grant. The acceptance relay is a lab member
other than Solis (`pro` or `mini` now, K3 when it is an always-on member).

### Output

`peers`, `status` and the MCP `fleet` tool label the connection:

```json
"connection": { "route": { "kind": "relayed", "relay": { "node_id": "...", "name": "pro" } }, ... }
```

A direct connection reports `"route": { "kind": "direct" }`. A relayed connection reports no remote
socket address (the synthetic flow address is never shown). `supgang relay status` on a relay adds
live counters: active flows, per-requester counts, current byte rate, shed and refusal counts by
code, and whether the load guard is tripped. Ordinary logs name relays and targets by node identity
or signed name only; no address of any party appears.

### Failure modes

| failure | result |
| --- | --- |
| no grant held anywhere | no relayed attempts; output unchanged |
| grant expires or is revoked mid-flow | R stops admitting; existing flows end at the next authorization check (5 s), reset with code 1 |
| A or T revoked | the revoked side's session ends; its flows end with it |
| R-T session drops | flow reset; A's inner session times out and the normal retry schedule resumes |
| relay overloaded | explicit `relay_at_capacity` or `relay_shedding`; never a silent close |
| relay tampers with bytes | inner AEAD failure; inner connection closes; attempt counted as failed |
| relay substitutes a target | pinned key or device proof fails; `relay_session_failed` |
| older runtime as R or T | it never announces kind 4, so no kind-6 or kind-7 stream is ever sent to it |
| downgrade of a member | journal unaffected; `relay-grants.cbor` is ignored by the older binary |

## Consequences

Positive: members behind NATs or firewalls without a public UDP path become reachable through an
owner-chosen member, with no third party, while confidentiality and authentication stay end to end.

Costs: the relay carries the traffic and its bandwidth; latency is the sum of both legs; QUIC inside
a QUIC stream suffers head-of-line blocking on the outer leg. The relay learns who talks to whom and
when. A relay is a single point of failure for the members that depend on it, which is why the owner
chooses it explicitly and the grant expires.

## Acceptance

- Part 1: unit tests for signing, canonical decoding, wrong-signer and cross-hive refusal,
  equivocation, rollback, revoked and expired grants, and sync of a grant between running services.
- Part 2: capacity refusal codes, byte-rate shedding, inner-session tamper and substitution
  detection, and a `simnet` scenario where A cannot reach C directly but reaches it through granted
  relay B and `peers` labels the path relayed via B.
- Physical: laptop off the lab LAN reaches `pro` through a granted non-Solis relay, then SSH through
  `supgang connect`, with `supgang peers` labelling the path relayed.
