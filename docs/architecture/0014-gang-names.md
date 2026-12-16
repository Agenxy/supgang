# ADR 0014: Gang names

Status: Accepted for implementation

Date: 2026-12-15

## Context

Remap routes `supgang+http://<node-id>/<service>` by running
`supgang --json resolve <selector>`. A 64-hex node ID is stable but unusable by a
person, and the other selectors are not safe routing keys:

- A computer's display name is signed by that computer's own device key. Any
  member, including a compromised one, can claim any name, so a self-claimed
  name must never be shown as, or win against, a name the owner assigned.
- A tag is a nickname local to one computer. It does not exist on the other
  members, so a URL built from it means nothing elsewhere.
- The selector also matches fuzzily (prefixes, substrings, small typos). That is
  convenient for short names in scripts, but a name the owner retired must never
  slide onto whichever computer happens to match it.

The owner and Remap agreed on owner-assigned **gang names**: stable DNS-label
names, bound to node IDs by the owner, identical on every member, so a service
can be addressed as `supgang+http://<gang-name>/<service>`.

## Decision

1. A gang name is a DNS label: 1-63 bytes of `a-z`, `0-9` and `-`, not starting
   or ending with `-`. Input is case-folded to lowercase. A label of eight or
   more characters that are all hex digits is refused, because such a selector
   already means a fingerprint prefix.
2. The binding is a **root-signed map**, not a device claim. One snapshot,
   `SignedGangNameMap` (`crates/supgang/src/gang_name.rs`), holds every name in
   the hive, each bound to one node ID or marked removed. It is signed by the
   hive root under the domain `supgang/gang-names/v1\0`, exactly as the
   revocation list is (ADR 0001, `revocation.rs`), and persisted as an
   authoritative journal event (`StateEvent::GangNames`, tag 6) that replay and
   compaction verify against the root key.
3. One name names at most one node and one node holds at most one name; the
   map's shape check enforces both. Moving a name to another computer, or
   giving a named computer a different name, requires `--replace`.
4. Only a computer holding root authority can change the map, the same
   authority `invite` and `revoke` require. A name can be bound only to a
   current, unrevoked, root-authorized member.

## CLI

- `supgang gang-name set <name> <peer> [--replace]` resolves `<peer>` with the
  ordinary selector rules, then root-signs the binding. With the service running
  the change is a mutation on the control socket (requests 18 and 19), forwarded
  to the service loop, which publishes a new control snapshot before it replies.
  Otherwise it is applied to local state directly, as `revoke` is.
- `supgang gang-name remove <name>` marks the name removed. The name stays in the
  map, reserved: selectors refuse it (below). Setting it again rebinds it.
- `supgang gang-names` lists every name with `bound`, `revoked` or `removed`.
  With the service running it is a read (request 20) answered from the control
  snapshot, which holds the verified map beside the directory; otherwise it
  reads local state read-only. The snapshot's `peers` and `resolve` replies
  carry `gang_name` too.

Each has `--json`: `supgang.gang-name/v1` and `supgang.gang-names/v1`.

## Trust model

- **Authority.** Only a snapshot that verifies against the hive root key can
  bind, move or remove a name. No unauthenticated input, and no member's own
  signature, changes durable gang-name state.
- **Provenance in output.** `peers`, `resolve` and the MCP `fleet` and `resolve`
  tools gain an optional `gang_name` field, present only from the verified map.
  The device-signed `name` and its `name_source` are unchanged, so a self-claimed
  name is never presented as owner-assigned. `peers` moves to
  `supgang.peers/v7`.
- **Equivocation and rollback.** A snapshot with a lower serial is ignored. One
  with the same serial but different content is equivocation; one with a higher
  serial but an earlier issue time is a rollback. Both are refused and the local
  map is kept. Unlike a revocation conflict this does not stop the service: a
  gang name changes routing convenience, not membership.

## Sync

The map rides on authenticated sessions, never on a third party:

1. Every running member announces its map serial in a datagram of at most 16
   bytes (`[1, 5, serial]` in CBOR: version 1, datagram kind 5) on each live
   session: once on connect, whenever the local map changes, and every five
   minutes.
2. A member whose own serial is lower fetches the map from the peer that
   announced it over a new typed stream (`StreamKind::GangNames`, header
   `[0, 1, 8]`), verifies it against the root, and merges it. A newer map then
   triggers its own announcement, so a change floods the connected hive.
3. Datagram kinds are exclusive: rendezvous uses 1 and 2, release awareness
   3, the relay-grant announcement 4 (ADR 0016), and the gang-name
   announcement 5. Each decoder checks the kind on its own and refuses any
   other kind outright, never by telling frames apart by field count, so
   adding a field to either announcement cannot make one read as the other.
4. Older members ignore the datagram (neither the rendezvous nor the release
   decoder accepts it), and a stream is opened only towards a peer that
   announced, so an older member never receives a stream kind it would treat
   as a protocol violation. Mixed-version hives keep working; older members
   just do not learn gang names.

The contact-gossip `SyncPage` and the join bundle are unchanged, so this is not
a sync-protocol version bump. A newly joined member learns the map from its
first session with any member that has it.

## Bounds

| Bound | Value |
| --- | --- |
| Name length | 1-63 bytes |
| Entries per map (bound and removed) | 512 |
| Canonical signed map | 56 KiB, inside the 64 KiB journal frame |
| Announcement datagram | 16 bytes, at most one accepted per session per second |
| Concurrent fetches | 4 across all peers, one per peer |
| Fetch rate | one per peer per 2 seconds; 10 s fetch and serve timeouts |

## Selector precedence

`resolve`, `connect`, `forward`, the MCP `resolve` tool, and every other command
that routes to a peer through the control socket read a selector in this order:

1. An exact, case-insensitive gang name routes to the computer it is bound to.
   No fuzzy matching applies to gang names, and a gang name wins over a device
   name and a tag, including another computer's device name that equals it.
2. A selector equal to a gang name the owner removed, or to one bound to a
   revoked computer, is refused. Nothing after this step is tried.
3. Otherwise the selector resolves exactly as it did before gang names: a full
   node ID, a fingerprint prefix of eight or more hex digits, an exact tag, an
   exact device name, then a unique significant fuzzy match. Several matches
   fail closed and name the candidates.

A full 64-hex node ID can never be a gang name (the name is at most 63 bytes,
and long hex names are refused), so step 1 never shadows one.

## Refusal semantics

- A **removed** gang name is refused outright, even if some computer's device
  name or a local tag equals it, or it uniquely fuzzy-matches one. Otherwise a
  member could claim a removed name and capture its traffic.
- A gang name **bound to a revoked** computer is refused outright.
- A selector that is **no gang name** keeps the earlier rules, fuzzy matching
  included, so lab scripts and ProxyCommands that use short names keep working.
  A consumer that must only accept owner-assigned names, as Remap does for
  `supgang+http://<gang-name>/<service>`, checks that the `gang_name` in the
  `resolve` result equals the requested name.

## Consequences

- Removed names accumulate until rebound; 512 entries is far beyond a 256-member
  hive's needs, and `gang-names` shows them.
- A member that is offline when a name changes learns it on its next session.
