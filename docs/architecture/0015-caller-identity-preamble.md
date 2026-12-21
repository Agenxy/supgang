# ADR 0015: Opt-in caller-identity preamble per exposure

Status: implemented, 15 December 2026. Agreed with the Remap project. Amends ADR 0003
(opt-in service tunnels). The Remap-facing contract is
[docs/integration/remap-caller-identity.md](../integration/remap-caller-identity.md).

## Context

ADR 0003 tunnels carry only application bytes. The target's local server sees a connection
from Supgang and nothing about who opened it. Remap's write log must name the hive member
that wrote, and Remap will later restrict writes by member. Supgang already knows the
answer: every service stream arrives on a session whose peer proved its device key and
membership. This ADR hands that fact to the local server, for exposures whose owner asks.

## Decision

`supgang expose NAME PORT --identity-preamble v1` and
`supgang expose NAME --unix PATH --identity-preamble v1` enable the preamble for that one
exposure. When it is enabled, the target-side service writes exactly one frame to the local
server after the local connect and before it accepts the caller's stream, so no caller byte
can precede or interleave with it. Exposures without the flag are unchanged: the local
server receives the caller's bytes and nothing else.

### Frame layout, version 1

All integers are big-endian. The header is 40 bytes: 38 fixed bytes, then a 2-byte name
length. The whole frame is 40 to 103 bytes.

| Offset | Bytes | Field | Value |
| --- | --- | --- | --- |
| 0 | 4 | magic | ASCII `SGID` (`53 47 49 44`) |
| 4 | 1 | version | `0x01` |
| 5 | 1 | flags | bit 0 member, bit 1 device guest; bits 2 to 7 are reserved and zero |
| 6 | 32 | caller node ID | the authenticated peer's node ID |
| 38 | 2 | name length | 0 through 63 |
| 40 | length | caller name | UTF-8, the caller's device-signed name |

Exactly one of bit 0 and bit 1 is set. The caller node ID is the 32-byte identity Supgang
derives from the device verification key that authenticated the session; it is the same
value `supgang peers --json` prints as hex. The name is the display name in the endpoint
record that the caller's device signed and the session verified; a record without one sends
length 0. A name longer than 63 bytes cannot pass record validation; if one ever reached the
encoder it would be omitted, never truncated, so a frame cannot carry a shortened name that
reads as another computer's.

The frame carries no address of any kind: not the caller's, not the path's, not a mapped
endpoint. It carries no secret, no session key and no timestamp.

Golden vector (member, node ID bytes `00` through `1f`, name `Solis`):

```text
53474944 01 01 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f 0005 536f6c6973
```

`crates/supgang/src/caller_preamble.rs` holds the encoder and a reference parser; its tests
pin this vector.

### Device guests

Bit 1 is defined now so the layout does not change when ADR 0008's guests arrive. No guest
admission path exists in this build, so every frame it writes sets bit 0. A local server
that does not serve guests should refuse a frame with bit 1 set.

### Unix socket targets

Exposures gain a second target kind. `--unix PATH` names a Unix stream socket instead of a
loopback port. The owner chooses it locally; the caller still names only the service.

- The path is absolute, normal (no empty, `.` or `..` component), free of control
  characters, and at most 100 bytes, inside macOS's 104-byte `sun_path`.
- When the exposure is saved, the parent directory must exist and not be world-writable.
  If the socket already exists it must be a socket, not a symlink, owned by the user
  Supgang runs as, and not world-writable. It may be absent, because its server can start
  later.
- Before every connect, the same checks run on the socket, which must now exist. After the
  connect, Supgang reads the server's credentials (`SO_PEERCRED` on Linux, `getpeereid`
  elsewhere) and drops the connection unless the server runs as Supgang's own user. That
  check closes the window between inspecting the path and connecting.
- A failed check is reported to the caller as `upstream_unavailable`, like a refused
  loopback connect.

The policy document (`tunnels.json`) stores the target as `"port"` or `"unix"`, exactly one,
and the setting as `"identity_preamble": "v1"`. Both fields are omitted when unused, so a
loopback exposure without a preamble serializes byte for byte as before, and an older file
reads as loopback targets with the preamble off. The file bound rises from 4 KiB to 8 KiB so
sixteen exposures with the longest paths fit. An older runtime refuses a file that uses the
new fields, because it rejects unknown fields; it never silently drops a preamble.

Changing an exposure's target or preamble setting ends the tunnels admitted under the old
setting, as removal does, so no tunnel runs on a setting the owner replaced. The peer sessions
that carried them, and tunnels to other services, are not touched.

The local control protocol adds one request (14) for an exposure with a Unix target or a
preamble. Plain loopback exposures keep the original request, so a new CLI still manages an
older running service; asking an older service for a preamble fails with advice to refresh
it. `supgang --json capabilities` reports `caller-identity-preamble-v1`.

`supgang exposures` names each target and its preamble setting; `--json` adds
`identity_preamble` (`"off"` or `"v1"`) to every entry and `unix_socket` to socket entries.

## Trust model

What the local server can rely on, when it reads the frame from a connection that Supgang
made:

- The node ID is the peer that authenticated this QUIC session with its device key and an
  unexpired, unrevoked membership in this hive. It never comes from bytes the caller sent.
- The name is what that peer's device signed. It is a label chosen by the peer, not a
  unique or owner-assigned identifier. Authorize by node ID, never by name.
- The frame is the first thing on the connection. Every later byte is the caller's.
- Supgang ends the connection when the session's authority ends (revocation, expiry,
  replacement) or when the owner removes or changes the exposure.

What it cannot rely on:

- That the connection came from Supgang at all. Anything that can connect to the target
  can write a frame of its own. The frame proves nothing by itself; only the target's access
  control decides who can connect.
- Loopback TCP has no such control. Any local process, under any user, can connect to
  `127.0.0.1:PORT` and forge a frame naming any member. A preamble on a TCP target is fit
  for logging hints, not for authorization. The CLI says so when the flag is used with a port.
- A Unix socket is the recommended target for authorization. Its file permissions decide
  which local users can connect; with the socket owned by the shared user and not
  world-writable (mode `0600` or `0700` recommended), only that user's processes can, and
  those are already trusted with Supgang's own state. The server should also check its
  client's credentials and accept only Supgang's user, because a frame from any other local
  process is a forgery.
- The frame is not a signature. It cannot be shown to a third party as proof.
- Membership is coarse. Every authenticated member is admitted to an exposure (ADR 0003);
  per-member restriction is the local server's decision, made from the node ID.

## Versioning

The version byte selects the layout of everything after it. A server must refuse a version
it does not know, and must refuse reserved flag bits that are set; it must not skip an
unknown frame, because it cannot know the frame's length. A new layout gets a new version
byte and a new `--identity-preamble` value; the owner opts in per exposure, so a server is
never sent a version it was not configured for. Version 1 is never extended in place.

## Rejected: asking Supgang who owns a loopback source port

The alternative was to leave the byte stream untouched and let the local server ask Supgang
which caller owns the source port of an accepted loopback connection.

- It is racy. The mapping exists only while Supgang's socket is open; a connection that
  closes, or a port the kernel reuses, before the query arrives gives no answer or the wrong
  one, and the query adds a round trip to every accepted connection.
- It leaks the mapping. Any local process that can ask learns which member is connected
  through which port, live, for every exposure. The preamble tells only the server the
  connection was made to.
- It does not remove the forgery problem. Loopback is still reachable by every local
  process, and the server would also have to trust that the process answering the query is
  Supgang.

## Bounds

The frame is at most 103 bytes and held on the stack. It is written once per stream, inside
the existing five-second setup deadline. No new task, queue, retry or allocation that scales
with input is added; paths are bounded at 100 bytes and the policy file at 8 KiB.
