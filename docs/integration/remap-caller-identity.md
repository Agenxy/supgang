# Remap: caller identity over a Supgang exposure

This is the contract between Supgang and Remap for naming the hive member behind each
connection to Remap's write endpoint. The design and its trust model are in
[ADR 0015](../architecture/0015-caller-identity-preamble.md).

## Detecting support

`supgang --json capabilities` lists `caller-identity-preamble-v1` in `capabilities` when the
installed binary can write the frame below. It reads no state and contacts no service.

## Configuring the exposure

Listen on a Unix stream socket, not a loopback TCP port, and expose it with the preamble:

```text
supgang expose remap --unix /Users/OWNER/Library/Application\ Support/Remap/write.sock --identity-preamble v1
supgang exposures
```

Supgang refuses the exposure, and later refuses each connection, unless:

- the path is absolute, normal (no `.`, `..` or empty component), has no control characters,
  and is at most 100 bytes;
- the socket's parent directory exists and is not world-writable (so `/tmp` is refused);
- the socket, once it exists, is a socket (not a symlink), owned by the user Supgang runs
  as, and not world-writable;
- the process accepting the connection runs as that same user (checked from the connected
  socket's peer credentials on every connection).

The socket may be absent when the exposure is saved; Remap can create it later. Create it
with mode `0600` (or inside a `0700` directory) under the same user as the Supgang service.

To change or remove it: run `supgang expose` again with the new settings, or
`supgang unexpose remap`. Either ends existing tunnels before it returns. An exposure limited
with `--only` keeps its limit: re-run it with `--only` again, or `--everyone` to lift it. Callers connect
with `supgang connect TARGET remap` or `supgang forward PORT TARGET remap` as for any
exposure; they cannot choose or see the socket path.

`supgang --json exposures` reports the entry as
`{"name": "remap", "unix_socket": "...", "identity_preamble": "v1"}`. A loopback entry has
`loopback_port` instead of `unix_socket`, and `"identity_preamble": "off"` when disabled.

## The frame

On every accepted connection Supgang writes one frame before any caller byte. All integers
are big-endian.

| Offset | Bytes | Field | Value |
| --- | --- | --- | --- |
| 0 | 4 | magic | ASCII `SGID` |
| 4 | 1 | version | `0x01` |
| 5 | 1 | flags | `0x01` member, `0x02` device guest; other bits zero |
| 6 | 32 | caller node ID | raw bytes; hex is the `node_id` that `supgang peers --json` shows |
| 38 | 2 | name length | 0 through 63 |
| 40 | length | caller name | UTF-8, the caller's device-signed display name |

The frame is 40 to 103 bytes. Caller bytes start immediately after it. It never contains an
address.

Golden vector (member, node ID `000102...1f`, name `Solis`), 45 bytes:

```text
53474944 01 01 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f 0005 536f6c6973
```

## Reading it in Remap

1. Read exactly 40 bytes. Refuse the connection if the magic is not `SGID`, the version is
   not `0x01`, or the flags are not exactly `0x01` or `0x02`. Refuse `0x02` until Remap
   serves device guests; this Supgang build never sends it.
2. Read the name length. Refuse a value above 63. Read that many bytes and refuse invalid
   UTF-8.
3. Apply a read deadline (a few seconds) and close on a short read; Supgang writes the whole
   frame at once.
4. Record the node ID as the writer. The name is a display label chosen by the caller's own
   device: log it beside the node ID, but authorize only by node ID.
5. Treat every following byte as the caller's protocol.

Never skip an unknown version: its length is unknown. A later layout will use a new version
byte and a new `--identity-preamble` value, enabled per exposure by the owner.

## What Remap can trust

- On the configured Unix socket, with its credentials check passing, the node ID is the hive
  member whose device key and membership authenticated the session. Supgang never takes it
  from caller bytes, and ends the connection when that member's authority ends or the
  exposure changes.
- Anything else that can connect to the socket can write its own frame. Keep the socket
  owner-only and, in Remap, accept only peers whose credentials match the Supgang user.
- A Unix stream socket has no reset. When a tunnel ends abnormally, because the caller's
  session or computer went away mid-request, Remap reads an ordinary end of stream, just as
  for a caller that finished. Frame or delimit the caller's protocol, and treat a request
  that ends short as failed rather than acting on it. A loopback TCP target reads a reset
  instead.
- On a loopback TCP target, any local process can connect and forge a frame. Use TCP with the
  preamble only for logging hints, never for write authorization.
- The frame is not a signature and cannot prove anything to a third party.
