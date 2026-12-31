# Error codes

This is the stable contract for telling one kind of Supgang failure from another without
reading English text. Local consumers such as Remap branch on it; the `error` message stays
for people and may change.

## The envelope

Every `--json` failure prints the `supgang.error/v1` envelope on stdout and exits nonzero:

```json
{"schema": "supgang.error/v1", "status": "error", "error": "the local Supgang service has too many pending changes; retry shortly", "code": "service_busy"}
```

`code` is additive and optional. A v1 reader that does not know it keeps working. It is absent
when the failure has no defined class, and in every envelope from a release without the
`error-codes-v1` capability (`supgang --json capabilities` lists it, reading no state and
contacting no service). A consumer must not read a missing `code` as any particular class.

New codes may be added. A consumer must treat a code it does not know as described under
[Keep or evict](#keep-or-evict), never as one of the local-fault codes.

## Codes

### This computer's Supgang

These say nothing about the peer. They come from the local service, its socket, or this
computer's own state.

| Code | Meaning |
| --- | --- |
| `service_unresponsive` | The local service accepted the request but did not answer within its bound. |
| `service_busy` | The local service is running but cannot take the request now, for example because its request queue is full. |
| `service_unavailable` | The local service could not be reached, is stopping, or is not a service this client can talk to. Also given when `resolve` names this computer while its service is stopped. |
| `local_state_invalid` | This computer's state directory, its files, or their permissions failed validation. |

### The answer about a peer or selector

| Code | Meaning |
| --- | --- |
| `peer_unknown` | No known computer matches the selector or node ID. |
| `selector_ambiguous` | Several computers match the selector. Use a gang name, tag, fingerprint, or node ID. |
| `selector_invalid` | The selector is not 2 through 63 ASCII characters or a full node ID. |
| `peer_revoked` | The selected computer, or the computer a gang name is bound to, is revoked. |
| `peer_blocked` | The owner blocked the selected computer on this one (`supgang block`). Given by `connect`, `sign --remote`, `vault keygen --remote` and `update`; `resolve` and `peers` still answer for a blocked member. |
| `gang_name_removed` | The selector is a gang name the owner removed. Supgang refuses it rather than matching another computer's name or tag. |
| `peer_record_unavailable` | The computer is known, but has no fresh, non-conflicted signed record. |

### Tunnel setup

These describe opening a tunnel, which depends on a live connection. `resolve` and `peers`
never emit them. `connect` prints no JSON (its stdout carries application bytes); it uses
these classes to choose its exit status: 75 for `peer_not_connected`, `session_failed`,
`authorization_lapsed`, `service_unresponsive` and `service_unavailable`, and 3 otherwise.

| Code | Meaning |
| --- | --- |
| `peer_not_connected` | The peer is not connected right now; Supgang reconnects on its own. |
| `session_failed` | The session to the peer failed during tunnel setup; Supgang reconnects on its own. |
| `authorization_lapsed` | The peer's session authorization lapsed; it renews on next contact. |
| `peer_at_capacity` | The peer has no free tunnel slot. |
| `peer_full` | This computer's tunnel budget for the peer is in use. |
| `runtime_full` | This computer's total tunnel budget is in use. |
| `refused` | The peer refused the named service. |
| `upstream_unavailable` | The peer exposes the service, but its own server did not accept the connection. |
| `invalid_name` | The service name is invalid. |

A tunnel that opened and then ended before the peer finished, because the session, the peer or a
policy change cut it short, has no code of its own. `connect` writes what arrived to stdout, a
message to stderr, and exits 75, as for `session_failed`: retry the whole exchange. `forward` resets
the local TCP connection rather than closing it. A local service that predates this reports such an
end as an ordinary end of stream.

### Other operations

| Code | Meaning |
| --- | --- |
| `block_not_saved` | `supgang block` took effect in the running service and ended the member's sessions, but the list could not be saved, so the block ends when the service does. Fix the cause in the message and block the member again. If the saved list is missing, the message says to add `--forget-lost-limits`. |
| `remote_signing_off` | The owner of the selected computer turned off signing and key creation for every other member (`supgang config set --remote-signing off`). Final until that owner turns it on; do not retry. A release that does not know the setting's reply reports a failed request without a code. |
| `root_operation_busy` | Another root or state-changing operation is in progress on this computer; retry when it ends. |

## Which commands emit what

| Command | Codes |
| --- | --- |
| `resolve` | The four local-fault codes and the peer and selector codes except `peer_blocked`. Never a tunnel code: a signed record does not depend on a live connection. |
| `peers` | The four local-fault codes. |
| bare `supgang PEER` search | The four local-fault codes, `peer_unknown` and `selector_invalid`. |
| `block`, `unblock` | The four local-fault codes and the peer and selector codes, except `peer_blocked`. `block` may also give `block_not_saved`. `selector_invalid` also answers a computer asked to block itself. |
| `sign --remote`, `vault keygen --remote` | The four local-fault codes, the peer and selector codes, and `remote_signing_off`. Other refusals have no code, including one by the key's own policy. |
| `connect` | No JSON; its exit status follows the class as described above. |

## Keep or evict

A consumer that caches what `resolve` returned for a peer keeps the cached record only when
`code` is one of the four local-fault codes:

- `service_unresponsive`
- `service_busy`
- `service_unavailable`
- `local_state_invalid`

These are spelled exactly so and will not be renamed. Any other code, including one the
consumer does not know, is an answer about the peer, and the cached record is evicted.
Supgang keeps its side of this: `resolve` never emits a peer-specific code for a transient
condition, so a busy or restarting local service can never evict a good record.
`peer_record_unavailable` evicts on purpose: a record Supgang no longer holds as fresh must
not be served from a cache either.

## The local control socket

The owner-only control socket (`control.sock` in the state directory) carries its own `code`
on error replies, documented in `ErrorCode` in `crates/supgang/src/control.rs`. Its tunnel
refusal codes are unchanged, and the stream reply a consumer reads after a `connect` request
keeps them: `not_connected`, `peer_blocked`, `session_failed`, `authorization_lapsed`, `peer_at_capacity`,
`peer_full`, `runtime_full`, `refused`, `upstream_unavailable`, `invalid_name` and `revoked`.
The CLI envelope names `not_connected` as `peer_not_connected` and `revoked` as
`peer_revoked`.

Error replies to other requests may also carry `service_busy`, `service_stopping`,
`peer_unknown` and `record_unavailable`. They are never sent on a request that opens a
stream (`connect`, `agent-sign`, `agent-keygen`): a stream client reads a code it does not
know as a final refusal, so a busy or stopping service answers those requests without a
code, as it always has.
