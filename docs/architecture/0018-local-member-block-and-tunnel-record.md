# ADR 0018: Local member block and tunnel record

Status: Proposed. Implemented on `feat/member-block-and-tunnel-log`.

Date: 2026-12-21

## Context

Every authorized member can open every service a computer exposes, and nothing kept a record of who
did. The only way to shut one member out was `supgang revoke`: signed by the hive root, applied by
every computer, and permanent for that device key. An owner who doubts one member needs something
smaller. They need to refuse it on the computer in front of them, at once, without the root key,
and to take that back later. They also need to see what the member has already done there.

## Decision

Two local features, neither of which any other computer hears about:

1. `supgang block`, `unblock` and `blocked`: this computer refuses one member.
2. `supgang tunnel-log`: this computer's own bounded record of tunnel use.

## 1. The block

`supgang block PEER` takes the same selectors as every other command. A full node ID also works for
a member this computer has no record of. With the service running, the command goes to it over the
owner-only control socket and answers once the member's sessions have ended. With it stopped, the
command changes the saved list under the state lock, and the list applies at the next start.

| | `block` | `revoke` |
| --- | --- | --- |
| Who can do it | the owner of this computer | the hive root holder |
| Where it applies | this computer | every computer |
| Reversible | yes, `unblock` | no |
| Signed or sent to others | never | yes |

### State

`blocked-members.json` in the state directory holds a version, and a node ID and time for each
member. It is owner-only, at most 256 entries (a whole hive), strict about unknown and repeated
fields, and replaced atomically. An absent file means that no one is blocked only if no limit was
recorded, as described under [Limits that must not vanish](#limits-that-must-not-vanish). If the file is
unreadable, malformed, too permissive, a link or of an unknown version, the service does not start,
and commands that need it say which file is wrong and how to recover. Saving never overwrites a list
that cannot be read.

A running service applies a block before it saves it, because the owner may be containing the
member. If the save fails, for a full disk or an existing list that cannot be read, the member is
blocked and its sessions have ended, and the command fails with the code `block_not_saved`: the
block lasts only until the service stops. Blocking the member again tries the save again. `unblock`
works the other way round. It is saved first, and a failed save leaves the member blocked.

### Limits that must not vanish

An owner's limits are blocked members, remote signing turned off (ADR 0011) and relay serving turned
off (ADR 0016). They are in `blocked-members.json` and `settings.toml`, and for either file absence
used to mean that nothing was limited. Losing one lifted its limits without a word.

While any limit is set, two notes say so, and say whether the block list must exist:

- a `[limits]` section in `settings.toml`, with `blocked_members = true` or `false`;
- `owner-limits.json`, owner-only and strict, the only note left if `settings.toml` is lost.

The section has a second use. Every release that reads `settings.toml` refuses a section it does not
know. Those that do not know the block list therefore do not start while a limit
is set, whichever way they are started: by hand, by a downgrade, or by the return to the previous
release after a failed update. The first such release is 0.2.0-alpha.10 as of 13 September 2026. A
release or build from before then has no settings, ignores the file and is not stopped. The last of these leaves the service stopped, which is the intended
failure. CI runs the last such release on settings that the current code wrote, and requires the refusal.

With a note and no file:

- no way of starting the service works, and the error names the file and how to recover;
- a running service refuses remote signing and key requests if the settings are missing. A missing
  block list changes nothing until the service stops, since the running service holds the list;
- `block`, `unblock` and `config set` refuse. A member blocked while the list is missing is still
  blocked at once, with `block_not_saved`;
- `status` shows the reason in `limit_problems`, `blocked` in `saved_list_problem`, and `config` fails.

`--forget-lost-limits` on `block`, `unblock` or `config set` accepts the loss. It is refused unless the
file is missing. In a stopped service it starts from an empty list or from the defaults, and says that
the earlier limits are unknown. In a running one, `block` and `unblock` save the complete list that the
service holds, so nothing is lost.

A note that cannot be read also keeps the service from starting. If a limit is set and a note is
missing, the next start restores the note. That covers limits set by an earlier release or by hand.
With no limit ever set, no file is written.

**Order of writes.** The record is written first, then the section, then the limit. They are removed in
the reverse order, and only after the last limit is lifted. One lock, that of the settings, covers all
three. A crash therefore leaves one of two things: notes that ask for too much, which the next start
settles if the files are there and refuses if one is not; or a limit with both its notes.

**What this does not do.** It guards against accidents, incomplete restores and clean-ups. It is no
protection from someone who controls the owner's account, who can edit or remove all of it. It does not
detect that the files and their notes were lost together.

### An older copy put back

While a limit is set, `owner-limits-written.json` holds the SHA-256 of `settings.toml` and of
`blocked-members.json` as Supgang last wrote them. The settings count as Supgang would write them, so
spacing and comments do not matter. If a file differs, as when an older copy came back from a backup:

- `status` lists it in `limit_warnings`, `blocked` in `saved_list_warning`, and `doctor` in its
  `limit-files` check;
- each start of the service writes the warning to its standard error.

The tunnel record does not note it. A release that predates the warning counts a line it does not know
as damaged, and after a move back to one, the record must not look altered.

It only warns. The file is still used as it is, because the owner may edit the settings by hand. Any
`supgang config set`, or a change to the block list, records the file as it then is and ends the
warning.

Before a limit file is replaced, the record accepts it as it is and as it will be. After, only the new
one. A crash at any step therefore gives no false warning, and the next start keeps only the file that
is there. A record that cannot be read gives a warning of its own, until the next change writes it
again. If limits were set before this record existed, the next start records the files as they are.
The record is removed with the last limit, so a computer with no limit has no such file.

What this does not catch:

- a whole state directory put back from a backup: the record comes back with the files it describes,
  and they match;
- a file put back after the last limit was lifted, when there is no record. The next start then
  records it as it is;
- someone who controls the owner's account, who can rewrite the record too.

It is a check against mistakes, not a defence.

### What a blocked member cannot do

The list is live state shared by every part of the service, so each check sees a change at once.

- **Existing sessions** end in the same turn of the service loop that applies the block: the active
  one, one draining old tunnels, and one held during a handover. Their tunnels end with them.
- **New sessions** are refused in both directions right after the member has proved its identity and
  before any contact, membership or revocation data is exchanged. The check is repeated when the
  loop admits a session and when it promotes a replacement path. A replacement still proving itself
  is abandoned.
- **Dialing.** This computer does not dial a blocked member, ask others for an introduction to it,
  or follow an offer that names it.
- **Every stream kind** (sync, update, service, agent signing, agent key creation, relay grants,
  relay and gang names) passes one check before dispatch. A stream accepted just before the block
  is dropped with its session.
- **Local requests** that would use the member (`connect`, `forward`, agent signing and key
  creation, `update send`) are refused with the code `peer_blocked`. Updates already queued for it
  wait and go out after `unblock`.
- **Relaying.** A blocked member has no standing on the relay path. This computer does not relay
  from it or to it, does not accept a flow another member relays from it, and does not use it as a
  relay. Other members' sessions that run through a blocked relay end, and form again by another
  path if there is one. A relayed session is a complete authenticated session, so a relay that
  misnames its source gains nothing: the member's own proof is checked at the end.

Sessions and tunnels with other members are not touched.

The member is not told that it is blocked. It sees a failed authentication or an ended session.
Asked to relay for it, this computer says that the target is not connected.

### What it does not do

- It changes no membership, revocation, sequence or gossip. Signed records about the member still
  arrive through others and are kept, so `unblock` finds a current address. Other computers still
  admit it, and it can still learn what they gossip, including this computer's signed addresses.
- The member still completes the handshake up to its own proof, since that proof is what identifies
  it. It learns that this computer is up, and the address it is seen from.
- Blocking the root holder also stops root-signed changes it would deliver directly. They still
  arrive through other members.
- A release from before this one does not know the file. It refuses to start while a member is blocked,
  because of the `[limits]` section described below, and can start again once every limit is lifted.
- It cannot undo what the member already did or read. If a device key is stolen, `revoke` it.

## 2. The tunnel record

The service records tunnel attempts made to it and by it, each with the time, the direction, the
peer's authenticated node ID, the service name and the outcome:

| Outcome | Meaning |
| --- | --- |
| `opened`, `closed` | The tunnel opened; it closed with both directions whole, with how long it was open. A number pairs the two. Whole means every byte this computer sent was acknowledged by the other computer's Supgang, and every byte it received was delivered. A local program that leaves after that does not make it a cut. |
| `not-exposed` | The answering computer does not expose that service. |
| `at-capacity` | A tunnel limit was reached. |
| `upstream-unavailable` | The exposed service's own server did not answer. |
| `blocked` | The member is blocked here. With scope `session`, a whole session was refused. |
| `failed` | The attempt ended before it was admitted or refused. On a `closed` event: the open tunnel was cut short, by an error, a lost or silent peer, a side that stopped reading before everything arrived, or a deliberate end such as a block. |

It never holds an address, a port, tunnel bytes, a secret or text a peer chose freely. A name from
a peer is recorded only after it passes the rules for service names (1 to 16 lowercase letters,
digits and hyphens); otherwise the event has no name. A relay's claim about who is behind a flow is
not recorded, because nothing has proved it.

### Files and tamper evidence

`tunnel-log/` in the state directory holds up to 32 append-only files of up to 1 MiB, all
owner-only. The oldest is removed to make room. Each line is one JSON object carrying a sequence
number, the hash of the line before it and its own hash, as in the agent signing audit. A line cut
short by a crash is dropped. A line that was altered, or a gap, is reported by the reader and left
as it is, and recording goes on in a new file.

The hash chain has no key. It shows damage and careless edits. It does not stop a program running
as this computer's owner, which can rewrite the files or lift a block.

### Bounds under a flood

For each peer and direction:

- 64 events may be recorded one by one at once, and one more every 2 minutes;
- the first refusal of a kind (service, scope and outcome) is recorded, and repeats within the next
  15 minutes are counted and written as one line;
- past the first bound, every event is counted that way instead;
- at most 8 service names are counted separately, and the rest together without a name.

One peer therefore adds at most about 3,100 lines a day in one direction, however hard it tries.
At about 500 bytes a line, a member flooding without pause needs about three weeks to push out
older evidence, and no count is lost. Many members flooding together shorten that in proportion.

### Writing never holds up a tunnel

Events go into a queue of at most 1,024 entries under a lock that is never held during I/O. One
thread writes and syncs. If a write fails, tunnels continue, `supgang status` says since when and
why, and the writer tries again every 30 seconds. Queued events are kept meanwhile. When the queue
is full, further events are counted as lost, and a `lost` line gives the number once writing
works again. A stopping service gives the writer up to 2 seconds. A crash can lose what is still
queued and up to 15 minutes of counts.

### Reading

`supgang tunnel-log [--peer PEER] [--since WHEN] [--limit COUNT]` reads the files directly, with
the service running or stopped. `WHEN` is an age (`90m`, `24h`, `7d`) or an RFC 3339 time. The
output is oldest first, and says how many older records the limit left out and how many damaged
lines there are. Nothing is sent anywhere, and no peer or MCP client can read the record.

## Exposure changes end only their own tunnels

Removing or changing an exposure used to end every session on the computer. That reached far more
than the change, and an owner containing one member should not have to disturb the rest. The old
behavior guarded against a tunnel admitted under the old grant living on. Each tunnel now holds the
number of the grant it was admitted under, checks it again before it tells the caller that it is
open, and ends when that number is no longer in force. The number is read before the target, so a
change between the two reads leaves an old number, which the second check refuses.

## Alternatives considered

- **A root-signed, reversible suspension for the whole hive.** Useful, but it needs the root key and
  time to spread. The local block does not prevent adding one later.
- **Access lists per service.** They answer a different question (who may use what). This one is
  whether a member may talk to this computer at all.
- **One note per limit file.** Simpler to write, but no single place would then stop an older release,
  and the section in the settings has to know about both kinds of limit in any case.
- **Recording every attempt.** A peer could then erase its own history by making noise.
- **Extending the agent signing audit.** That audit must be on disk before a signature is released,
  so its writer blocks. A tunnel must not wait for the disk.
