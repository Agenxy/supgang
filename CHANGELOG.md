# Changelog

All notable project changes are recorded here.

## Unreleased

- Reach a restarted peer again within seconds. Recovery dialled one remembered peer per shared retry
  boundary in turn, so a peer whose session had just ended, and a computer that had just restarted,
  waited behind every switched-off member: minutes with the 15 s default interval. A peer whose session
  ends is now redialled at once, then 4, 12 and 28 s later, over its signed candidates in turn, before
  the round robin takes over again. At start, every remembered peer is dialled once at once, the most
  recently connected first, using at most half of the pending-session pool. These dials run beside
  the round robin and share its bounded pool, and no peer is dialled twice at once: a duplicate would
  spend the peer's per-address handshake allowance and get a later dial, such as the home path for a
  returning laptop, refused for up to 30 s. For the dials owed at start, when both computers may have
  just started, the one with the higher node ID waits one connect timeout first, so the preferred
  connection arrives alone instead of crossing a second one that would be replaced while tunnels start
  on it. A lost session is redialled at once from either end, since the peer may not have seen the loss.
- Keep a working session, and its tunnels, when a laptop leaves the network it was made on. Two computers
  at home can meet over their global IPv6 addresses, and QUIC carries that session to the laptop's next
  network if the laptop dialled it, but the next interface poll ended it because the home network was
  gone. Such a session to a global address is now probed once (at most 5 s, about 1 s from a LAN) and
  ended only if it does not answer. A session to a private address still ends at once.
- Return to the home network's direct path promptly. A laptop back home could start a session on the new
  network just before its interface poll, which then ended it as if it belonged to the network just left.
  The other computer had often begun or finished switching to it, so it backed off for a minute, or its
  redials were refused for up to 30 s. The poll now ends only the attempts begun on a network that is gone.
- Answer a tunnel opened just after a peer restarts within its setup deadline. A computer that still
  held its session to the peer's previous run admitted the new session only after the peer's first
  periodic contact sync, a retry interval (15 s by default) after the peer started, and held the new
  session's tunnel streams until then, so they failed with "the session to the peer failed during
  tunnel setup" after 5 s. The computer that initiates syncs now syncs as soon as a session starts,
  and streams it accepts no longer postpone its next periodic sync.
- Keep the working session while two computers settle on one connection. When both had dialled each
  other, the session in use could be ended before the other computer had switched, which cut tunnels
  and requests just started on it. It now ends only once the peer has proved the new one and had two
  seconds to switch, and a dial the peer has not answered is given up once a session exists.
- Let a computer that moves twice in quick succession reconnect at once. When it left while its peer was
  still settling on a new connection to it, the peer refused every connection from its next network for
  about 15 seconds. A connection that no longer answers now gives way.
- Pass on a gang name changed within a second of another change. The other members ignored the second
  announcement and kept the old name for up to five minutes.
- Notice within about 15 seconds that a peer vanished while a tunnel was still finishing on a replaced
  session. It took 45. An update notice no longer disappears briefly while a session is replaced.
- `supgang vault`, `sign`, `vault keygen` and `ssh-agent` now work on Linux, with the vault key in
  the computer's TPM 2.0 (part of #131). Supgang talks to the kernel's `/dev/tpmrm0` itself, with
  no new dependency and no native library. The key cannot leave the TPM, and there is no fallback
  to a file. What the TPM returns while a secret is read is encrypted between the TPM and Supgang.
  Messages tell apart no TPM, a TPM 1.2 or one without P-256, no permission to use it (with the
  group to join), a TPM with an owner password, and a TPM that was cleared or replaced. Supgang
  never clears the TPM, writes to its storage or changes its passwords.
  Weaker than on a Mac: no hardware can confirm that the owner is present, so the LMS roots are
  refused on Linux, and `supgang doctor` says so in a new `vault-hardware` check. A vault file
  copied from a Mac is refused on Linux, and the reverse, with a message that says which hardware
  sealed it. `--from-keychain` stays on macOS. Nothing changes on a Mac.
  **So far this was tested only on a software TPM 2.0**, in CI, not yet on a physical chip.
- `peers`, `fleet`, `status`, `doctor` and the MCP `fleet` tool point out a member this computer
  has heard nothing from for longer than a limit: no authenticated session and no newer, unexpired
  record signed by that member. The running service counts only its own running time in which this
  computer had a network (loopback, link-local and tunnel addresses are none), so a computer that
  was stopped, asleep, offline or just started does not report everyone at once, and changing the
  clock changes no count. The text says how long nothing was heard, never that a member is online
  or offline. The limit is twice the 6-hour record
  lifetime, 12 hours, unless `supgang config silence --after-hours N` (1 to 720) sets one for the
  fleet or, with `--member`, for one member; `--default` removes it. Members tagged `away` or
  `occasional`, blocked members and revoked members are never pointed out. JSON adds `silence` to
  each peer row, `silent_members` to `status` and the `silent-members` doctor check; no existing
  field changes. Nothing new is sent between computers. The counts and limits are kept in their own
  files, `member-silence.json` and `silence-limits.json`, which older releases never read: an older
  release starts with them in place and shows nothing about silence.
- Supgang now installs and runs on Linux as it does on macOS (part of #131), and CI proves it under
  real systemd with two accounts, SSH logins, ufw and firewalld.
  - `supgang init` and `supgang service install` work on a stock Ubuntu account,
    whose login makes folders such as `~/.config` writable by the account's group. **They used to
    refuse them** without naming the folder. Group write is accepted only when the group is the
    account's own and nobody else is in it. Any other folder that others can write to is still
    refused, and the message names it and the exact `chmod` command.
  - `supgang service status` no longer calls a running service `disabled-by-owner` because its
    systemd unit is not enabled, which is how `service install` leaves it. Only a masked unit is.
  - The service commands work in a shell without a login session, as under cron or `sudo -u`. If
    systemd runs nothing for the account, they say so and name the command that changes it.
  - `status` and `doctor` say when the service would stop at logout or not start before login, with
    the commands. On Linux, `doctor` has a new check, `platform-parity`, for what is weaker there
    than on macOS and has no such command.
  - Automatic address discovery leaves out the bridges of Docker networks, LXD, Incus, LXC,
    libvirt guests, VirtualBox and VMware.
  - `tools/setup_linux.py` starts Supgang at boot and opens its UDP port in an active ufw or
    firewalld. It shows its plan first, undoes its steps if one fails, and `--uninstall` undoes only
    what it did. `tools/setup_fleet.py` picks the setup by each computer's own system.
  - The `Install candidate` workflow also builds Linux for amd64 and arm64, for glibc 2.34 or newer,
    and CI runs the complete gate on arm64.
- A tunnel held across a session replacement no longer loses the end of a large transfer (#125).
  Finishing a stream only queues its last bytes, but a tunnel used to count as ended at once, so
  the replaced session, which drains until its last tunnel ends, could be closed while those bytes
  were still in flight. **Releases before the framed tunnel stream made such a reply end early and
  look complete:** the caller read an ordinary end of stream with bytes missing. Later releases
  reported a cut reply, but still lost the bytes, and an upload cut after the server had finished
  its reply still looked complete to the caller. A tunnel now keeps its slot until the peer has
  acknowledged every byte. A slow path that keeps acknowledging is never cut for being slow. If no
  acknowledgement at all arrives for 45 seconds (QUIC's own idle limit), the tunnel ends as a cut:
  its stream is reset, the caller gets an error, and the tunnel record shows it closed `failed`.
  Any tunnel that ends without both directions arriving whole is now recorded that way, not as
  `closed`. Revocation, blocking, unexposing and shutdown still end a tunnel at once.
- The framed tunnel stream now carries two end markers. The first says the peer's reply ended
  whole, and comes as soon as it did, whatever the caller is still doing. The second says that
  everything the caller sent, through its half-close, was acknowledged by the other computer's
  Supgang. That proves the other computer's Supgang received the bytes, not that the program
  behind it read them. `supgang connect` exits 0 only with both once its stdin has ended; without
  the second it exits 75 and says the reply arrived whole but the upload was not confirmed. If the
  reply ends while stdin is open with nothing to send, `connect` exits as before, which confirms only the reply.
  `supgang forward` resets a client that had finished sending when its upload was not confirmed.
  A reply cut short while the caller was still sending is now always reported as a cut: `forward`
  resets the client, where it could read as a clean end with bytes missing, and `connect` exits 75
  rather than 1. `forward` also resets a client whose tunnel could not be opened, and any
  unfinished connection when it is stopped. It gives a slow client time to read the end of a whole
  reply, and no longer keeps a connection open for an idle client whose tunnel is gone.
  Only the local stream between `connect` or `forward` and its own service changes; nothing
  between computers does, and no released version uses the framed stream.
- `supgang expose NAME PORT --only MEMBER` limits one exposure to named members, with `--unix` and
  `--identity-preamble` as before. `--only` takes the usual selectors, may be repeated up to 16
  times, and is resolved when the command runs; unknown, ambiguous and revoked members are refused.
  The members are saved by full node ID in `tunnels.json`; an exposure without `--only` is saved
  exactly as before. The target checks the caller's authenticated identity, the end-to-end one on a
  relayed session, before it connects to its server. A refused member gets the same answer as for a
  service that is not exposed, and the target's tunnel record logs it as `not-exposed` with its node
  ID. Changing the list ends the tunnels open under the old one. Re-running `expose` on a limited
  service without `--only` is refused; `--everyone` lifts the limit. `exposures` and its JSON list
  the members, and `status` names the limited exposures (new `limited_exposures` field). A limited
  exposure uses a new local control request, so an older service refuses it rather than dropping
  the limit, an older client cannot list or replace it, and an older release refuses to start on a
  saved limit.
- `status`, `doctor` and the MCP `status` tool warn when this computer's background service is
  stopped or cannot start, with the exact command that starts it: a launchd agent or the boot job
  that is disabled or not loaded, or a systemd user unit that is inactive, failed or masked. A unit
  that is not enabled, or a service that is not installed, is a note, not a warning. A manager that
  cannot be read in time, or without administrator rights, is reported as `unknown`, never as
  stopped. The check only reads the service definition and asks the manager at most two bounded
  questions, about three seconds in all for `status` and MCP. JSON adds `local_service`; doctor adds
  the `local-service` check; no existing field changes.
- `supgang service stop --hold "<reason>"` records that a stop is deliberate. Status then shows
  `held: <reason>, since <time>` instead of a warning, and `service start` removes the hold. The
  hold is kept in its own file, `service-hold.json`, which older releases never read, and the reason
  is never sent to peers.
- A manual `Install candidate` workflow builds the macOS `supgang` and `supgang-secure-enclave`
  executables for a commit already on main on a GitHub-hosted runner, and records their SHA-256 and
  a signature-independent code digest in its log beside a 14-day artifact. An owner can sign those
  bytes on their own computer, and `tools/macho_code_digest.py` on any computer shows that a signed
  file is the same build: re-signing changes only the signature and three size fields it ignores.
- Two computers on one LAN no longer leave it for global IPv6 when the LAN's round trip spikes for a
  few seconds. A session on a private path (LAN IPv4, unique-local or link-local IPv6) is now only
  replaced by an internet path once a probe shows the private path no longer answers, so a spike is
  ridden out on the LAN and a tunnel on it carries on. Either end applies this, so a pair with one
  older computer behaves the same. When such a move did happen and the IPv6 path then went silent,
  a tunnel still draining on the old LAN connection held off the return to the LAN for about two
  minutes; the LAN redial is now admitted in the next retry round (#83).
- A tunnel cut short no longer looks like a complete one. When the session, the peer or a policy
  change ends a tunnel before both sides finished, the peer's stream is reset rather than finished,
  and an exposed TCP server reads a connection reset rather than an end of stream. `supgang connect`
  exits 75 with a message on stderr, and `supgang forward` resets its local connection. These use a
  new local stream request that frames the peer's bytes (ADR 0006); the old request is unchanged
  and still served. A Unix socket target cannot be reset, so it still reads an end of stream and
  must frame its own protocol.
- `doctor` on a computer that has not joined a hive reports `not-joined` with the next step and
  succeeds, instead of reporting that its state failed validation. That covers a missing or empty
  state directory and one that holds only a valid request key from `join-request`. Damaged or unsafe
  state still fails as before.
- `peers`, `fleet` and the MCP `fleet` tool list revoked members that have no saved contact on this
  computer, which a computer that joined after the revocation never receives. They follow the rows
  by node ID, marked revoked, with the revocation list's serial for comparing computers. JSON adds
  `revoked_without_contact` and `revocation_serial`; no existing field changes.
- A revoked computer no longer makes a partial name or a small typo ambiguous. If a current computer
  matches loosely, revoked ones are left out. A revoked computer's exact name, tag, fingerprint or node ID
  still selects it, so commands refuse it as before, and two current matches stay ambiguous.
- Warn when an older copy of `settings.toml` or `blocked-members.json` is put back. While a limit is
  set, `owner-limits-written.json` records the SHA-256 of each as Supgang last wrote it. A file that
  differs is shown by `status` (new `limit_warnings` field), `blocked` (`saved_list_warning`) and
  `doctor` (`limit-files`), and at each start on standard error. It only warns, as settings may be
  edited by hand; the next change records the file. A whole state directory put back is not noticed.
  See ADR 0018.
- Add `supgang service replace`, which makes the running program the only release a stopped service can
  run. It installs the supervisor and the active release and removes the previous, staged, pending and
  fallback ones, so that neither a failed update nor `supgang update revert` returns to an earlier
  release. It asks first, or takes `--accept-no-way-back`, reports the digest of each remaining copy,
  works while the service is disabled, and starts nothing. If it is interrupted, Supgang does not start
  until it is run again.
- Supgang no longer starts if a limit its owner set has gone missing. While a member is blocked, or
  remote signing or relay serving is off, `owner-limits.json` and a `[limits]` section in
  `settings.toml` record it. If `settings.toml` or `blocked-members.json` then disappears, every way
  of starting the service refuses, and so do `block`, `unblock` and `config set`. The error names the
  file. If it cannot be restored, `--forget-lost-limits` on one of those commands starts again without
  the earlier limits. A running service refuses remote signing while its settings are missing. `status`
  has a new `limit_problems` field. See ADR 0018.
- Releases that do not know the `[limits]` section refuse to start while any limit is set, because they
  would ignore it. Relay serving turned off counts too. An automatic return to such a release after a
  failed update then leaves the service stopped. Lift every limit to let one start again.
- Add `supgang config set --remote-signing off`: this computer refuses every signature, new signing
  key and new SSH key that another member asks it for, and keeps using its own keys. It applies to
  the next request, works on any member, and is on by default. The caller gets the new error code
  `remote_signing_off`, and the refusal is recorded in the agent audit. `config` and `status` show
  the setting. See ADR 0011.
- `supgang run` with an unreadable `settings.toml` now says which file is wrong and how to recover,
  and every way of starting the service refuses it.
- `supgang sign --remote` and `supgang vault keygen --remote` now give their `--json` errors a stable
  `code` where one applies.
- Add `supgang vault limit-members`: permanently shorten the list of members an existing agent key
  signs for, keeping the key and its fingerprint. It cannot be undone, shows both lists, asks for
  confirmation, and refuses older vault files afterwards. Once used, earlier releases refuse the
  agent audit, so their agent keys stop signing. It refuses, and changes nothing, unless the audit has
  room for the whole change and for a signature after it. See ADR 0011.
- `supgang vault migrate-agent-policy` and agent key creation also refuse to start what the agent audit
  has no room to finish, and nothing else can use the room an interrupted change needs. Before, a full
  audit could leave such a key unable to sign for good.
- `supgang vault migrate-agent-policy` refuses a key that already had another policy, even with a
  vault file from before that policy.
- A refused `supgang sign --remote` now says that the signing peer's switch was not the reason.
- Refused member requests can no longer fill the agent audit and so stop this computer's own signing.
- Add `supgang block PEER`, `supgang unblock PEER` and `supgang blocked`: refuse one member on this
  computer only. It needs no hive root, is never signed or shared, and can be undone, unlike
  `supgang revoke`. It takes effect at once in a running service and at the next start in a stopped
  one. The member's sessions end, no new one is admitted in either direction or through a relay, and
  it is neither dialed nor used as a relay. Sessions and tunnels with other members are untouched.
  `peers`, `status` and the MCP `fleet` and `status` tools show it (`blocked`, `blocked_members`),
  and requests that would use it fail with the new code `peer_blocked`. The service does not start
  with a block list it cannot read. If a running service cannot save a block, the member is still
  blocked until the service stops, and the command fails with `block_not_saved`. See ADR 0018.
- Add `supgang tunnel-log`, this computer's own record of tunnels opened, closed and refused in both
  directions, and of blocked sessions, with `--peer`, `--since` and `--limit`. It is owner-only,
  hash-chained and at most 32 MiB, holds no address or content, and counts repeats together so a
  flood cannot push out older entries. A failing disk shows in `supgang status` as `tunnel_log` and
  never holds up a tunnel. See ADR 0018.
- Changing or removing an exposure now ends only the tunnels open to that service. Before,
  `supgang unexpose`, a new target or a new preamble setting closed every authenticated peer
  session on the computer, and with them tunnels to unrelated services. Each tunnel now holds the
  grant it was admitted under and ends when that grant does, including when the owner removes and
  restores the exposure at once, and no byte moves on it after the change is acknowledged.
- `supgang mcp` now notices when its binary has been replaced since it started, and answers every
  tool call with an error asking the client to reconnect instead of serving the old code's view. An
  MCP client keeps one server process for its whole session, so after an upgrade it could keep a
  server whose tool schemas no longer matched the running service, and `fleet` failed its own
  output schema.
- Never refuse a root operation as `root_operation_busy` because the previous one has only just
  replied. The running service freed its one root-operation slot after writing the reply, so a
  script running `name set` then `publish` could find the slot still held; it is now freed once the
  operation, its re-sign and the published snapshot are complete, before the reply is written.
- MCP `initialize` now follows legacy version negotiation: a client requesting a revision Supgang
  does not serve, such as 2025-06-18, gets the normal initialize result carrying `2025-11-25` and
  decides whether to continue, instead of a `-32022` refusal. A missing or non-string
  `protocolVersion` is still invalid params, and modern per-request `_meta` versions are checked
  as before. A 2025-06-18 client can use the tools: structured output and `outputSchema` date
  from that revision.
- Make the NC0 share ceremony tooling easier to rehearse, from lab-tech's dry run. `age-keygen` 1.3+
  defaults to post-quantum `age1pq1...` keys; the ceremony now names them ("post-quantum age1pq recipients
  are not supported; generate the identity with `age-keygen -pq=false`") instead of saying the recipient is
  too long, and identity files say the same for `AGE-SECRET-KEY-PQ-1...`. `lms-share-check-medium` with
  another medium's identity says which medium the identity belongs to, and an identity outside the receipt
  says so, instead of reporting a SHA-256 mismatch. Offline LMS commands no longer show the `--state-dir`
  they refuse in `--help`. ADR 0010's runbook uses `age-keygen -pq=false` and gains a macOS RAM-disk dry run.
- Give `--json` failures an optional, additive `code` in the `supgang.error/v1` envelope, so a
  consumer can tell this computer's busy or unreachable Supgang (`service_unresponsive`,
  `service_busy`, `service_unavailable`, `local_state_invalid`) from an answer about the peer
  (`peer_unknown`, `selector_ambiguous`, `selector_invalid`, `peer_revoked`,
  `gang_name_removed`, `peer_record_unavailable`) without parsing messages. `resolve` never
  emits a peer code for a transient condition, so a busy local service can no longer make a
  consumer such as Remap evict a good cached record. `supgang --json capabilities` lists
  `error-codes-v1`. `connect` now picks its exit status from the class instead of the message
  text; tunnel refusal codes on the control socket are unchanged, and a busy or stopping service
  still answers stream requests without a code. The contract, including which codes keep and
  which evict a cached record, is in docs/integration/error-codes.md.
- `supgang fleet` is now an alias for `supgang peers`, named as the MCP tool is; before, it was read
  as a peer name and failed with "no known peer significantly matches". `fleet` is reserved against
  new local tags. A tag `fleet` saved earlier, or a gang name `fleet`, still routes through `resolve`,
  `connect` and `forward`.
- Add an unattended form of the NC0 product-root share ceremony for a network-less VM:
  `supgang lms-share-ceremony --unattended --recipient-a/-b/-c AGE_RECIPIENT --medium-a/-b/-c DIR --receipt FILE.json`.
  Each SLIP-39 share is wrapped to its medium's age X25519 recipient instead of a typed passphrase, so no
  terminal and no passphrase are needed; medium i gets only share i of each root. Before anything is wrapped,
  every 2-of-3 subset is recombined in memory and must give the 32-byte master and rebuild the published
  public key. The run writes a canonical JSON receipt and a text receipt (public keys, fingerprints,
  share-to-medium map with SHA-256, recipients, binary version and commit) and never a secret; any write
  failure removes everything the run wrote. Malformed, plugin, low-order and repeated recipients are refused,
  and without a terminal and without `--unattended` the command still refuses. The derivation is unchanged and
  already matched Labs KDF-SPEC rev 2. age X25519 is implemented in-tree on the existing `curve25519-dalek`
  5.1.0 (now a direct dependency), with no new crate. Recipients must be canonical u-coordinates, and
  duplicates are compared by canonical u-coordinate. ADR 0010 has the lab runbook and a custody-key policy.
- `lms-share-verify` takes `--age-identity FILE` once per `--share`, in order, for X25519-wrapped shares: each
  share is decrypted in zeroizing memory and never reaches disk, so restore needs no `age -d | age -p`
  pipeline. Identity files must be owner-only regular files holding exactly one `AGE-SECRET-KEY-1...` line;
  a group- or world-accessible, symlinked, malformed or mismatched identity is refused. Identity mode prompts
  for nothing and so runs without a terminal; the passphrase mode still requires one.
- `supgang lms-share-check-medium --medium DIR --age-identity FILE --receipt FILE.json` lets each custody host
  check its own unattended-ceremony medium with only its own identity and no terminal: both share files must
  match the receipt's SHA-256, open with that identity in memory, and parse as SLIP-39 shares with the
  receipt's identifier, this medium's member index and the 2-of-3 parameters. No share content is printed.
  The unattended receipt now records each share's public SLIP-39 identifier and member index. Identity
  backups never enter the ceremony VM.
- Keep the startup fallback connection open until the peer has also moved to the preferred one. Both
  computers dial at startup and each replaces the fallback when it admits the preferred connection; the
  first to do so closed the fallback while the other still relied on it, so that computer briefly reported
  the peer disconnected, and lost it outright if the path failed in that moment. The fallback now closes
  once the peer is seen acting on the preferred connection, or after the longest time the peer could still
  take to admit it. The same applies when a better path, such as a direct one replacing a relayed session,
  replaces a connection without tunnels. A tunnel the peer opened on the old connection before switching
  now drains to completion, under the usual drain bounds, instead of being cut off.
- Run `invite`, `publish`, `import`, `name set`, `advertise` and `unadvertise` through the running
  service instead of failing with "exclusive local state ownership failed" (ADR 0017, P1). The CLI
  validates and reads its owner-only files, the service re-validates and commits as state owner, and
  a join bundle or contact comes back in the bounded reply for the CLI to write owner-only, never over
  an existing path. One root operation runs at a time, and `relay grant` and `relay revoke` share
  that slot; a second is refused with the stable code `root_operation_busy`. `revoke` is never
  refused as busy: it waits its turn on the service loop. With no service running, the exclusive-lock path is unchanged; an older
  service gets an "update the service" error. Fix #85: a peer that becomes known or authorized while
  the service runs is dialled at the next shared retry boundary instead of waiting its turn behind
  every switched-off member, and `connect` calls a peer never connected since start "not yet
  connected" rather than "reconnecting". A `connect` from an older CLI does not know that message and
  fails at once instead of waiting; the CLI and the service ship as one binary.
- Add owner-assigned gang names (ADR 0014): `supgang gang-name set|remove` root-signs a DNS-label name
  for one member, `supgang gang-names` lists them, and the signed map reaches every running member over
  authenticated sessions. An exact gang name wins in `resolve`, `connect`, `forward` and MCP `resolve`; a
  removed name or one bound to a revoked computer is refused, never fuzzily matched elsewhere. Other
  selectors resolve as before. `peers`, `resolve` and MCP gain `gang_name`; `peers` is
  `supgang.peers/v7`. The MCP `resolve` peer may now be one character long.
- Build the member-relay data path (ADR 0016, part 2). After two failed retry rounds for an
  unreachable member, a member tries one relayed attempt through a directly connected member that
  holds a current grant, rotating among such members. The relay splices two authenticated streams
  (new stream kind 7) under the grant's byte-rate token bucket, with a 120 s idle timeout, a flow
  budget (the grant's `max_flows`, 4 per requester, 4 relayed inbound at a target), byte-rate
  shedding and a runtime-lag load guard. Every refusal is an explicit coded status, and a flow the
  relay ends is reset with its code. A and C run an ordinary end-to-end authenticated session over
  the relayed bytes, so the relay sees no plaintext and cannot impersonate either end. Direct
  attempts continue and a direct session replaces the relayed one. This part and part 1 must ship
  in the same release: relay-stream support is signalled by the part-1 grant announcement.
- `peers`, `status` and the MCP `fleet` tool label each connection with `route`: `{"kind":
  "direct"}` or `{"kind": "relayed", "relay": {"node_id", "name"}}`. A relayed connection reports
  no `remote_address`, which is now optional in the `fleet` output schema. `history` reports a
  relayed session's path as `relayed`.
- Add the owner's local relay opt-out: `supgang config set --relay-serving off` makes this computer
  refuse relay requests with `relay_disabled_locally` (status 10) even while it holds a grant. It
  applies at once, without a restart. Serving is on only while a grant exists; no remote input
  changes the switch. `supgang relay status` shows the setting, whether this computer serves now,
  and, while the service runs, live flow, shed and refusal counters. The switch is written to
  `settings.json` only when off; an older binary rejects a settings file that holds it, so turn it
  back on before a downgrade.
- `relay` is a reserved word and cannot be a local peer tag, since it names a subcommand. No
  existing tag used it.
- Add the root-signed member-relay grant (ADR 0016, part 1): `supgang relay grant PEER`,
  `supgang relay revoke PEER` and `supgang relay status`. A grant names one member, expires (30
  days by default, at most 366) and carries its own flow and byte-rate caps; no member relays
  without one. Members announce the grant serial in a datagram older runtimes ignore and pull a
  newer list on a new stream kind opened only toward announcing peers. The relay data path is
  specified in the ADR and not yet built.
- Never report a peer disconnected while its connection is being replaced. A read-only `peers` or `status`
  reply from the control snapshot could fall between the service closing a superseded connection and
  publishing its successor, and so showed no connection; the superseded connection now closes only after
  the snapshot that lists its successor is published.
- Add an opt-in caller-identity preamble per exposure (ADR 0015): with
  `supgang expose NAME PORT --identity-preamble v1`, the target writes one fixed `SGID` frame naming the
  authenticated caller's node ID and signed name before any caller byte, so a local server such as Remap
  can log and authorize by member. Exposures can now target a Unix socket with `--unix PATH`, owned by
  Supgang's user and not world-writable, with the server's credentials checked on every connect; it is the
  recommended target because any local process can forge a preamble on loopback TCP. `supgang exposures`
  shows each target and preamble setting, older `tunnels.json` files read as loopback with the preamble off,
  and `supgang --json capabilities` reports `caller-identity-preamble-v1`.
- Answer read-only local-control requests (`status`, `peers`, `resolve`, `exposures`) from a snapshot on a
  dedicated control thread, so they reply in milliseconds even while the service loop is busy with a
  network reset or a journal write. Remap's 5 s `resolve` intermittently failed with "Supgang did not
  answer for the peer in time". Changes still go through the service loop, over a bounded queue.
- Declare `active_tunnels` and `tunnel_limit` in the MCP `fleet` output schema. Since they were added to
  peer connections, MCP clients rejected every `fleet` reply from a computer with live peers; a test now
  fails when a connection field is missing from the schema.
- Relicense Supgang from Apache-2.0 to GPL-3.0-or-later, with a separate commercial licence from Agenxy for closed use (COMMERCIAL-LICENSING.md, NOTICE). Releases up to and including 0.1.0 remain Apache-2.0.
- Move `serde`, `serde_core` and `serde_derive` from the yanked 1.0.229 to 1.0.230, and `ecdsa` from the yanked
  0.17.0 to 0.17.1, which `cargo audit --deny warnings` requires.
- Move `serde_json` from 1.0.151 to 1.0.157 for RUSTSEC-2026-0649 (RawValue from Map skipped validation) and
  RUSTSEC-2026-0650 (stack overflow parsing a deeply nested Value).
- Allow up to 16 named loopback exposures per member (was 4), so a bench host can serve several product
  sites; `per_peer` and `total` still bound concurrent tunnels.
- Move `pin-project-lite` from the yanked 0.2.17 to 0.2.19, which `cargo audit --deny warnings` requires.

The corrective source reports version `0.2.0-alpha.21` so it cannot be mistaken for the published
`0.1.0` build that failed physical WAN acceptance. This version advances from the alpha.20
agent-keygen build accepted on the laptop and Solis.

- Move `curve25519-dalek` to 5.1.0 for RUSTSEC-2026-0620 (AVX-512 scalar multiplication). The FROST path stays on 4.1.3, whose affected backend exists only on nightly, so `supgang-core` now refuses a nightly compiler, `--cfg nightly`, and `RUSTC_BOOTSTRAP` until FROST releases on 5.1.0. The reviewed exception is in docs/security/dependency-exceptions.md.
- `lms-share-ceremony` no longer signs with the new NC0 product roots. It derives both public keys without a q=0 known-answer signature, so no product-root signature exists before stateful release-log custody is drilled. Its receipt schema is now `supgang.nc0-lms-share-ceremony/v2`: `known_answer_signature_sha256` and `next_q` are replaced by `signatures_made: 0`.
- Give local-control error replies a stable machine-readable `code` beside `message`, so local
  consumers such as Remap can tell a full tunnel budget or reconnecting peer (retry) from a
  revoked peer or refused service (final) without parsing English text.

- Report an exposed service whose loopback connect failed, for example because of a full listen
  backlog or file limit, as `upstream_unavailable` instead of as an unexposed service. Older peers
  still report it as a refusal.

- Apply a raised or lowered per-peer tunnel limit to peers that are already connected. Before,
  the limit was fixed when each peer session was made, so raising it needed a service restart.

- Add explicit, fingerprint-pinned migration of an existing unscoped Ed25519
  signing key to an immutable agent-purpose policy. Its public key and consumer
  fingerprint stay unchanged. A durable reservation precedes resealing, and a
  separate activation makes an interrupted migration inert and retryable.
  Migration never installs or changes a consumer pin.

- Let a current authenticated hive member request creation of a fresh, scoped agent-purpose
  Ed25519 key in the root vault without an owner terminal. Bind the canonical request to the
  member session and stream, spend a durable creation nonce, enforce the existing creation caps,
  and return only public key material. First-vault hardware preparation stays in memory; a key
  interrupted before its activation audit remains unable to sign. The service's state owner
  serializes activation with revocation and session replacement. Consumers still install their
  own exact purpose and context pin.

- Let a signed service running from an update slot use the owner-installed Secure Enclave helper
  when its slot has no sibling helper. Require an owner-only regular file, a valid code signature,
  the fixed helper identifier, and the same certificate requirement as the running Supgang binary.
  A helper beside a managed service receives the same checks. The installer gives the helper
  owner-only permissions, and code-signing subprocesses have bounded time and output.

- Add authenticated member-only agent signing, durable nonce replay refusal, bounded denial audit,
  and explicit root-authority guidance for local agent signing. The two-host physical acceptance
  passed for the alpha.19 signed artifact; remote creation's physical gate remains separate.

- Add `tools/recovery_key.py`, an offline owner-held Ed25519 recovery key for supgang-sign/v1
  anchors. Its seed is sealed with an scrypt-derived pad and HMAC-SHA-256, it prints only public
  material, and it signs the exact `supgang sign` frame. It is tested against RFC 8032 and the
  sign-v1 vector.
- Add a separate vault `ssh-ed25519` key kind and an owner-only local OpenSSH agent. The CLI
  exports only the public line and SHA256 fingerprint; selected keys sign through an audited,
  bounded socket protocol. Signing keys and SSH keys cannot cross their respective uses.
- Replace the MCP SDK and schema generator with a bounded local JSON-RPC
  server. The existing legacy and modern wire replies are preserved against
  captured client transcripts; the read-only tools keep their prior outputs.
- Pin the published netwatch 0.19.1 source with one Windows WMI dependency
  feature change. The offline repository gate checks the archive checksum and
  every vendored file, including both upstream licence texts.

- Add Mac-bound, non-exportable Ed25519 signing entries to the vault: interactive `vault keygen`,
  `vault public-key`, and audited context-bound `sign --sha256`. Existing secret entries remain
  readable; the sign-v1 vector includes exact Agenxy launcher artifact and framing bytes.

- When only the CLI is updated, an older installed service can still return one ambiguous
  setup-failure reply for either a refusal or a timeout. `connect` now retries that exact legacy
  reply within its existing 45-second deadline and exits 75 if it persists, so automation never
  mistakes a transient departed-path failure for a definite refusal (exit 3).
- Distinguish an explicit service refusal from a failed peer session during tunnel setup. A
  refused service exits 3 immediately; a stale or temporarily unavailable session is retried
  within `connect`'s existing 45-second setup deadline and exits 75 (EX_TEMPFAIL) if still down.
  A local service that is unavailable or unresponsive also exits 75. The binary-only
  `supgang --json capabilities` command advertises `connect-exit-codes-v1` for automation, with
  no state, service or network access. An older peer that drops an unexposed-service stream
  without an explicit refusal yields transient exit 75 after the 45-second deadline; newer
  peers return exit 3 immediately. A missed liveness probe during setup leaves an otherwise
  open session and its existing tunnels intact.
- Wait up to 45 s in `supgang connect` while the service reconnects the peer. After a wake or a
  network change the service needs 7 to 26 s to reconnect. During that time `connect`, and so an
  SSH `ProxyCommand` or a supervised SSH forward, failed at once with "the peer is not connected
  right now". It now prints one line to stderr and retries once a second. Any other refusal still
  returns at once. Setup, including that wait, takes at most 45 s from the start of `connect` to
  the first application byte: each wait for the service is cut to the time left.
- `supgang tunnel-limits` no longer resets limits that were left out. A bare `tunnel-limits`
  saved the defaults (4 per peer, 16 total, two hours), which quietly undid raised limits. It now
  only shows the limits, and each flag changes only its own limit.
- Add `supgang vault` (ADR 0009). It keeps the tokens that agents and tools need sealed to this
  Mac's Secure Enclave, so they stop prompting for keychain access.
  - `add` reads a hidden paste, stdin or one login-keychain item.
  - `run --env VAR=name -- PROGRAM` hands a secret only to that program's environment.
  - `get` writes to a pipe and refuses a terminal.
  - Every read is audited before it is released, without the value.
  - Any program running as the owner can read the vault. Telling one program from another waits
    for a stable code signature (ADR 0007).
  - `make install` now builds and installs the `supgang-secure-enclave` helper beside `supgang`.
- Move `rmcp` to 3.9.0 for RUSTSEC-2026-0457, -0461 and -0462. All three are in its HTTP and OAuth
  code. Supgang uses only the stdio server, so it was not exposed, but the audit gate denies every
  advisory. Use the renamed `ServerConfig` and `ClientConfig` types.
- Patch RustSec advisories: `quinn-proto` 0.11.19 (peer-triggered panics and memory growth),
  `rustls` 0.23.46, `rustls-webpki` 0.103.16, `crypto-bigint`, `ctutils`, and `tokio` 1.53.3
  (unsound `AsyncFd` constructors). Record the unmaintained-only `atomic-polyfill` advisory, reached
  through FROST, as an exact documented exception.
- Keep a session until its peer has accepted the replacement. One computer could judge a new path
  better on its own and retire the old session, which carried the tunnels, while the other refused
  the new path as a duplicate. The first then redialled every 15–30 s, and the old session died
  at the drain deadline or after missed contact exchanges. On 27 October this dropped a shared
  SSH master twice. A replacement now takes over only after a contact exchange over it succeeds.
  Until then the old session keeps its tunnels and exchanges, and a refused candidate backs off.
- Answer the supervisor while a refresh candidate awaits activation. The service re-verified both
  signed executables on every loop pass even with no update to deliver, which starved its control
  socket, so on 27 October a probation install was judged unhealthy and reverted.
- Hand streams a peer opens early on a replacement candidate to the session once it is accepted,
  and settle simultaneous replacement attempts on the canonical preferred direction.
- Keep established sessions when a service is newly exposed. Removing or repointing an exposure
  still ends them.
- On Linux, accept a protected path below a directory that carries only a default ACL. A default
  ACL shapes only children created later, which Supgang clears and checks. Ubuntu 24.04 sets one
  on `/home`.
- Keep a session, and every tunnel on it, through a stall. One contact exchange that missed its
  12 s bound ended the whole session, which on 20 October dropped the travelling laptop's SSH
  masters. A session now ends only after three consecutive failed exchanges or once its
  connection has closed. Each session records why it ended, shown in the connection history.
- Keep one fallback release at most. The store had kept a copy from every probation refresh.
- Judge a staged candidate even when the restart's own wait times out. A slow supervisor launch
  had ended the refresh before its reconnection check, which would have kept a release that cannot
  reach its peers. The refresh logs each stage with a timestamp, and an owner revert records the
  version it reverted.
- Never leave `supgang update revert` pointing at a release that failed. A probation refresh keeps
  a copy of the previous release outside the slots the supervisor prunes. After any revert, that
  copy becomes the previous release, or none is recorded. `supgang update status` shows what a
  revert would restore.

- Use model-based congestion control (BBR). Loss-based control collapsed a tunnel to about
  35 kB/s at 150 ms on networks that drop a few percent of UDP.
- Refresh to a newer release under probation. The installed supervisor judges the candidate's
  health, and the refresh returns to the previous release if no previously connected peer
  reconnects within two minutes. The outcome is reported by `supgang update status`.
- Keep a bounded, address-free history of connections made and ended, shown by `supgang status`.
- Report each connection's round trip, congestion window, loss and MTU in `supgang peers --json`.
- Retire a connection whose path went silent once a probe confirms it is gone. Keepalives are now
  every 5 s, so a network left without any local sign is noticed well before the idle timeout.
- Wait up to 10 s for an owner's command and say when the service did not answer in time. Name
  why a tunnel was refused and what to do.
- Probe a registered connection when its peer authenticates over a new path, and prefer a
  directly attached path, so roaming and returning home reconnect within seconds.
- Add `supgang forward`, a loopback-only TCP listener carried by service tunnels.

- Restrict MCP `initialize` to 2025-11-25; reject modern revisions with the legacy-only
  supported list while preserving stateless 2026-07-28 requests and dual-era discovery.
- Keep anchor-mode peers in synchronized outbound recovery instead of making them receive-only.
  This preserves the relay-free chance of crossing compatible NAT and firewall topologies.
- Allow macOS installs to apply an explicitly selected owner-controlled code-signing identity.
- Reject macOS update slots that do not satisfy the active installation's approved designated
  requirement, and validate that boundary again at activation and supervisor handoff.
- Correct macOS login startup to use the Aqua session. Legacy Background registrations are
  reported as requiring repair because they did not restore after reboot.
- Add reviewed owner setup for a system boot job that runs as the ordinary owner, with
  explicit approval of the verified supervisor and runtime in the macOS firewall.
- Observe a new runtime instance before completing unattended restart. Preserve the approved
  signing identity during local refresh and bound interrupted update probations across reboot.
- Refresh an installed service's executable and active slot without replacing its endpoint,
  anchor, or router-mapping settings.
- Preflight background-manager restart readiness before arming an update, disarm a pending update
  after a failed restart, and reject or clear stale slots so an install cannot roll backward later.

### Added

- Embed Supgang product metadata in the macOS command, explicitly name blocking
  worker threads and Linux service metadata, and test the built executable's identity.
  Replace default-named transport certificates once while preserving membership
  keys and settings. This development cutover changes certificate pins and the
  transport storage format; see `docs/product-identity.md` before fleet deployment.

- Correct the isolated threshold prototype after security review: durable
  recovery-generation authorization locks, chain policy before nonce issuance,
  persisted reviewed-tip/role bindings, key separation after succession, and
  reserved fork evidence at capacity. Add retired-root halt and subordinate-CA
  negative confinement fixtures. Session-store format 2 rejects old format 1
  rather than guessing missing authorization history; protocol pins are unchanged.
- Add the isolated ADR 0004 threshold-root library prototype with pinned FROST
  3.0.0 DKG, canonical steps, durable signing-session locks, ordinary Ed25519
  aggregates, planned and recovery succession, and typed device control proofs.
  Shares are disposable file-custody test material held in memory; there is no
  CLI, network or live-service integration. FROST 3.0.0 refuses threshold-one
  DKG; the prototype reports that limit explicitly. See
  `docs/architecture/threshold-package-4.md` for test evidence and ADR conflicts.
- Add standalone certified-key and authority-manifest v1 library types with canonical CBOR,
  P-256/Ed25519 possession proofs, durable revision reservation, bounded lifetime id history,
  revocation and epoch checks, and freshness/equivocation verification against test identities.
  This package does not connect authority to endpoint records, the CLI, the service or the network.
- Add the ADR 0003 P-256 browser-anchor profile and isolated Rustls/WebPKI confinement probes.
  Record the verifier's acceptance of a leaf through a subordinate CA despite anchor pathLen 0;
  the profile is not claimed to enforce a one-level hierarchy on this verifier.
  See `docs/architecture/authority-package-2.md` for encodings, tests and acceptance limits.
- `supgang resolve` answers for this computer as it would for any member, from the record the
  running service signs (its expiry, addresses and advertised services included), so a Remap
  name routed to a service on this computer (`supgang://<this computer>/<service>`) reaches it
  here too. The computer's own row is among those a selector is read against. Without the
  service running there is no signed record, and the answer says so as before.
- Added signed service advertisements (ADR 0002): `supgang advertise NAME PORT --key-pin HEX` and
  `supgang unadvertise NAME` record, in the owner-only profile beside the computer name, up to
  four services this computer runs; the next signed endpoint record (protocol version 3, its own
  signature domain) carries them, and `peers`, `resolve`, and the MCP tools return them as
  `services` (`supgang.peers/v6`, `supgang.resolve/v5`). Supgang carries the claim and never
  dials the port. Records at versions 1 and 2 keep verifying, and a member that advertises
  nothing keeps signing version 2, so an upgrade alone changes nothing older members see; a
  member that advertises signs version 3, which a member that has not upgraded rejects whole,
  so advertise once the fleet has upgraded.
- Added explicitly owner-enabled renewable UDP port mapping through PCP or NAT-PMP in automatic
  endpoint mode, with global-address validation, rate-limited signed updates, explicit unverified
  provenance, network-change replacement, default-off policy, and best-effort orderly lease deletion. UPnP is
  disabled because its unauthenticated discovery can redirect the client to another LAN service.
- Added live connection, router-mapping, and Internet-path status to the CLI, local control API, and
  MCP output. Saved signed addresses are no longer described as fresh when no session exists.
- Added native per-user background service management through launchd on macOS and systemd on
  Linux. Installation starts the service, waits for its authenticated local control channel, keeps
  ordinary output disabled, and preserves identity and peer history on removal.
- Background-service installation accepts a validated owner-only endpoint file for networks where
  the user manages a firewall opening or port forward but the gateway offers no automatic mapping
  protocol.
- Added authenticated peer-assisted UDP traversal. A connected member can exchange the source
  sockets it directly observes for two other connected members, after which both targets attempt a
  direct QUIC path from the service socket.
- Added an explicit user-owned anchor role through `supgang anchor` and
  `supgang service install --anchor`. It retains at most 64 authenticated neighbors for signed
  record exchange and direct-path coordination without becoming a hosted service or traffic relay.
- Added a bounded, local standard-I/O MCP server with read-only `fleet`, `resolve`, and `status`
  tools, exact 2025-11-25 and 2026-07-28 protocol support, structured output schemas, and explicit
  safety annotations.
- Added file-carried and authenticated-peer-carried TUF updates with explicit local root pinning,
  persistent metadata rollback state, exact platform targets, bounded streaming, content-addressed
  owner-only slots, and stable JSON status.
- Persisted the latest verified TUF root as the next trust anchor before target staging, retained
  one protected previous generation, and rejected bootstrap-key revival after a legitimate
  rotation.
- Made root-authorized peer updates durable across temporary disconnection and service restart.
  At most four exact prepared bundles are retained for 24 hours, protected from outbox eviction,
  re-authorized only after an authenticated peer reconnects, and removed after acceptance,
  rejection, revocation, or expiry.
- Added a protected A/B supervisor for launchd and systemd service installations. It retains the
  last known-good payload, requires a candidate to remain locally healthy through a probation
  window, and rolls back failed candidates without replacing the supervisor itself.
- Recorded a redacted two-physical-host macOS run covering enrollment, direct authenticated QUIC,
  signed-record convergence, bilateral restart recovery, contact tamper rejection, and address
  privacy.

### Changed

- Reclassified 0.1.0 as a failed wide-area acceptance: it passed local-network two-host validation
  but did not reconnect Laptop A and Home B after Laptop A moved to an outside network.
- Prioritized user-owned relay and gateway-mapped candidates over global-looking virtual-interface
  addresses when a peer is not on an attached local prefix.
- Excluded tunnel, container, peer-to-peer, and virtual bridge interfaces from automatic address
  publication. Deliberately selected overlay addresses remain available through `--endpoints`.
- Replaced address-bearing `publish` and `run` arguments with one bounded owner-only endpoint
  configuration file, and removed the listen address from ordinary startup JSON.
- Route selection now checks the laptop's current physical-network address families before calling
  a peer address preferred or spending a retry on it. Signed but unusable addresses remain visible
  and are described as unavailable from the current network.
- Up to four ranked candidates are raced with 125 ms spacing. Bilateral recovery uses hive-aligned
  wall-clock windows. Both disconnected sides now probe every window; candidate rotation prevents
  a failed prefix of addresses from starving later candidates.
- Both endpoints now retain the same authenticated reverse-direction connection as a fallback. A
  preferred connection can deterministically replace it during simultaneous dialing, and outbound
  fallback connections remain usable for a user-owned anchor.

### Security

- Split unauthenticated inbound work from the reserved outbound recovery pool, capped Quinn's
  pending handshakes and buffer memory, added IPv4 and IPv6-prefix admission windows, and made peer
  connection teardown cancel every sibling listener even when the event queue is saturated.
- Moved duplicate and capacity admission ahead of all peer-driven durable mutations. Authenticated
  public-address updates are coalesced and limited to four per five minutes.
- Added atomic authoritative-state compaction with a device-signed snapshot checkpoint, bounded
  peer-directory equivocation evidence, and restart tests from a near-full journal.
- Bound offline enrollment to the separately confirmed joining node and hive identities before any
  mutation.
- Background services now execute an owner-only protected copy of the installed binary and reject
  replaceable ancestor directories for state, executable, service-definition, and endpoint paths.
- Secret-key loads now read through exact fixed ceilings and clear the temporary identity and
  transport-key buffers immediately after decoding; trailing growth fails closed.
- Router mapping is isolated behind one module and accepts only globally routed results. A mapped
  address remains explicitly unverified until an authorized peer completes pinned TLS and mutual
  device authentication.
- RustSec continues to deny every vulnerability, unsoundness, yanked crate, and maintenance warning
  except the documented `RUSTSEC-2024-0436` notice for the stable compile-time macro used by Linux
  `netlink-packet-core`.
- The dependency licence gate allows BSD-2-Clause and one exact MPL-2.0 exception for the UPnP
  client's `attohttpc` 0.30.1 dependency. MPL notices and covered source availability are explicit
  release obligations.
- MCP request, response, and structured-result sizes are independently capped. Offline MCP reads
  use validating snapshots that never create or repair durable state, and the server exposes no
  HTTP listener, authentication token, subprocess bridge, or network client.
- Protected artifact reads now open nonblocking and no-follow before validating metadata, so FIFOs
  and other special files fail closed instead of stalling a command before validation.
- Safe owner-only stale control sockets now mean the service is stopped, allowing offline commands
  to read state after an unclean service exit without weakening socket ownership checks.
- Endpoint configuration rejects unsafe permissions, symlinks, unknown fields, duplicates, invalid
  address classifications, and candidate sets beyond the eight-entry protocol ceiling.
- Owner-declared gateway forwards retain `mapped` provenance instead of masquerading as direct
  interfaces, preserving their higher retry priority and accurate Internet-path status.
- Mapped endpoints are rejected when the service listens only on loopback, and compact output never
  marks an address preferred when the current physical network cannot route its address family.
- Peer-assisted traversal frames are canonical and capped at 256 bytes. They are accepted only on
  mutually authenticated sessions, rate-limited per connection, and cannot change durable state.
  A received offer schedules at most one attempt after a recent local recovery choice for that
  stable peer, only globally routed sockets enter the attempt scheduler, and the attempt still
  requires the signed transport pin and mutual device proof.
- Authenticated revocation frames are intake-paced, and long-lived connection supervisors are
  tracked and canceled with the service instead of being detached from shutdown accounting.
- Remote updates are authorized by the hive root for one authenticated issuer, receiver, bundle
  digest, exact length, durably single-use nonce, and short validity window. The receiver treats the peer as an untrusted courier and
  independently enforces its separate TUF root, expiry, threshold, target hash, platform, executable
  format, and monotonic version policy. Update transfer and state mutation are serialized across
  peers and processes, with bounded inbox, outbox, metadata, target, stream, and slot resources.
- Remote update receipt now verifies and stages only; activation requires a separate local owner
  command. Fair admission follows short authorization preflight, body transfer does not hold the
  update lock, and temporary receiver failures preserve the sender's durable queue.
- Protected files and directories now reject non-owner extended ACL grants through descriptor-based
  macOS and Linux checks, and new protected objects have inherited ACL state removed before use.
- Authoritative journals now maintain a durable checksummed head witness that detects committed-tail
  truncation. Whole-state snapshot rollback still requires an external monotonic witness.

## 0.1.0 - 2026-08-16

### Added

- Rust 2024 workspace, Apache-2.0 licence, exact dependency pins, and typed repository gate.
- Stable hive and device identities with domain-separated Ed25519 roles.
- Recipient-generated offline join requests and root-signed membership bundles.
- Canonical bounded endpoint, contact, session, gossip, and revocation protocols.
- Crash-safe authoritative journal, exclusive state ownership, and atomic peer-cache compaction.
- TLS 1.3 QUIC transport with certificate pins, disabled 0-RTT, exporter-bound mutual
  authentication, deterministic connection direction, and strict resource limits.
- Foreground macOS and Linux service with graceful signal handling and an owner-only local control
  socket.
- Direct signed contact bootstrap, bounded peer reconciliation, exact-node resolution, and
  authenticated global-source observation.
- Permanent monotonic device revocation with immediate acknowledged notice, disconnect, target
  persistence, and restart refusal.
- Versioned JSON for automation and address-redacted ordinary peer status.
- Repository-backed architecture, prior-art research, threat model, security policy, and CI.

### Known limitations

- No automatic LAN rendezvous, NAT hole punching, router mapping, or owned relay.
- No native key store, root recovery, generation recovery, or external rollback witness.
- No service package, GUI, manpage, or completion bundle.
- Live multi-process acceptance is complete on macOS only in this snapshot.
