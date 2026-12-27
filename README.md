<img src="docs/icon.svg" width="72" height="72" alt="">

# Supgang

Supgang keeps track of where a person's own computers currently are. It gives each computer a stable
cryptographic identity and lets authorized members exchange fresh, signed network addresses even
when the addresses themselves change.

Supgang has no account, telemetry, public discovery service, DNS publisher, vendor relay, remote
kill switch, or required server. Strict operation uses only the computers and network paths the
user supplies.

Status: failed wide-area acceptance. Version 0.1.0 exchanged signed addresses on one local network,
but it did not reconnect Laptop A and Home B after Laptop A moved to an outside network. That
release therefore does not satisfy Supgang's primary use case. The redacted failure record is in
[the WAN acceptance report](docs/validation/2026-08-17-wan-acceptance-failure.md).

This unreleased tree adds owner-enabled local-router mapping, raced address attempts, synchronized
bilateral recovery, authenticated peer-assisted UDP hole punching, an explicit user-owned anchor
mode, honest live connection status, and native per-user background service management. Those
changes are not accepted until installed builds reconnect Laptop A and Home B from separate
networks. Native key stores, topology health, an owned control relay, and the production release-key
ceremony remain later work. Do not treat the current source or 0.1.0 as a production remote-access
guarantee.

## What works now

The service tunnel in this working tree passed [installed physical LAN acceptance](docs/validation/2026-10-06-service-tunnel-lan-acceptance.md).
Separate-network acceptance passed on 2026-10-13. It is opt-in:
on the destination, `supgang expose ssh 22` grants authenticated hive members access only to
that named IPv4 loopback service. `supgang connect solis ssh` carries application bytes on stdin and
stdout through the existing authenticated QUIC connection. SSH still checks its own host key and
user credentials. `supgang unexpose ssh` removes the grant and ends the tunnels open to
it; peer sessions and tunnels to other services stay up. No public TCP SSH port or arbitrary destination proxy is added.
For an SSH `ProxyCommand`, `connect` exits 0 after a completed tunnel, 75 when the peer session
or local service is temporarily unavailable after its bounded 45-second setup wait, and 3 for a
peer refusal or misconfiguration. It keeps the reason on stderr. `supgang --json capabilities`
reports the binary-only `connect-exit-codes-v1`, `caller-identity-preamble-v1` and `error-codes-v1`
capabilities without reading state or contacting a service; automation can use it to distinguish
these contracts from older builds of the same version. With `error-codes-v1`, a `--json` failure
carries a stable `code` beside its message ([error codes](docs/integration/error-codes.md)).
`supgang expose NAME --unix PATH` targets an owner-only Unix socket instead, and
`--identity-preamble v1` makes the target write one fixed frame naming the authenticated caller
before any caller byte ([ADR 0015](docs/architecture/0015-caller-identity-preamble.md)). Any local
process can forge that frame on loopback TCP, so authorize by it only on a Unix socket.
`--only MEMBER`, repeatable up to 16 times, limits an exposure to the named members; every other member is
answered as if the service were not exposed, and the attempt is recorded. The members are saved by node ID
when the command runs, so a member that joins later is not admitted. Re-exposing a limited service needs
`--only` again, or `--everyone` to open it to every member; changing the list ends the tunnels open under
the old one.
`supgang exposures` lists named exposures, their preamble setting, member limit and tunnel limits without changing policy;
`supgang --json exposures` emits the versioned `supgang.exposures/v1` schema. It reads the
running service when available and protected saved state otherwise. The listing omits peer
addresses and owner-mapped endpoints. If the saved total differs from the running admission
ceiling, it reports both until the service restarts.

For clients that need a TCP port rather than stdin and stdout, such as a browser,
`supgang forward 14331 solis preview` listens on 127.0.0.1:14331 on this computer and carries each
connection through its own stream to the peer's `preview` service. It listens only on loopback,
admits at most 32 connections at once, closes a connection whose stream the peer refuses, and runs
until Ctrl-C.

Defaults are four concurrent tunnels per peer, sixteen total, and a two-hour idle timeout; the
per-peer ceiling is 64, for tools that keep many SSH connections open at once.
`supgang tunnel-limits --per-peer 4 --total 16 --idle-seconds 7200` sets bounded owner policy. A
changed per-peer or idle limit applies to new tunnels at once, including on peers already
connected; a changed total applies after the service restarts. Active transfers have no fixed lifetime cutoff; verified fresh endpoint
records may renew the same device, transport key and generation before existing authority expires.
Revocation and membership expiry still end that authority. A changed transport key or generation
cannot renew the session and requires a new handshake.

For an owner-configured IPv4 UDP forward, write its public socket to an owner-only file and run
`supgang endpoint add-mapped --from-file /private/path/endpoint`. The running service signs and
gossips this declaration. `supgang doctor --peer solis` reports signed public endpoint presence and
expiry without claiming WAN reachability. See the [service tunnel design](docs/architecture/0003-opt-in-service-tunnels.md)
for limits, router prerequisites and acceptance still required.

`supgang relay grant pro` lets one named member relay traffic for other members, for `--days`
(default 30) with `--max-flows` and `--max-mbit` caps; `supgang relay revoke pro` removes it and
`supgang relay status` shows every grant and whether it is current. Only the hive root holder can
grant or revoke. No member relays without a grant. The root-signed grant list spreads to every
member over authenticated sessions. When a member stays unreachable for two retry rounds, another
member tries one relayed attempt through a connected, granted member; the two ends still run their
own end-to-end authenticated session, so the relay sees no plaintext. `peers` shows such a
connection as `relay pro (relayed connection)`. A granted member's owner can refuse relaying with
`supgang config set --relay-serving off`. See the
[member relay design](docs/architecture/0016-member-relay.md).

- One self-certifying hive root and stable Ed25519 identity per computer.
- Recipient-generated, proof-of-possession join requests. A private device key never leaves the
  computer that created it.
- Root-signed, expiring membership certificates and permanent root-signed device revocation.
- Canonical, size-bounded CBOR for memberships, invitations, endpoint records, gossip, and
  revocation snapshots.
- Crash-safe sequence reservation and checksum-framed journals with a durable head witness,
  committed-tail rollback detection, corruption refusal, exclusive ownership, and atomic
  peer-cache compaction.
- TLS 1.3 QUIC with a signed certificate pin, disabled 0-RTT, channel-bound mutual application
  authentication, bounded streams, and small authenticated anti-entropy pages.
- Automatic active-interface discovery for private local, global IPv4, and global IPv6 candidates,
  with live interface-change detection and an owner-only explicit configuration override. Tunnel,
  container, peer-to-peer, and virtual bridge interfaces are excluded from automatic publication.
- Explicitly owner-enabled renewable UDP router mapping through PCP or NAT-PMP when the local
  gateway supports it. Mapping is off unless `--router-mapping` was selected.
  A scope-checked gateway result is rate-limited and advertised with unverified mapping provenance;
  it becomes peer-confirmed only after an authenticated connection reports the public socket. The
  lease is replaced after a network change or removed on orderly shutdown. UPnP is disabled because
  an unauthenticated LAN responder can redirect its HTTP discovery. Physical wide-area acceptance
  is still pending.
- Device-signed, bounded computer names derived from the operating-system hostname and replaceable
  by the user. Stable node fingerprints remain visible and authoritative.
- Authenticated peer observation of global source addresses. An observation is never accepted as a
  device identity or authorization by itself.
- Deterministic long-lived connection selection, hive-synchronized bilateral recovery attempts,
  tightly staggered candidate racing, graceful shutdown, and bounded root-signed revocation gossip
  over established links. Network handshakes run in fixed-size general and remembered-source task
  sets so a dead or hostile address cannot freeze local control.
- Members explicitly authorized as introducers can introduce two other currently authenticated
  members by forwarding only the source sockets they directly observe. Both computers use the same bound UDP socket for a
  simultaneous attempt. An offer is short-lived, single-use, and accepted only after that computer
  independently chose to recover the named peer. Only globally routed sockets are accepted, and an
  offer never becomes durable address state.
- `supgang anchor` and `supgang service install --anchor` turn an ordinary user-owned member into an
  always-on meeting point with a fixed 64-neighbor ceiling. Devices connect outward to it, exchange
  signed records through it, and use it to coordinate direct-path attempts. It is not a public
  service or a general traffic relay.
- An owner-only local Unix socket with same-UID peer checks, allowing `status`, `doctor`, `peers`,
  `resolve`, and `revoke` while the service owns mutable state.
- Native per-user background operation through launchd on macOS and systemd on Linux, with a
  protected owner-only executable copy, validated ancestor directories, bounded readiness checks,
  automatic restart, suppressed ordinary logs, and uninstall behavior that preserves identity and
  peer history.
- Sovereign signed updates carried by a file or an already authenticated peer. Each computer pins
  its initial TUF root through an explicit local command, persists rollback state, streams a bounded
  OS-and-architecture-specific target into an owner-only content-addressed slot, and independently
  verifies signatures, thresholds, expiry, versions, lengths, and hashes. A stable installed A/B
  supervisor keeps the last known-good payload and rolls back a candidate that cannot stay healthy.
  A peer is only a courier: the hive root authorizes one exact digest and length for one connected
  computer, while the separate TUF authority decides whether those bytes may run. Remote receipt
  only verifies and stages bytes. Only an explicit local `supgang update apply` can request A/B
  activation. There is no shell, arbitrary path, forced update, default Internet source, or vendor
  kill switch.
- A zero-argument fleet view with this computer, peer names, short fingerprints, and the most useful
  local and public addresses. Complete candidates and provenance remain one explicit command away.
  There is no background logging of secrets or peer addresses.
- Owner-only local peer tags, such as `home`, plus bounded partial and typo-tolerant lookup. Tags
  never replace, modify, or synchronize the peer's stable cryptographic identity.
- A configurable history of authenticated peer addresses. The default is 16 per peer, with a fixed
  supported range of 8 through 64. Old addresses are retry hints only and are never shown as current.
- A local read-only MCP server for Codex and other compatible agents. It supports the 2025-11-25
  lifecycle and the stateless 2026-07-28 protocol without an account, listener, hosted service, or
  subprocess bridge.

## The irreducible boundary

Supgang does not create information from nothing. If every remembered address is dead, every live
connection is gone, and no authorized computer remains reachable from another partition, there is
no path over which a changed address can travel.

The implemented guarantee is conditional:

> If an authenticated path survives across each relevant partition, newer valid endpoint and
> revocation records converge. If no path survives, Supgang retains signed hints and waits for a
> path to return.

This is why two computers behind one router are less resilient than computers across independent
sites. The implemented user-owned anchor and peer-introduction modes add paths, but they cannot
eliminate the same network cut. If two isolated computers both change to unknown addresses while no
third member is reachable, automatic recovery may have nothing to contact.

## Build and install

Rust 1.100.1 is pinned in `rust-toolchain.toml`. Direct Rust dependencies are exactly pinned and the
lockfile is committed.

```text
make check
make install
supgang --version
supgang --help
```

`make install` replaces the current source installation in `$HOME/.local/bin`, which should precede
package-manager paths in `PATH`. It uses Cargo's frozen mode and therefore does not refresh the
registry or download dependencies. Milestone acceptance uses this installed command from outside
the repository; invoking a binary in Cargo's selected output directory is build evidence, not
installation evidence.

On macOS, an owner-controlled code-signing identity can give successive local builds one stable
application identity without an Apple Developer Program subscription. Pass the exact 40-character
identity hash shown by `security find-identity -v -p codesigning`:

```text
make install MACOS_CODESIGN_IDENTITY=0123456789ABCDEF0123456789ABCDEF01234567
```

The signing identity must be that exact 40-character hash; Supgang's stable identifier is fixed and
cannot be overridden. If a background service was already installed, propagate the newly signed
bytes into its protected supervisor and active A/B slot, then verify the running service:

```text
supgang service refresh
supgang service status
```

`service refresh` preserves the installed service's endpoint, anchor, and router-mapping settings
exactly. Use `service install` only when you intend to choose those settings again.

Refreshing to a newer version is safe to do remotely. The new release runs on probation, and
the refresh restores the previous release by itself in two cases:

- the new release fails its health checks, or
- it cannot reconnect a peer that was connected before, within two minutes.

The refresh survives the end of the SSH session that started it, including one carried by
Supgang itself. After reconnecting, `supgang update status` says what happened. A rebuild at the
same version replaces the running release directly, with no probation, so do that only where you
can recover by hand.

A refresh keeps the release it replaces, so that you can return to it. To rule that out, stop the
service and make the new program the only release it can run:

```text
supgang service stop
supgang service replace
```

This installs the program you run it with as both the supervisor and the active release, and removes
the previous, staged, pending and fallback releases with their copies. It lists them first and asks
you to type `REPLACE`; without a terminal, add `--accept-no-way-back`. Afterwards it prints the SHA-256
of each remaining copy, and warns about any other `supgang` on your `PATH`. It keeps the service's
settings, works while the service is disabled, and never enables, loads or starts it. It applies the
same version and signature checks as a refresh.

If a replacement is interrupted, Supgang does not start until you run it again and it finishes. A
later update that fails returns to the release you installed this way.

The corresponding owner certificate must be trusted through an explicit local macOS approval.
This is separate from TUF release authorization. TUF decides which bytes are an authorized Supgang
release; the local code signature lets macOS recognize an approved program across updates. Every
macOS update target must retain the same approved designated requirement. Staging, activation, and
the supervisor all reject a target with an invalid or different macOS identity before execution.

A service started from an update slot can use the Secure Enclave helper installed by `make install`
in `$HOME/.local/bin` when no helper is beside that slot's executable. This fallback accepts only
an owner-only regular helper with a valid signature, Supgang's fixed helper identifier, and the
same signing certificate requirement as the running service. Install the signed helper on the
root-authority computer before using member signing from an updated service. A helper already
beside a managed service is subject to the same checks.

The crates.io `0.1.0` package is the failed WAN build described above. Do not use it to evaluate the
corrective source tree. After a corrected version passes the physical WAN gate and is published, the
registry install form will be:

```text
cargo install --locked supgang
```

The registry command uses Cargo's configured binary directory. Installation itself does not install
a background service, change the firewall, alter a router, create a TUN device, or contact a
Supgang service. `supgang service install` is the separate, explicit background-service step. When
automatic discovery runs with `--router-mapping`, the process asks only the attached local gateway
for a renewable UDP port mapping through PCP or NAT-PMP. UPnP is disabled because its unauthenticated discovery can
redirect clients to another LAN service. A scope-checked gateway-reported address is shared as a
rate-limited, unverified dial hint. It is reported as peer-confirmed only after an authenticated peer
independently reports the public socket. Supgang does not contact a hosted service.

Secure updates require the background service because its protected supervisor performs the
health-checked handoff. Before accepting any local or peer-carried release, each computer pins the
same reviewed initial root locally:

```text
supgang update trust ./root.json
supgang update status
```

An operator with a separately signed TUF repository can create a portable bundle and either stage
it locally or queue it for one peer. The background service retains at most four deliveries for 24
hours and retries when an authenticated connection becomes available:

```text
supgang update bundle --metadata ./metadata --targets ./targets \
  --target supgang-VERSION-OS-ARCH ./supgang-update.bundle
supgang update stage ./supgang-update.bundle
supgang update apply
supgang update send home ./supgang-update.bundle
```

The `send` command authorizes only that bundle digest, byte length, and peer. The receiver repeats
the full TUF verification and stages the candidate without activating it. The receiving owner runs
`supgang update apply` locally before the supervisor may try it. Supgang does not generate or hold release
keys. Agenxy's production threshold-key ceremony, reproducible multi-platform release artifacts,
and two-physical-host update acceptance remain release gates; temporary test keys are never pinned
into user state.

To run without installing:

```text
cargo run --locked --package supgang -- --help
```

## Create and join a hive

The examples below consistently use the platform-default state directory. If you select a custom
directory with `--state-dir`, use it on every command and in your MCP client configuration too.
The optional macOS boot-setup script requires the standard account-home location.

On the first computer:

```text
supgang init
```

On the computer that will join, create a request:

```text
supgang join-request ./computer-b.request
```

Carry that owner-only request file to the first computer. Authorize it there:

```text
supgang invite ./computer-b.request ./computer-b.bundle \
  --expect-node <NODE_ID_SHOWN_ON_COMPUTER_B>
```

Carry the new bundle back and install it on the joining computer:

```text
supgang join ./computer-b.bundle \
  --expect-hive <HIVE_ID_SHOWN_ON_THE_EXISTING_MEMBER>
```

Compare both full identifiers through a separate trusted channel, such as reading them aloud or
viewing the two screens together. Do not copy the expected value from the request or bundle being
checked. This confirmation prevents a replaced file from enrolling the wrong computer or silently
moving the joining computer into an attacker's hive.

Until `join` succeeds, `supgang doctor` reports `not-joined` and names the next step: `join-request`
or `init` on a computer with no state, `join` once a request was made. It succeeds in that case. Any
other state that does not verify, such as a damaged request key or an unsafe directory, still fails.

Artifacts are created with owner-only permissions and never overwrite an existing path. The request
and bundle are sensitive authorization material even though neither contains the joining device's
private key. Move or destroy them according to your own backup policy after the join succeeds.

## Name each computer

The default name is derived from the computer hostname. Inspect it or replace it before publishing:

```text
supgang name
supgang name set "Home B"
```

Names are signed human labels, not authorization identities. Supgang accepts portable ASCII names
and always shows a short stable fingerprint beside them. Duplicate names are allowed on the wire,
but ambiguous CLI selection fails closed and asks for the fingerprint.

## Give computers gang names

A computer's own name is a claim its device signs. A gang name is a name the owner assigns with the
hive root, identical on every member, so a service can be addressed as
`supgang+http://<gang-name>/<service>`:

```text
supgang gang-name set nas "Home B"
supgang gang-name set nas office-mac --replace
supgang gang-name remove nas
supgang gang-names
```

A gang name is a DNS label: 1-63 characters of `a-z`, `0-9` and `-`. One name names one computer,
and a computer holds at most one name; moving either needs `--replace`. Setting one needs the
computer that holds root authority, as `invite` and `revoke` do. Members learn the change over their
authenticated sessions. In `resolve`, `connect`, `forward`, and the MCP `resolve` tool an exact gang
name wins over every computer name, tag, and partial match. A removed name, or one bound to a
revoked computer, is refused rather than matched to anything else. See
[ADR 0014](docs/architecture/0014-gang-names.md).

## Advertise the services a computer runs

Other software on a member can be found through the same signed record: a short service name,
the port it listens on at this computer's addresses, and the SHA-256 of the TLS key it presents.
Like `name set`, a running service signs the change into its record at once; with the service
stopped it is saved and signed on the next start:

```text
supgang advertise dibs 4777 --key-pin <64 hex digits>
supgang unadvertise dibs
```

`supgang peers`, `supgang resolve`, and the MCP `resolve` tool return `services` beside the
addresses. An advertisement is a claim by the computer that signed it, bounded to four per record;
Supgang never dials the port, and a consumer that connects and finds the pinned key has exactly the
assurance Supgang gives about the computer's own transport. See
[ADR 0002](docs/architecture/0002-service-advertisements.md).

## Bootstrap direct contact

The current milestone intentionally requires one explicit initial contact exchange. On each
computer, publish a signed contact. Supgang discovers active non-loopback interface addresses
without contacting any network service and uses UDP port 44330 by default:

```text
supgang publish ./this-computer.contact
```

For explicit policy, create an owner-only endpoint file without putting addresses in process
arguments:

```text
{
  "listen": "0.0.0.0:44330",
  "candidates": [
    {"kind": "local", "address": "192.168.1.20:44330"}
  ]
}
```

Set the file to mode `0600`. Use `kind: "direct"` with `[PUBLIC_IPV6]:44330` only when the address
belongs directly to that computer. Use `kind: "mapped"` with `PUBLIC_IPV4:44330` when the gateway
forwards that UDP port to the computer. Then publish with the override:

```text
supgang publish ./this-computer.contact \
  --endpoints ./endpoints.json
```

Carry each signed contact to the other computer and import it:

```text
supgang import ./other-computer.contact
```

Install and start the per-user background service on each computer. Local interface discovery is
the default; gateway configuration is not changed:

```text
supgang service install
supgang service status
```

The installer copies the command to protected application storage using a fresh inode.
On macOS it refuses guarded paths for service state and endpoint files. Service status
reports manager enablement, manager and socket PIDs, and running/client versions separately.
An owner-disabled launchd job is refused without changing the owner's setting. On Linux,
installation starts the user unit but leaves login enablement and lingering unchanged.
See [Linux: start at boot, and the firewall](#linux-start-at-boot-and-the-firewall) for those.
See the [installation conformance record](docs/architecture/supgang-installation-conformance.md)
for the remaining verification limits.

On macOS, a normal user installation starts when that account signs in to the desktop.
An always-on home computer needs startup before login. For a default-state macOS installation,
review [the owner setup script](tools/setup_macos.py), then run it from the checkout:

```text
uv run --script tools/setup_macos.py --apply
```

The script asks macOS for administrator approval once, creates a system boot registration,
and approves the verified installed runtime in the firewall. The program still runs as its
ordinary owner, with owner-only state and control. The script preserves the previous login
registration for recovery and verifies an unattended restart. A real reboot and separate-network
connection must still be tested. Use `--stop` or `--uninstall` on the same script to disable boot
startup; `supgang service restart` and verified updates do not need administrator access.

For builds signed with a single self-issued owner certificate, add `--trust-certificate` with its
macOS identity fingerprint and `--certificate-sha256` with its SHA-256 fingerprint after reviewing
them. Commercial certificate chains are rejected by this owner-trust option. No Apple Developer Program membership is
required. Certificate trust is limited to code signing. This approval does not configure the router
or establish a public IPv4 path.

If startup migration fails, its previous startup configuration is restored where possible.
The separately approved certificate trust and firewall entries remain, and the script says so.
Recovery copies are kept outside directories that launchd scans. Physical signed-update
acceptance still needs a connection through the firewall after the runtime moves to a new slot.

### Linux: start at boot, and the firewall

After `supgang service install`, Supgang runs, but Linux stops it when you log out and does not
start it again after a restart. `supgang status` and `supgang doctor` say so and name the
commands. To do all of it at once, look at the plan and then apply it from a Supgang checkout:

```text
uv run --script tools/setup_linux.py
uv run --script tools/setup_linux.py --apply
```

Run it as your own account, without `sudo`. It does up to three things, prints each command before
it runs, and asks for the administrator password only through `sudo`:

1. `sudo loginctl enable-linger NAME`, so that your services start at boot and stay after logout.
2. `systemctl --user enable supgang.service`, so that Supgang is one of them.
3. If ufw or firewalld is active, it allows Supgang's own UDP port there (44330, or the port in the
   service's endpoint file). It never turns a firewall on, and it never edits nftables or iptables
   rules. If neither is active, it changes nothing and says what to add if you filter another way.

If a step fails, the steps before it are undone. `--stop` stops Supgang and keeps it stopped after a
restart. `--uninstall` undoes only what the tool itself changed: lingering that was already on, or
a firewall rule of your own, stays. It keeps the service; `supgang service uninstall` removes that.

- **A home directory that unlocks at login** (fscrypt, eCryptfs or systemd-homed) holds Supgang's
  program and keys, so nothing can start before that login. The tool then leaves lingering off and
  says so. A fully encrypted disk is different: it asks for its passphrase during boot, and
  Supgang starts after that.
- **Folders that your group can write to** are normal on Ubuntu. Supgang accepts
  them only when the group is your account's own and nobody else is in it. Otherwise it stops, names
  the folder and gives the `chmod` command.
- **Over SSH**, `~/.local/bin` is often not in `PATH`. Call `~/.local/bin/supgang`.
- **A TPM** that your account may not open is only reported. Only [the vault](#the-vault-on-linux) needs it.

`tools/setup_fleet.py --peer ACCOUNT@HOST` runs the setup on this computer and on one more over SSH.
It asks the other computer which system it runs and uses the setup for that one. The certificate
options are needed only when one of the two is a Mac.

A build for Linux that you did not make yourself comes from the `Install candidate` workflow, for
amd64 and arm64. It needs glibc 2.34 or newer (RHEL 9, Ubuntu 22.04, Debian 12, Fedora 35 or later). Linux
does not check who made a program, so compare its SHA-256 with the one in the workflow's log, then
put it in `~/.local/bin` with mode 0755 and run `supgang service install`.

On a trusted network, explicitly allow a PCP or NAT-PMP request to the attached gateway:

```text
supgang service install --router-mapping
```

If the home gateway does not support owner-enabled mapping, an owner-managed firewall opening or port
forward can use the same validated endpoint policy as foreground mode:

```text
supgang service install \
  --endpoints ./endpoints.json
```

The file must be an owner-only regular file. Its path, not its addresses, is stored in the native
service definition. This fallback does not detect a later change to a manually entered public
address; owner-enabled mapping, an authenticated surviving path, or user-owned rendezvous remains
necessary for that change to propagate.

For fleets that need a stable meeting point without changing every local router, run Supgang on one
user-owned computer that already has a reachable address, such as a small server at another site or
a server in the user's own cloud account:

```text
supgang service install --anchor
```

Foreground operation is `supgang anchor`. The anchor uses the same hive identity, signatures,
transport pinning, revocation, and private state as every other member. It participates in the same
bounded, synchronized outbound recovery rounds and accepts inbound sessions, but does not host an
account system, publish a directory, or relay general application traffic. The anchor itself still
needs one reachable path. That can be native
IPv6, an already-open public interface, an owner-enabled gateway mapping, or an owner-declared mapped
address. Supgang cannot make a machine with no reachable path into a rendezvous point.

Supgang checks available address families and prefers addresses on a directly attached network.
For example, an IPv6-only home address remains visible but is reported as unavailable when the
laptop is on an IPv4-only network. This check means the operating system can try the address; it is
not proof that NAT or a firewall will admit the connection. Only an authenticated peer session is
reported as connected.

The default macOS service runs in the owner's login session. The optional owner-approved boot
setup described above is required to start before login. The service restarts after a failure
and uses the exact Supgang binary and state directory selected during installation. On Linux,
staying active after logout needs lingering, as described above. Stop, restart, or remove only the background definition with:

```text
supgang service stop
supgang service restart
supgang service uninstall
```

`status`, `doctor` and the MCP `status` tool report a background service that is stopped, disabled
(launchd), masked or inactive (systemd), with the exact command that starts it. To stop it on purpose
without that warning, record a hold:

```text
supgang service stop --hold "moving house"
```

Status then shows `held: moving house, since <time>` instead. The reason is kept in
`service-hold.json` in the state directory and never leaves this computer. `service start`,
`restart`, `refresh` and `install` remove it once the service is running. A held computer is still
silent to its peers. On Linux, a unit that is not enabled and an account that does not linger are
reported as a note, with the commands: `supgang service install` changes neither.

Uninstalling the service does not delete the hive identity, peer history, tags, or settings. For a
temporary foreground session instead, use:

```text
supgang run
```

The `--router-mapping` option asks the current local gateway to map the listening UDP port through
PCP or NAT-PMP. Mapping changes are coalesced into at most four signed updates per five minutes, and status
remains `router-mapped-unverified` until another authorized computer independently reports the
public socket through an authenticated session. Mapping is disabled by default. Enable it only on
a network whose local gateway you intend to configure:

```text
supgang run --router-mapping
```

The explicit configuration remains available:

```text
supgang run \
  --endpoints ./endpoints.json
```

Both computers make bounded authenticated recovery attempts in every shared retry window when
they lack a live connection. The lower stable node identifier selects the preferred direction only
when duplicate connections must be resolved; it never suppresses the other computer's attempts. Both
ends retain a successfully authenticated reverse-direction connection as a fallback. If a preferred
connection later arrives, it replaces that fallback deterministically. This avoids simultaneous-dial
livelock without making recovery depend on one direction.

Inspect non-secret state:

```text
supgang
supgang status
supgang --json doctor
supgang peers
supgang peers --all
supgang tag "Home B" home
supgang home
supgang sol
supgang resolve home
```

The bare command and `peers` show this computer followed by every known peer; `fleet` is another name
for `peers`, matching the MCP tool. `connected` means an authenticated session exists now. `not connected` means Supgang has saved addresses but none has
produced a current authenticated session. The concise view shows one preferred address and, when
the preferred address is local, one useful public alternative. Secondary interfaces are collapsed.
`peers --all`, `resolve`, and JSON expose the complete current candidate set; the detailed human
view also shows security provenance.

A revoked member whose contact this computer never saved has no row of its own. `peers` still lists
it by node ID after the rows, as revoked, with the serial of the verified revocation list. JSON and the
MCP `fleet` tool carry the same in `revoked_without_contact` and `revocation_serial`, so two computers
can be compared: the same serial means the same revocation list.

`supgang PEER` searches signed computer names, local tags, shown fingerprints, and stable node IDs.
An exact match wins. A partial name or small typo returns every significant match, ordered by match
quality, so a fuzzy lookup never silently hides another candidate. Use `tag PEER TAG` to add a local
nickname and `untag TAG` to remove it.

`peers`, `status`, `doctor` and the MCP `fleet` tool point out a member this computer has heard
nothing from for more than 12 hours: no session and no newer record signed by it. Only time this
computer's own service ran with a network address counts, so a laptop that was asleep or switched
off does not report everyone at once. They say how long nothing was heard, not whether the member is
on. Members tagged `away` or `occasional` are never pointed out. Change the limit for the fleet, or
for one member, with:

```text
supgang config silence --after-hours 48
supgang config silence --after-hours 168 --member backup
supgang config silence --default --member backup
supgang config silence
```

The counts and limits stay on this computer, in `member-silence.json` and `silence-limits.json`.

Supgang remembers 16 historical authenticated addresses per peer by default. Change the bounded
retry budget for the next service start with:

```text
supgang config set --address-history 32
supgang config
```

`supgang config set --relay-serving off` stops this computer relaying for other members even when
it holds a relay grant; it applies at once.

`supgang config set --remote-signing off` refuses every signature, new signing key and new SSH key
that another member asks this computer for. This computer's own keys keep working for it. The
setting applies to the next request, and `supgang status` shows it. See
[Limit what other members can ask for](#limit-what-other-members-can-ask-for).

If `settings.toml` cannot be read, Supgang does not start, because the file may hold a limit you set.
The error names the file and says how to recover. The same goes for a missing file, once you have set
a limit. See [If a file of your limits goes missing](#if-a-file-of-your-limits-goes-missing).

Signed-contact history retains its original device signature and transport-key pin. Separately,
Supgang keeps a bounded, locally signed history of routes that completed fresh peer authentication.
A saved route must match the peer transport pin; a private route also requires the same local
interface address. That address is a network-context hint, not proof that the network is unchanged.
Both histories are used only for recovery attempts and never shown as current advertised addresses.
Raw introductions and unconfirmed reports do not become durable peer authority.

`local` means a private or non-global interface candidate. `public` means a direct globally routed
interface address, an address learned from an authenticated peer, an address returned by the local
gateway for Supgang's UDP port, or a user-owned relay. In the detailed view, `device-signed` means
the address is integrity-bound to that device's authorized key; it does not mean Supgang proved that
the address is reachable from the Internet.

When a private candidate is on one of this computer's attached IP prefixes, Supgang marks it
preferred. Outside that prefix, a user-owned relay or gateway mapping outranks peer-observed and
direct-interface candidates. This keeps a global-looking tunnel or virtual interface from
displacing the path the gateway explicitly opened. Other candidates remain visible and are retried
within fixed bounds. A direct public address can still be blocked by a firewall. A NAT public
address can come from the attached gateway's answer to a mapping request or from an authenticated
peer on the far side observing a connection. Supgang does not query a public IP service. Automatic
mode reserves room for the four most recent peer observations. When the computer's interfaces
change, Supgang removes the old gateway mapping and old public observations from its current signed
record, probes the new local gateway, and publishes the resulting candidate set within the
mapping-update rate limit. Other peers retain older signed records only as bounded recovery hints.

After contact, the reached peer observes the caller's new public source address, the caller signs a
fresh endpoint record, and normal gossip carries that record to other reachable members. This still
requires at least one remembered address or surviving authenticated path to work. NAT, CGNAT, a
firewall, or a complete network partition can make every remembered address unreachable. If both
members are connected to a third member, that member can exchange their directly observed sockets
for a synchronized UDP attempt. A reachable user-owned anchor makes that path predictable. Hard
NATs, blocked UDP, or simultaneous loss of every known edge can still defeat direct reconnection;
Supgang has no third-party service that can bypass that cut.

`resolve` accepts a gang name, computer name, local tag, significant partial match, fingerprint
prefix of at least eight characters, or the full node ID. An exact gang name is tried first; a
removed gang name, or one bound to a revoked computer, is refused rather than matched to anything
else. Selection fails when multiple peers match. It returns
addresses only while the signed record is fresh, non-conflicting, and non-revoked.

## Use Supgang from an MCP client

Supgang exposes three bounded, read-only tools over newline-delimited standard I/O:

- `fleet` returns this computer and every known peer with complete signed address candidates;
- `resolve` selects one peer by gang name, name, local tag, significant partial match, shown
  fingerprint, or stable node ID;
- `status` returns the local identity and service state without returning secret keys.

Register the installed binary with Codex:

```text
codex mcp add supgang -- supgang mcp
codex mcp get supgang
```

The server supports MCP 2026-07-28 statelessly and 2025-11-25 through `initialize` followed by
`notifications/initialized`. These entry paths are not interchangeable: `initialize` selects
legacy semantics, and, as legacy version negotiation requires, answers any other requested
revision (2025-06-18, for example) with `2025-11-25`, leaving the client to continue or
disconnect; only a missing or non-string `protocolVersion` is refused. A modern request naming an
unsupported revision in `_meta` is refused with `UnsupportedProtocolVersionError` (`-32022`).
Modern clients use `server/discover` and
self-contained per-request `_meta`; discovery reports both supported revisions. A modern
`tools/call` needs no preceding `initialize` or discovery request.
Tool lists use JSON Schema 2020-12 and advertise explicit
read-only, non-destructive, idempotent, closed-world annotations.

`supgang mcp` opens no network listener and makes no public request. Each process serves one client
over its inherited standard input and output. Requests are capped at 16 KiB, responses at 256 KiB,
and structured tool values at 96 KiB. Offline reads validate immutable snapshots and do not create,
append, truncate, or repair state. When `supgang run` is active, the MCP process uses the protected
same-user local control socket.

MCP clients may send tool results to a model or another system according to their own configuration.
Supgang does not control that destination. Peer addresses and stable identifiers are intentionally
returned only after a tool call, so configure the client according to the privacy boundary you want.
As elsewhere in Supgang, `device-signed` proves which authorized device made a claim; it does not
prove that the address is reachable or that the device is uncompromised.

## Keep agent tokens in the vault

Supgang can hold the tokens your agents and tools need, sealed to this computer's own key hardware:
the Secure Enclave on a Mac, a TPM 2.0 on Linux. On a Mac they then stop asking for keychain access,
and `make install` places the `supgang-secure-enclave` helper the vault needs beside `supgang`.
Linux needs no helper, only [access to the TPM](#the-vault-on-linux).

```text
supgang vault add github --note "gh for agents"            # paste the token; it is not shown
supgang vault add openai --from-keychain "OpenAI API Key"   # macOS: approve one keychain copy
supgang vault list
supgang vault run --env GH_TOKEN=github -- gh pr list
supgang vault get openai | some-tool --api-key-stdin
supgang vault remove github
```

- `run` replaces itself with the program and puts each secret only in that program's environment.
  Prefer it to `get`, so that tokens stay out of agent transcripts.
- `get` writes to a pipe and refuses a terminal.
- Each secret is encrypted to a key that never leaves the Secure Enclave or TPM. The vault file
  holds only ciphertext, and another computer cannot open it.
- Every use is recorded, without the value, in `vault-audit.log` in the state directory.

Any program running as your user can read any secret in the vault. That is the cost of no
prompts. Keep tokens that move money, unlock account recovery or control your identity out of
it. [ADR 0009](docs/architecture/0009-secret-vault.md) records the design, its bounds and the
slices still to come: host-bound git credentials, sharing with your other computers through the
hive, and Touch ID-held secrets.

### The vault on Linux

The vault uses the TPM through `/dev/tpmrm0`. `supgang doctor` says whether it can, in the
`vault-hardware` check.

- **Permission.** If the message says that your account may not use the TPM, join the group that
  owns the device, commonly `tss`: `sudo usermod -aG tss "$USER"`. Then sign out completely and in
  again; a background service gets the group only after that. If the device belongs to `root`,
  install your distribution's `tpm-udev` or `tpm2-tss` package first.
- **Clearing the TPM destroys the vault key.** So does replacing the mainboard, and on some
  computers a firmware update. The secrets in that vault are then gone. Move `vault.cbor` out of
  the state directory and add them again. Keep a copy of anything you cannot replace.
- **No owner presence.** A TPM cannot tell whether you are at the computer, so operations that
  need Touch ID on a Mac are refused. A PIN does not count.
- What the TPM returns when a secret is read is encrypted on its way to the processor.

### Sign with a vault key

An owner at an interactive terminal can generate an Ed25519 signing key in the same
hardware-bound vault. Supgang seals the private seed at rest. `vault get` and `vault run` refuse signing entries;
the private key is never printed or placed in a child environment.

```text
supgang vault keygen --signing ed25519 launcher --note "Agenxy launcher"
supgang vault public-key launcher --json
supgang sign launcher --context agenxy-launcher.install --sha256 HEX_DIGEST --json
```

The caller hashes the exact unsigned artifact bytes and passes the 64-character SHA-256 hex digest.
Supgang signs the byte sequence `supgang-sign/v1\0`, the ASCII context, one NUL byte and the raw
32-byte digest. Context is 1–64 bytes from `[a-z0-9._-]`. The signature and public key are raw
Ed25519 bytes encoded as lowercase hex; the fingerprint is lowercase SHA-256 hex of the raw
32-byte public key, without a prefix. A verifier needs only the public key and this framing rule;
the [Agenxy launcher test vector](docs/vectors/sign-v1/agenxy-launcher-install.json) gives exact
bytes. Every signing read is audited before a signature is returned. Any process running as the
owner's user can currently request a signature; see ADR 0009 for the program-identity limit.

For routine agent signing, create a separate key whose vault name is its purpose. `--context`
fixes the contexts when the key is created. This path uses the current certified hive member
identity and does not need an owner terminal. The local agent-key path currently
runs only on the root-authority computer. Another authenticated member can
create or use a purpose key on that computer through the running Supgang
service:

```text
supgang vault keygen --signing ed25519 --context build.stage build.stage
supgang vault public-key build.stage --json
supgang sign build.stage --context build.stage --sha256 HEX_DIGEST --json
supgang vault keygen --remote MacMarine --signing ed25519 --context build.stage build.remote
supgang sign build.remote --remote MacMarine --key-pin LOWERCASE_KEY_FINGERPRINT --context build.stage --sha256 HEX_DIGEST --json
```

Repeat `--context` for a bounded context set. `--member NODE_ID` narrows the default of all
current members; the creating member must be in that list. Consumers must pin the exact purpose,
context and fingerprint themselves. Creation does not install a pin. Agent keys use a separate
append-only, hash-linked audit in the protected state directory. A corrupt or full audit stops
signing; creation is limited to eight keys per member and 32 per hive in a rolling day. These
limits constrain ordinary automation, not a process that controls this user.
Remote creation and signing require a current member session; they never install
the returned fingerprint at a consumer. A creation request spends a one-use
nonce in the same durable audit record as its creation reservation. A lost
reply may leave a created key on the target; inspect its public key there before
trying a new purpose name. If creation stops between the vault write and the
activation audit, the key cannot sign; the root can explicitly remove that
pending entry before retrying. Audit checkpoint rotation and the release phone
proof remain future work in
[ADR 0011](docs/architecture/0011-agent-signing-and-issuance.md).

#### Limit what other members can ask for

A purpose key without `--member` signs for every current member, and any member may ask for new keys.
Turn all such requests off on the computer that would answer them:

```text
supgang config set --remote-signing off
```

The caller sees the error code `remote_signing_off`. Each refusal is one `denied` line in the agent
audit, `vault-agent-audit-0000.log` and following numbers in the state directory, up to 64 an hour
for each member. Refused key creation has the context `keygen.signing` or `keygen.ssh`.

To take members off one key instead, shorten its member list on the computer that holds the hive
root. The key and its fingerprint stay the same:

```text
supgang vault limit-members build-stage --expect-fingerprint FINGERPRINT --member NODE_ID
```

**This cannot be undone.** No command adds a member again, and older copies of the vault file are
refused. Repeat `--member` for each member that keeps access, and include this computer; its node ID
is in `supgang status`. Naming only this computer keeps every other member out. The command shows the
old and new lists and asks you to confirm. In a script, add `--accept-permanent-limit`.

If the change is interrupted, run the same command again. The agent audit has a fixed size and keeps
the room to finish. If it has no room for the change and one signature after it, the command says so
and changes nothing.

For an SSH login key held by another member computer, ask that computer to create it over
the authenticated session. The target must be a non-root member with a fresh, durably cached
contact for the requesting member. The private key stays in the target's vault; this command
prints only its OpenSSH public line on stdout and its fingerprint on stderr.
The target's local user must later select the key with `ssh-agent --key`; creation alone grants
no SSH use.

```text
supgang vault keygen --ssh ed25519 --remote pro q42-kvm-admin > q42-kvm-admin.pub
```

`--member NODE_ID` can narrow who may request creation. A remote SSH key has a sealed creator
marker shown by `vault list` and `vault ssh-public-key --json`. An existing name, of any key
kind, is never overwritten. The same one-use nonce, audit, and daily creation caps as remote
agent keygen apply. Remote SSH creation is refused on the root-authority computer. On `pro`,
`supgang vault ssh-public-key q42-kvm-admin --json` reads the target's sealed public identity;
the target's local user can remove the key with `supgang vault remove q42-kvm-admin`.

An existing unscoped signing key can receive an agent-purpose policy without
changing its public key or a consumer's existing pin. Confirm the consumer's
current fingerprint independently, then run this on the root-authority
computer:

```text
supgang vault migrate-agent-policy solis-placement-stage --expect-fingerprint REVIEWED_LOWERCASE_SHA256 --context solis.placement.stage
```

The command is idempotent for the exact same policy and fingerprint. A
different policy requires a new key and a reviewed consumer pin rotation, except for a shorter member
list (`supgang vault limit-members`).
It reserves the migration in the durable agent audit, reseals the original
seed under the policy, and activates it only after the vault write succeeds.
An interrupted entry cannot sign until an exact retry completes activation, for which the audit
keeps room. If the audit has no room for the migration and one signature after it, nothing changes.
This is for agent-purpose keys; the launcher release key needs the separate
phone assertion and consumer two-proof format before rotation.

### Use a vault SSH key

Generate a separate SSH-only Ed25519 key while present at a terminal. Supgang keeps its seed sealed
in the local vault and never exports it through `vault get`, `vault run`, or `sign`.

```text
supgang vault keygen --ssh ed25519 ssh-login --note "personal login"
supgang vault ssh-public-key ssh-login > ssh-login.pub
supgang ssh-agent --socket "$HOME/Library/Application Support/org.agenxy.supgang/agent.sock" --key ssh-login
```

Add the displayed `ssh-ed25519` public line to the remote user's `authorized_keys`, prefixed
with `restrict` for a tightly limited key:

```text
restrict ssh-ed25519 BASE64_PUBLIC_KEY ssh-login@supgang
```

`restrict` also disables a remote PTY. If this key needs an interactive shell, use
`restrict,pty`; keep agent forwarding disabled.

In another local shell, point OpenSSH at the running agent and disable agent forwarding:

```text
SSH_AUTH_SOCK="$HOME/Library/Application Support/org.agenxy.supgang/agent.sock" ssh -o IdentitiesOnly=yes -o ForwardAgent=no -i ssh-login.pub user@host
```

The paths shown use the macOS default state directory. On Linux the default is
`${XDG_STATE_HOME:-$HOME/.local/state}/supgang`; use the same socket path in both commands.
The redirected stdout is exactly one valid `.pub` line; the SHA256 fingerprint appears on stderr.
The socket
must be inside an existing owner-only directory and is mode `0600`. Only keys named with
`--key` are listed. The agent answers identity and plain Ed25519 sign requests; it refuses key
addition, removal, locking, extensions, and nonzero signing flags. Each signing request is audited
before a signature is released. Any process running as the local owner can use the socket; keep
the socket private and do not forward it. See [ADR 0009](docs/architecture/0009-secret-vault.md)
for the exact limits.

## Revoke a computer

Run this on the root-authority computer:

```text
supgang revoke NODE_ID
```

Revocation is permanent for that stable device key. The authority persists a new monotonic snapshot
before responding, stops dialing and resolving the target immediately, and pushes the signed proof
over established authenticated links. A target that receives proof of its own revocation persists
it, exits, and refuses future startup. Repeating the command is idempotent.

## Block a computer on this one

To refuse one member on this computer only, without the hive root:

```text
supgang block laptop
supgang blocked
supgang unblock laptop
```

A block ends the member's sessions and tunnels here at once and admits no new one in either
direction, not even through a relay. Other members are not disturbed, no other computer is told,
and it can be undone. Other computers still admit the member; use `supgang revoke` to remove it from
the hive for good. A block made while the service is stopped applies when it starts.

### If a file of your limits goes missing

Blocked members, remote signing turned off and relay serving turned off are limits you set. While any
is in force, Supgang keeps a note of it in `owner-limits.json` and in a `[limits]` section of
`settings.toml`. If `settings.toml` or `blocked-members.json` then disappears, Supgang does not start,
and `block`, `unblock` and `config set` refuse, because nobody can tell what the file held.

Restore the file if you can. If you cannot, start again and set every limit you remember:

```text
supgang block laptop --forget-lost-limits
supgang config set --remote-signing off --forget-lost-limits
```

Use the one that names the missing file's kind of limit; the flag is refused when nothing is missing.
If the block list disappears while Supgang runs, do not stop it: the running service still holds the
whole list, and `supgang block PEER --forget-lost-limits` saves all of it again.

Older releases do not know every limit, so they refuse to start while the `[limits]` section is there.
Only builds from before Supgang had settings (13 September 2026) ignore it.
Once you lift the last limit, Supgang removes the section and an older release can start again.

This protects against accidents, incomplete restores and clean-ups. It does not protect against
someone who controls your account, who can edit these files. Supgang also cannot notice that all of
them were lost together.

If an older copy of `settings.toml` or `blocked-members.json` is put back, `supgang status`,
`supgang blocked` and `supgang doctor` warn that the file is not what Supgang last wrote. Supgang
still uses the file: you may have edited the settings yourself. Check them; any `supgang config set`,
or a change to the block list, records the file as it is and ends the warning. A whole state directory
put back from a backup is not noticed, because the record comes back with it. After restoring one,
check `supgang blocked` and `supgang config`.

`supgang tunnel-log` shows this computer's own record of which member opened, or was refused, which
service and when. `--peer laptop --since 24h` narrows it. It holds no addresses or content, is
bounded, and stays on this computer. See
[ADR 0018](docs/architecture/0018-local-member-block-and-tunnel-record.md).

## Security posture

- State directories must be owned by the current user and mode `0700`; sensitive files and the
  control socket must be mode `0600`. Descriptor-based checks also reject extended ACL grants;
  newly created protected objects have inherited ACL state removed. Symlinks and permissive state
  are rejected.
- Endpoint configuration must be an owner-only mode-`0600` regular file. It is bounded to 4 KiB,
  rejects unknown fields and duplicate or invalid candidates, and keeps private topology out of
  process arguments and ordinary startup output.
- Peer tags and `settings.toml` are owner-only, size-bounded, strict-schema files replaced atomically
  under nonblocking locks. Symlinks, unsafe modes, malformed data, unknown fields, and excess limits
  fail closed.
- Historical retries use root-authorized contacts and locally attested successful routes. Revoked
  or conflicting peers are excluded, duplicate addresses are removed, and every retry still requires
  the matching transport-key pin and a fresh channel-bound device proof.
- Root, device, and transport signing roles use separate Rust types and signature domains.
- The TLS provider prefers the standardized hybrid key exchange supported by rustls/AWS-LC, but
  device signatures are Ed25519. Supgang is not fully post-quantum.
- The live device identity is held in an owner-only file, and `doctor` reports this as a warning.
  The Secure Enclave and TPM 2.0 hold the vault's key, not yet that identity.
- A same-user malicious process is inside the local trust boundary. Filesystem permissions and
  same-UID socket credentials do not isolate hostile software already running as the owner.
- A separate durable journal-head witness detects truncation or replacement of committed journal
  tails. A restored full-disk snapshot can still restore the journal, witness, keys, and update
  state together. Generation recovery and an external monotonic witness are not implemented yet.
- The update mechanism uses a locally pinned TUF root, persistent rollback state, an untrusted
  transport boundary, exact platform targets, and a health-checked A/B supervisor. The repository
  does not yet contain an Agenxy production trust root or claim a completed release-key ceremony.
  Apple Developer ID may later be an optional second layer, not a sovereign requirement.

Read the repository-backed [threat model](docs/security/threat-model.md) before exposing a listener
beyond a trusted network.

## Project records

- [Architecture decision](docs/architecture/0001-sovereign-address-plane.md)
- [Stack and prior-art research](docs/research/stack-and-prior-art.md)
- [Threat model](docs/security/threat-model.md)
- [Sovereign update and peer-report security design](docs/security/secure-updates.md)
- [Dependency identity exceptions](docs/security/dependency-exceptions.md)
- [Two-host end-to-end validation](docs/validation/2026-08-17-two-host-e2e.md)
- [Human peer and automatic address validation](docs/validation/2026-08-17-human-peer-address-e2e.md)
- [Dual-protocol MCP acceptance](docs/validation/2026-08-17-mcp-dual-protocol-e2e.md)
- [Layered traversal and user-owned anchor validation](docs/validation/2026-08-20-layered-traversal.md)
- [Hostile-network security review](docs/validation/2026-08-21-security-review.md)
- [External-network reverse-recovery validation](docs/validation/2026-08-25-external-network-recovery.md)
- [Sovereign peer-update validation](docs/validation/2026-08-25-sovereign-peer-updates.md)
- [Security policy](SECURITY.md)

## Licence

Supgang is an [Agenxy](https://github.com/Agenxy) project, licensed under the
[GNU General Public License v3.0 or later](LICENSE) (GPL-3.0-or-later).
Agenxy also offers a separate commercial licence for use in closed products; see
[COMMERCIAL-LICENSING.md](COMMERCIAL-LICENSING.md). Releases up to and including 0.1.0 remain
available under Apache-2.0, and that permission is not withdrawn. See [NOTICE](NOTICE).
