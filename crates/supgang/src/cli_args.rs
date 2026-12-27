//! Typed command-line grammar, separate from execution and rendering policy.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::{
    endpoint_config::DEFAULT_PORT,
    ids::{HiveId, NodeId},
    peer_tag::PeerTag,
};

mod vault;
pub use vault::VaultCommand;

/// Supgang's command-line arguments.
#[derive(Debug, Parser)]
#[command(
    name = "supgang",
    version = crate::VERSION_DISPLAY,
    about = "Finds the current address of your own computers",
    disable_help_subcommand = true,
    subcommand_precedence_over_arg = true
)]
pub struct Cli {
    /// Emit a versioned JSON object instead of human text.
    #[arg(long, global = true)]
    pub json: bool,
    /// Override the platform state directory.
    #[arg(long, global = true, value_name = "PATH")]
    pub state_dir: Option<PathBuf>,
    /// Show only this peer by computer name, local tag, fingerprint, or node ID.
    #[arg(value_name = "PEER")]
    pub peer: Option<String>,
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Owner-managed public UDP endpoint publication.
#[derive(Debug, Subcommand)]
pub enum EndpointCommand {
    /// Sign and gossip a public IPv4 UDP forward without changing the router.
    AddMapped {
        /// Owner-only UTF-8 file containing one public IPv4:UDP-port socket.
        #[arg(long, value_name = "PATH")]
        from_file: PathBuf,
    },
}

/// Stable local and peer command surface.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show the binary's static capabilities without reading state or contacting a service.
    Capabilities,
    /// Generate an offline NC0 LMS root into independent passphrase-encrypted age files.
    LmsKeygen {
        /// Owner-only ceremony; no vault, service, or network is used.
        #[arg(long, value_name = "NAME")]
        escrow_only: String,
        /// New destination file; repeat two to four times on separate media.
        #[arg(long = "to", value_name = "PATH", required = true)]
        to: Vec<PathBuf>,
        /// Generate seven EFF words, show them once, and require a typed confirmation.
        #[arg(long)]
        generate_passphrase: bool,
        /// Test-only override when a default route is present.
        #[arg(long)]
        i_confirm_offline: bool,
    },
    /// Verify an existing NC0 LMS escrow file without exposing its seed.
    LmsEscrowVerify {
        /// Name bound into the escrow record and known-answer signature.
        #[arg(value_name = "NAME")]
        name: String,
        /// Existing age v1 scrypt escrow file to verify.
        #[arg(long = "from", value_name = "PATH")]
        from: PathBuf,
    },
    /// Derive the NC0 LMS public key from a 256-bit master secret entered on a hidden TTY prompt.
    LmsDerivePublic {
        /// NC0 product root role (`primary` or `recovery`).
        #[arg(value_name = "ROLE")]
        role: String,
    },
    /// Generate both NC0 LMS product roots, split each 2-of-3 via SLIP-39 into three age-encrypted media, and verify all pairs.
    LmsShareCeremony {
        /// Destination directory for Medium A share files.
        #[arg(long = "medium-a", value_name = "DIR")]
        medium_a: PathBuf,
        /// Destination directory for Medium B share files.
        #[arg(long = "medium-b", value_name = "DIR")]
        medium_b: PathBuf,
        /// Destination directory for Medium C share files.
        #[arg(long = "medium-c", value_name = "DIR")]
        medium_c: PathBuf,
        /// Test-only override when a default route is present.
        #[arg(long)]
        i_confirm_offline: bool,
        /// Run without a terminal, wrapping each share to an age X25519 recipient instead of a passphrase.
        #[arg(long)]
        unattended: bool,
        /// Medium A custody recipient (`age1...`, public key); requires --unattended.
        #[arg(long = "recipient-a", value_name = "AGE_RECIPIENT")]
        recipient_a: Option<String>,
        /// Medium B custody recipient (`age1...`, public key); requires --unattended.
        #[arg(long = "recipient-b", value_name = "AGE_RECIPIENT")]
        recipient_b: Option<String>,
        /// Medium C custody recipient (`age1...`, public key); requires --unattended.
        #[arg(long = "recipient-c", value_name = "AGE_RECIPIENT")]
        recipient_c: Option<String>,
        /// New FILE.json for the canonical public receipt (FILE.txt is written beside it); requires --unattended.
        #[arg(long = "receipt", value_name = "FILE")]
        receipt: Option<PathBuf>,
    },
    /// Check one unattended-ceremony medium with its own age identity against the ceremony receipt.
    LmsShareCheckMedium(crate::cli_lms_share_ceremony::medium_check::MediumCheckArgs),
    /// Recombine two age-encrypted SLIP-39 share files read-only and verify the derived NC0 LMS public key.
    LmsShareVerify {
        /// NC0 product root role (`primary` or `recovery`).
        #[arg(value_name = "ROLE")]
        role: String,
        /// Age-encrypted SLIP-39 share file; repeat exactly twice from two distinct media.
        #[arg(long = "share", value_name = "FILE", required = true)]
        share: Vec<PathBuf>,
        /// age X25519 identity file (`age-keygen` output, mode 0600) for the matching --share, in the same order;
        /// repeat exactly twice for X25519-wrapped shares. Without it, each share's passphrase is prompted.
        #[arg(long = "age-identity", value_name = "FILE")]
        age_identity: Vec<PathBuf>,
        /// Expected lowercase 64-character SHA-256 fingerprint of the derived 56-byte public key.
        #[arg(long = "expect-fingerprint", value_name = "HEX")]
        expect_fingerprint: Option<String>,
    },
    /// Carry stdin/stdout bytes to a target-approved loopback service on a live peer.
    ///
    /// Exit 0 on success, 75 for a transient setup failure, or 3 for refusal or misconfiguration.
    Connect {
        /// Unique signed peer name, local tag, fingerprint or node identity.
        peer: String,
        /// Target-owner service name; the caller cannot select an address or port.
        service: String,
    },
    /// Listen on a loopback TCP port here and carry each connection to a peer's named service.
    Forward {
        /// Port or loopback socket to listen on, e.g. 14331 or 127.0.0.1:14331; never a public address.
        listen: String,
        /// Unique signed peer name, local tag, fingerprint or node identity.
        peer: String,
        /// Target-owner service name exposed on that peer.
        service: String,
    },
    /// Expose a named loopback TCP port or Unix socket to authenticated hive members.
    ///
    /// With `--identity-preamble v1`, each connection to the local server
    /// first receives one fixed frame naming the authenticated caller. Any
    /// local process can connect to a loopback TCP port and forge that frame;
    /// a server that authorizes by it should listen on a Unix socket.
    ///
    /// With `--only`, only the named members may open it; every other member
    /// is answered as if the service were not exposed. Re-exposing a limited
    /// service needs `--only` again, or `--everyone` to lift the limit.
    Expose {
        /// Restricted service name, 1 through 16 ASCII bytes.
        name: String,
        /// Nonzero TCP port on 127.0.0.1; SSH uses 22.
        #[arg(value_parser = clap::value_parser!(u16).range(1..), required_unless_present = "unix", conflicts_with = "unix")]
        port: Option<u16>,
        /// Absolute path of a Unix stream socket owned by this user and not world-writable.
        #[arg(long, value_name = "PATH")]
        unix: Option<PathBuf>,
        /// Write a caller-identity frame of this version before any caller byte.
        #[arg(long, value_name = "VERSION", value_parser = ["v1"])]
        identity_preamble: Option<String>,
        /// Only this member may open the service: a signed name, tag,
        /// fingerprint or node ID. Repeat for up to 16 members.
        #[arg(long, value_name = "MEMBER", conflicts_with = "everyone")]
        only: Vec<String>,
        /// Open the service to every member, lifting a limit set with `--only`.
        #[arg(long)]
        everyone: bool,
    },
    /// Remove a service exposure and end the tunnels open to it, nothing else.
    Unexpose { name: String },
    /// List named loopback exposures and tunnel limits without changing policy.
    Exposures,
    /// Show tunnel admission and idle limits, or change the ones given.
    ///
    /// A limit left out keeps its saved value; with none given, nothing changes.
    TunnelLimits {
        /// Concurrent streams per peer, 1 through 64; a new computer starts at 4.
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..=64))]
        per_peer: Option<u16>,
        /// Concurrent streams in this runtime, 1 through 128; a new computer starts at 16.
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..=128))]
        total: Option<u16>,
        /// No-byte idle deadline, 60 through 86400 seconds; a new computer starts at two hours.
        #[arg(long, value_parser = clap::value_parser!(u64).range(60..=86_400))]
        idle_seconds: Option<u64>,
    },
    /// Create a new private hive and this computer's identity.
    Init,
    /// Validate local security, identity, and durable state.
    Doctor {
        /// Check a peer's public endpoint availability and signed record expiry.
        #[arg(long)]
        peer: Option<String>,
    },
    /// Publish an owner-managed public IPv4 UDP endpoint from a private file.
    Endpoint {
        #[command(subcommand)]
        command: EndpointCommand,
    },
    /// Show or change owner-only local settings.
    Config {
        #[command(subcommand)]
        command: Option<ConfigCommand>,
    },
    #[cfg_attr(
        target_os = "macos",
        doc = "Keep tokens sealed to this Mac's Secure Enclave for your agents and tools."
    )]
    #[cfg_attr(
        not(target_os = "macos"),
        doc = "Keep tokens sealed to this computer's TPM 2.0 for your agents and tools."
    )]
    Vault {
        #[command(subcommand)]
        command: VaultCommand,
    },
    /// Sign a SHA-256 digest with a non-exportable vault key.
    Sign {
        /// Vault signing-key name.
        name: String,
        /// Bounded ASCII domain for this signature.
        #[arg(long)]
        context: String,
        /// Exactly 64 hexadecimal characters for the message SHA-256.
        #[arg(long)]
        sha256: String,
        /// Sign through an authenticated hive member rather than this computer.
        #[arg(long, requires = "key_pin")]
        remote: Option<String>,
        /// Expected lowercase SHA-256 fingerprint of the purpose public key.
        #[arg(long, requires = "remote")]
        key_pin: Option<String>,
    },
    /// Serve selected vault SSH keys to local OpenSSH clients on an owner-only socket.
    SshAgent {
        /// Unix socket path inside an owner-only directory.
        #[arg(long, value_name = "PATH")]
        socket: PathBuf,
        /// SSH key to expose; repeat for up to 16 keys.
        #[arg(long = "key", value_name = "NAME")]
        keys: Vec<String>,
    },
    /// Show this computer's non-secret hive and node identifiers.
    Status,
    /// Show or change this computer's signed human-readable name.
    Name {
        #[command(subcommand)]
        command: Option<NameCommand>,
    },
    /// Create a recipient-bound request on the computer that will join.
    JoinRequest {
        /// New owner-only request file to carry to an existing member.
        #[arg(value_name = "REQUEST_FILE")]
        output: PathBuf,
    },
    /// Root-authorize a signed request and create its response bundle.
    Invite {
        /// Owner-only request file from the joining computer.
        #[arg(value_name = "REQUEST_FILE")]
        request: PathBuf,
        /// New owner-only bundle to carry back to the joining computer.
        #[arg(value_name = "JOIN_BUNDLE")]
        output: PathBuf,
        /// Membership lifetime in days, from 1 through 3650.
        #[arg(long, default_value_t = 365)]
        days: u16,
        /// Exact joining-computer ID confirmed through a separate channel.
        #[arg(long, value_name = "NODE_ID")]
        expect_node: NodeId,
        /// Allow this computer to help two authenticated peers reconnect.
        #[arg(long)]
        introducer: bool,
    },
    /// Install the root-authorized bundle on its intended computer.
    Join {
        /// Owner-only bundle returned by an existing member.
        #[arg(value_name = "JOIN_BUNDLE")]
        bundle: PathBuf,
        /// Exact hive ID confirmed through a separate channel.
        #[arg(long, value_name = "HIVE_ID")]
        expect_hive: HiveId,
    },
    /// Create an owner-only signed contact file for another hive member.
    Publish {
        /// New contact file to create.
        #[arg(value_name = "CONTACT_FILE")]
        output: PathBuf,
        /// Owner-only endpoint configuration file.
        #[arg(long, value_name = "PATH")]
        endpoints: Option<PathBuf>,
        /// Stable UDP port used by automatic interface discovery.
        #[arg(long, default_value_t = DEFAULT_PORT, conflicts_with = "endpoints")]
        port: u16,
        /// Signed contact lifetime from 1 through 168 hours.
        #[arg(long, default_value_t = 24)]
        hours: u16,
    },
    /// Verify and remember an owner-only contact file from a hive member.
    Import {
        /// Contact file to verify and remember.
        #[arg(value_name = "CONTACT_FILE")]
        input: PathBuf,
    },
    /// Permanently deny one authorized device identity using the hive root.
    Revoke {
        /// Stable 64-character device identifier to revoke.
        #[arg(value_name = "NODE_ID")]
        node_id: NodeId,
    },
    /// Refuse one member on this computer only, until `supgang unblock`.
    ///
    /// Ends its sessions at once and admits no new one in either direction, not
    /// even through a relay. It needs no hive root and tells no other computer:
    /// to remove a member from the whole hive for good, use `supgang revoke`.
    Block {
        /// Gang name, computer name, local tag, fingerprint, or node ID.
        #[arg(value_name = "PEER")]
        peer: String,
        /// Start a new list although the saved one is missing: every earlier
        /// block is forgotten, except those a running service still holds.
        #[arg(long)]
        forget_lost_limits: bool,
    },
    /// Admit a member again that `supgang block` refused on this computer.
    Unblock {
        /// Gang name, computer name, local tag, fingerprint, or node ID.
        #[arg(value_name = "PEER")]
        peer: String,
        /// Start a new list although the saved one is missing: every earlier
        /// block is forgotten, except those a running service still holds.
        #[arg(long)]
        forget_lost_limits: bool,
    },
    /// List the members blocked on this computer.
    Blocked,
    /// Show this computer's own record of tunnel use, oldest first.
    ///
    /// Reads local files only. It names peers, services, times and outcomes,
    /// and never an address or what a tunnel carried.
    TunnelLog {
        /// Only this member: gang name, computer name, local tag, fingerprint, or node ID.
        #[arg(long, value_name = "PEER")]
        peer: Option<String>,
        /// Only from this time on: an age such as `90m`, `24h` or `7d`, or a time such as `2026-01-31T08:00:00Z`.
        #[arg(long, value_name = "WHEN")]
        since: Option<String>,
        /// Show at most this many of the newest matching records.
        #[arg(long, value_name = "COUNT", default_value_t = 200, value_parser = clap::value_parser!(u32).range(1..))]
        limit: u32,
    },
    /// List computers and their most useful signed addresses.
    ///
    /// `fleet` is the same command, named as the MCP tool is.
    #[command(visible_alias = "fleet")]
    Peers {
        /// Show every retained address and its security provenance.
        #[arg(long)]
        all: bool,
    },
    /// Show fresh signed addresses for one computer.
    Resolve {
        /// Computer name, local tag, shown fingerprint, or stable 64-character node ID.
        #[arg(value_name = "PEER")]
        peer: String,
    },
    /// Advertise a service this computer runs, signed into its peer record.
    Advertise {
        /// The service's own name: 1-16 lowercase letters, digits, or hyphens.
        #[arg(value_name = "NAME")]
        name: String,
        /// The port the service listens on at this computer's addresses.
        #[arg(value_name = "PORT")]
        port: u16,
        /// SHA-256 of the service's TLS public key, as 64 hex digits.
        #[arg(long, value_name = "HEX")]
        key_pin: String,
    },
    /// Stop advertising a service.
    Unadvertise {
        /// Name of the advertised service.
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Bind or remove an owner-assigned gang name using the hive root.
    GangName {
        #[command(subcommand)]
        command: GangNameCommand,
    },
    /// List owner-assigned gang names and what each one names.
    GangNames,
    /// Give a peer a local shell-friendly nickname.
    Tag {
        /// Existing computer name, tag, fingerprint, or stable node ID.
        #[arg(value_name = "PEER")]
        peer: String,
        /// Local nickname, such as `home` or `office-mac`.
        #[arg(value_name = "TAG")]
        tag: PeerTag,
    },
    /// Remove one exact local peer nickname.
    Untag {
        /// Existing local nickname to remove.
        #[arg(value_name = "TAG", value_parser = PeerTag::existing)]
        tag: PeerTag,
    },
    /// Serve read-only fleet tools over bounded MCP standard I/O.
    ///
    /// MCP 2026-07-28 is stateless; 2025-11-25 uses initialize. These entry paths
    /// are not interchangeable.
    Mcp,
    /// Grant, revoke, or show the owner-granted member-relay role.
    Relay {
        #[command(subcommand)]
        command: RelayCommand,
    },
    /// Verify, stage, activate, or deliver signed Supgang releases.
    Update {
        #[command(subcommand)]
        command: UpdateCommand,
    },
    /// Keep Supgang running in the background for this user.
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
    },
    /// Run the peer service in the foreground.
    Run {
        /// Owner-only endpoint configuration file.
        #[arg(long, value_name = "PATH")]
        endpoints: Option<PathBuf>,
        /// Stable UDP port used by automatic interface discovery.
        #[arg(long, default_value_t = DEFAULT_PORT, conflicts_with = "endpoints")]
        port: u16,
        /// Delay between remembered-peer attempts, from 1 through 3600 seconds.
        #[arg(long, default_value_t = 15, value_parser = clap::value_parser!(u64).range(1..=3_600))]
        retry_seconds: u64,
        /// Signed endpoint lifetime, from 1 through 168 hours.
        #[arg(long, default_value_t = 6, value_parser = clap::value_parser!(u64).range(1..=168))]
        record_hours: u64,
        /// Ask the current local gateway for a renewable UDP mapping.
        #[arg(long, conflicts_with = "endpoints")]
        router_mapping: bool,
    },
    /// Run as an always-on, user-owned meeting point for the gang.
    Anchor {
        /// Owner-only endpoint configuration file.
        #[arg(long, value_name = "PATH")]
        endpoints: Option<PathBuf>,
        /// Stable UDP port used by automatic interface discovery.
        #[arg(long, default_value_t = DEFAULT_PORT, conflicts_with = "endpoints")]
        port: u16,
        /// Ask the current local gateway for a renewable UDP mapping.
        #[arg(long, conflicts_with = "endpoints")]
        router_mapping: bool,
    },
    /// Run the stable installed A/B payload supervisor.
    #[command(hide = true)]
    Supervise {
        /// Owner-only endpoint configuration inherited from service installation.
        #[arg(long, value_name = "PATH")]
        endpoints: Option<PathBuf>,
        /// Run the selected payload in anchor mode.
        #[arg(long)]
        anchor: bool,
        /// Preserve the owner's explicit local-gateway mapping choice.
        #[arg(long, conflicts_with = "endpoints")]
        router_mapping: bool,
    },
}

/// Owner control of which members may relay traffic for other members.
#[derive(Debug, Subcommand)]
pub enum RelayCommand {
    /// Let one member relay for other members; needs the hive root.
    Grant {
        /// Computer name, local tag, fingerprint, or node ID.
        #[arg(value_name = "PEER")]
        peer: String,
        /// Days until the grant lapses, 1 through 366.
        #[arg(long, default_value_t = crate::relay_grant::DEFAULT_GRANT_DAYS)]
        days: u16,
        /// Concurrent relayed flows the member may carry, 1 through 32.
        #[arg(long, default_value_t = crate::relay_grant::DEFAULT_GRANT_FLOWS)]
        max_flows: u16,
        /// Relayed byte-rate cap in megabits per second, 1 through 1000.
        #[arg(long, default_value_t = crate::relay_grant::DEFAULT_GRANT_MBIT)]
        max_mbit: u16,
    },
    /// Remove one member's relay role; needs the hive root.
    Revoke {
        /// Computer name, local tag, fingerprint, or node ID.
        #[arg(value_name = "PEER")]
        peer: String,
    },
    /// Show which members hold the relay role and whether each grant is current.
    Status,
}

#[derive(Debug, Subcommand)]
pub enum UpdateCommand {
    /// Pin this computer's initial TUF release authority through a local file.
    Trust {
        /// Owner-only, self-signed TUF root metadata.
        #[arg(value_name = "ROOT.json")]
        root: PathBuf,
    },
    /// Package an already-signed TUF repository for sovereign carriage.
    Bundle {
        /// Directory containing signed TUF metadata.
        #[arg(long, value_name = "DIR")]
        metadata: PathBuf,
        /// Directory containing signed target files.
        #[arg(long, value_name = "DIR")]
        targets: PathBuf,
        /// Exact signed target name for one OS, architecture, and version.
        #[arg(long, value_name = "NAME")]
        target: String,
        /// New owner-only update bundle.
        #[arg(value_name = "BUNDLE")]
        output: PathBuf,
    },
    /// Independently verify and stage a carried signed release.
    Stage {
        /// Owner-only Supgang update bundle.
        #[arg(value_name = "BUNDLE")]
        bundle: PathBuf,
    },
    /// Queue one signed release for delivery across peer reconnects.
    Send {
        /// Computer name, local tag, fingerprint, or stable node ID.
        #[arg(value_name = "PEER")]
        peer: String,
        /// Owner-only Supgang update bundle.
        #[arg(value_name = "BUNDLE")]
        bundle: PathBuf,
    },
    /// Activate the latest staged release through the A/B supervisor.
    Apply,
    /// Show local update trust and activation state.
    Status,
    /// Return to the release that ran before the last refresh or update.
    ///
    /// Owner-local and bounded: it restores only the recorded previous
    /// release, which this computer already ran, then restarts the service.
    Revert,
}

/// Owner-assigned, root-signed gang names.
#[derive(Debug, Subcommand)]
pub enum GangNameCommand {
    /// Root-sign NAME for one member, so `supgang+http://NAME/<service>` reaches it.
    Set {
        /// DNS label: 1-63 characters of a-z, 0-9 and '-'.
        #[arg(value_name = "NAME")]
        name: String,
        /// The member: gang name, computer name, tag, fingerprint, or node ID.
        #[arg(value_name = "PEER")]
        peer: String,
        /// Move NAME from another computer, or rename a computer that has one.
        #[arg(long)]
        replace: bool,
    },
    /// Root-sign the removal of NAME; it stays reserved and selectors refuse it.
    Remove {
        /// Gang name to remove.
        #[arg(value_name = "NAME")]
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum NameCommand {
    /// Change the name this computer signs into future peer records.
    Set {
        /// Portable 1-63 character computer name.
        #[arg(value_name = "NAME")]
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Change bounded runtime preferences.
    #[command(group(clap::ArgGroup::new("setting").required(true).multiple(true)))]
    Set {
        /// Historically signed addresses retried per peer, from 8 through 64.
        #[arg(long, value_name = "COUNT", group = "setting", value_parser = clap::value_parser!(u8).range(8..=64))]
        address_history: Option<u8>,
        /// Serve as a relay when the hive root grants the role (on), or refuse
        /// every relay request even when granted (off). Takes effect at once.
        #[arg(long, value_name = "on|off", group = "setting", value_parser = parse_on_off)]
        relay_serving: Option<bool>,
        /// Let other members ask this computer to sign and to create signing or
        /// SSH keys (on), or refuse them all (off). This computer's own use of
        /// its keys is unaffected. Takes effect at once.
        #[arg(long, value_name = "on|off", group = "setting", value_parser = parse_on_off)]
        remote_signing: Option<bool>,
        /// Start again from the defaults although the saved settings are missing:
        /// every earlier limit in them is forgotten and must be set again.
        #[arg(long)]
        forget_lost_limits: bool,
    },
    /// Show or change how long a member may go unheard before `peers`,
    /// `status` and `doctor` point it out. Only time this computer's service
    /// ran counts; members tagged away or occasional are never pointed out.
    #[command(group(clap::ArgGroup::new("limit")))]
    Silence {
        /// Hours, from 1 through 720; the default is 12.
        #[arg(long, value_name = "HOURS", group = "limit", value_parser = clap::value_parser!(u16).range(1..=720))]
        after_hours: Option<u16>,
        /// Return the limit to the default, or a member's to the fleet's.
        #[arg(long, group = "limit")]
        default: bool,
        /// Change only this member's limit: a name, tag, fingerprint or node ID.
        #[arg(long, value_name = "MEMBER", requires = "limit")]
        member: Option<String>,
    },
}

fn parse_on_off(value: &str) -> Result<bool, String> {
    match value {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err("expected on or off".to_owned()),
    }
}

#[derive(Debug, Subcommand)]
pub enum ServiceCommand {
    /// Install and start the background service.
    Install {
        /// Owner-only endpoint configuration for a manually managed Internet path.
        #[arg(long, value_name = "PATH")]
        endpoints: Option<PathBuf>,
        /// Keep more authenticated peers connected so this machine can introduce them.
        #[arg(long)]
        anchor: bool,
        /// Ask the current local gateway for a renewable UDP mapping.
        #[arg(long, conflicts_with = "endpoints")]
        router_mapping: bool,
    },
    /// Replace the installed program without changing the service's settings.
    Refresh,
    /// Make this program the only release a stopped service can run.
    ///
    /// Installs it as the supervisor and the active release, and removes every
    /// other copy, so that neither a failed update nor `update revert` returns
    /// to an earlier release. Keeps the service's settings, works while the
    /// service is disabled, and starts nothing.
    Replace {
        /// Accept without being asked that no earlier release can come back.
        #[arg(long)]
        accept_no_way_back: bool,
    },
    /// Show whether the background service is installed and running.
    Status,
    /// Start an installed background service.
    Start,
    /// Stop the background service without removing it.
    Stop {
        /// Record that the stop is deliberate, and why. Status then shows the
        /// service as held instead of warning that it is stopped. The reason
        /// stays on this computer; `service start` removes it.
        #[arg(long, value_name = "REASON")]
        hold: Option<String>,
    },
    /// Stop and start the background service.
    Restart,
    /// Remove the background service without deleting Supgang data.
    Uninstall,
}
