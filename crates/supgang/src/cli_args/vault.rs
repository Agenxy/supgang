//! The grammar of `supgang vault`.

use clap::Subcommand;

#[derive(Debug, Subcommand)]
pub enum VaultCommand {
    /// List stored secret names and notes; never their values.
    List,
    /// Generate a non-exportable Ed25519 signing or SSH key in a local or member vault.
    Keygen {
        /// Generate a context-bound signing key.
        #[arg(long, value_parser = ["ed25519"], conflicts_with = "ssh", required_unless_present = "ssh")]
        signing: Option<String>,
        /// Generate an SSH agent key.
        #[arg(long, value_parser = ["ed25519"], conflicts_with = "signing", required_unless_present = "signing")]
        ssh: Option<String>,
        /// Fix an allowed signing context at creation; repeat for more than one.
        /// A signing key with contexts is an unattended agent-purpose key.
        #[arg(long = "context", value_name = "CONTEXT", conflicts_with = "ssh")]
        contexts: Vec<String>,
        /// Narrow a remote key request to exact member identities; default is all members.
        #[arg(long = "member", value_name = "NODE_ID")]
        members: Vec<crate::ids::NodeId>,
        /// Create the key on an authenticated hive member.
        #[arg(long)]
        remote: Option<String>,
        /// Lowercase vault entry name.
        name: String,
        /// Short note on what the key is for.
        #[arg(long, default_value = "")]
        note: String,
    },
    /// Attach an immutable agent policy to an existing signing key after checking its public pin.
    MigrateAgentPolicy {
        /// Existing signing-key name; key bytes and fingerprint stay unchanged.
        name: String,
        /// Exact lowercase SHA-256 fingerprint already reviewed at the consumer.
        #[arg(long, value_name = "FINGERPRINT")]
        expect_fingerprint: String,
        /// Exact allowed signing context; repeat for more than one.
        #[arg(long = "context", value_name = "CONTEXT", required = true)]
        contexts: Vec<String>,
        /// Narrow signing to exact certified member identities; default is all members.
        #[arg(long = "member", value_name = "NODE_ID")]
        members: Vec<crate::ids::NodeId>,
    },
    /// Show a signing key's public key and fingerprint.
    PublicKey { name: String },
    /// Show an SSH key's OpenSSH public line and fingerprint.
    SshPublicKey { name: String },
    /// Create a vault NC0 LMS root; this takes time and needs an owner terminal.
    #[cfg_attr(
        not(target_os = "macos"),
        doc = "Refused on Linux, which has no way to confirm owner presence yet."
    )]
    LmsKeygen {
        /// Lowercase vault entry name.
        name: String,
        /// Short note on what the root is for.
        #[arg(long, default_value = "")]
        note: String,
    },
    /// Show a vault LMS root's 56-byte RFC 8554 public key.
    LmsPublicKey { name: String },
    /// Sign one unsigned NC0 format-2 package after owner confirmation.
    LmsSign {
        name: String,
        #[arg(long)]
        package: std::path::PathBuf,
        #[arg(long)]
        output: std::path::PathBuf,
        /// Only valid when no q has ever been reserved locally.
        #[arg(long, conflicts_with = "after_q", required_unless_present = "after_q")]
        first_signature: bool,
        /// Highest q in the independent release log.
        #[arg(
            long,
            conflicts_with = "first_signature",
            required_unless_present = "first_signature"
        )]
        after_q: Option<u32>,
    },
    /// Burn q forward after comparing both local records with the release log.
    LmsAdvance {
        name: String,
        #[arg(long)]
        to_q: u32,
        #[arg(long)]
        after_q: u32,
    },
    #[cfg_attr(
        target_os = "macos",
        doc = "Store a secret read from stdin, or from a login-keychain item."
    )]
    #[cfg_attr(not(target_os = "macos"), doc = "Store a secret read from stdin.")]
    Add {
        /// Lowercase name, e.g. github or anthropic-api.
        name: String,
        /// Short note on what the secret is for.
        #[arg(long, default_value = "")]
        note: String,
        /// Replace a secret already stored under this name.
        #[arg(long)]
        replace: bool,
        /// Copy the password of this login-keychain item (approve once).
        #[arg(long, value_name = "SERVICE", hide = cfg!(not(target_os = "macos")))]
        from_keychain: Option<String>,
        /// Keychain account, when several items share the service.
        #[arg(long, value_name = "ACCOUNT", requires = "from_keychain", hide = cfg!(not(target_os = "macos")))]
        account: Option<String>,
    },
    /// Run a program with named secrets in its environment, never in its arguments.
    Run {
        /// An environment variable and a secret name, joined by `=`; repeat for several.
        #[arg(long = "env", value_name = "VAR=NAME", required = true)]
        env: Vec<String>,
        /// The program and its arguments, after --.
        #[arg(last = true, required = true, value_name = "PROGRAM")]
        command: Vec<std::ffi::OsString>,
    },
    /// Write one secret to stdout for a pipe; refuses a terminal.
    Get {
        /// The secret's name.
        name: String,
    },
    /// Delete one secret.
    Remove {
        /// The secret's name.
        name: String,
    },
}
