//! Supgang's portable identity, protocol, storage, and service implementation.

#![forbid(unsafe_code)]

pub(crate) mod age_scrypt;
pub(crate) mod age_x25519;
pub mod agent_keygen_protocol;
pub mod agent_sign_protocol;
pub mod artifact;
pub mod authority;
pub mod caller_preamble;
pub mod candidate;
pub mod cli;
pub(crate) mod cli_args;
pub(crate) mod cli_background;
pub(crate) mod cli_block;
pub(crate) mod cli_control;
pub(crate) mod cli_lms_derive;
pub(crate) mod cli_lms_escrow;
pub(crate) mod cli_lms_share_ceremony;
pub(crate) mod cli_lms_share_verify;
pub(crate) mod cli_lms_verify;
pub(crate) mod cli_peer;
pub(crate) mod cli_peer_types;
pub(crate) mod cli_profile;
pub(crate) mod cli_relay;
pub(crate) mod cli_root;
pub(crate) mod cli_service;
pub(crate) mod cli_settings;
pub(crate) mod cli_ssh_agent;
pub(crate) mod cli_tunnel;
pub(crate) mod cli_tunnel_log;
pub(crate) mod cli_update;
pub(crate) mod cli_vault;
pub mod contact;
pub(crate) mod control;
pub mod device_key;
pub(crate) mod eff_passphrase;
pub mod endpoint_config;
pub(crate) mod error_class;
pub mod gang_name;
pub mod identity;
pub mod ids;
pub mod invitation;
pub mod journal;
pub(crate) mod mcp;
pub(crate) mod member_block;
pub(crate) mod member_silence;
pub mod membership;
pub mod merge;
pub mod network;
pub(crate) mod offline_route;
pub mod peer_directory;
pub(crate) mod peer_stream;
pub mod peer_tag;
pub(crate) mod platform_service;
pub mod profile;
pub mod reachability;
pub mod record;
pub mod relay_flow;
pub mod relay_grant;
pub mod release;
pub mod rendezvous;
pub mod revocation;
pub mod router_mapping;
pub mod service;
pub mod service_hold;
pub mod session;
pub mod settings;
#[cfg(test)]
pub(crate) mod simnet;
pub mod slip39;
pub mod ssh_agent;
pub mod state;
pub mod state_lock;
pub mod storage;
pub mod sync;
pub mod threshold;
pub mod transport;
pub mod transport_storage;
pub mod trust_profile;
pub(crate) mod tunnel_log;
pub(crate) mod tunnel_policy;
pub mod update;
pub(crate) mod update_wire;
pub mod vault;
pub mod wire;

/// Current product and wire-protocol version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Source commit embedded at build time (40 lowercase hex characters or `"unknown"`).
pub const SOURCE_COMMIT: &str = env!("SUPGANG_SOURCE_COMMIT");
/// Human-facing version and short commit displayed by `supgang --version`.
pub const VERSION_DISPLAY: &str = env!("SUPGANG_VERSION_DISPLAY");
