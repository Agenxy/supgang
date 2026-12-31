//! Stable owner-facing refusal messages that callers match on.

/// Tunnel refusals that end on their own once the service reconnects the peer.
pub const PEER_NOT_CONNECTED: &str = "the peer is not connected right now; Supgang keeps reconnecting on its own. Retry shortly, or check `supgang peers`";
/// A peer this service has not connected since it started: Supgang dials it
/// at the next shared retry boundary.
pub const PEER_NOT_YET_CONNECTED: &str =
    "the peer is not yet connected; Supgang dials it at its next retry round. Retry shortly, or check `supgang peers`";
pub const PEER_AUTHORIZATION_LAPSED: &str = "the peer's session authorization has lapsed; Supgang renews it on its next contact. Retry shortly, or check `supgang peers`";
pub const PEER_SESSION_FAILED: &str = "the session to the peer failed during tunnel setup; Supgang reconnects on its own. Retry shortly, or check `supgang peers`";
/// Every computer must be able to reach itself.
pub const BLOCK_SELF: &str = "a computer cannot block itself";
/// The owner of this computer blocked the member here (ADR 0018).
pub const PEER_BLOCKED: &str = "the peer is blocked on this computer; `supgang unblock` admits it again";
/// The signing peer refused for a reason other than its owner's switch. It does
/// not tell a member which, so nobody can probe for key names.
pub const SIGNATURE_REFUSED: &str = "the signing peer refused this request itself, not through its remote-signing switch: it has no such key, the key's policy does not admit this computer or context, a limit was reached, or it could not complete the request";
/// The peer's owner refuses signing and key creation for every other member.
pub const REMOTE_SIGNING_OFF: &str = "the peer's owner turned off signing and key creation for other computers; only `supgang config set --remote-signing on` on that computer admits them again";
/// Immediate refusal when the remote peer has no free per-peer or total tunnel slot.
pub const PEER_AT_CAPACITY: &str =
    "the peer has reached its tunnel limit; close idle sessions or raise its limit with `supgang tunnel-limits`";
/// The peer exposes the service, but nothing on its loopback port accepted the
/// connection: the target's own server is down or its listen backlog is full.
pub const PEER_UPSTREAM_UNAVAILABLE: &str = "the peer exposes the service, but could not connect to its local server; check that the server on the peer is running and accepting connections";
/// Older services send this ambiguous reply for both refusal and setup timeout; current services do not emit it.
pub const LEGACY_SETUP_FAILED: &str =
    "peer refused the service or service setup timed out; check target exposure and runtime version";
