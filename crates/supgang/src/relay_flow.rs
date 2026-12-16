//! The member relay data path (ADR 0016, part 2), independent of the service.
//!
//! A relay splices two authenticated member sessions with a typed stream on
//! each. It sees only the end members' inner QUIC packets: the requester and
//! the target run an ordinary pinned-TLS, device-proved Supgang session over
//! a virtual socket whose datagrams travel inside the spliced streams.

pub mod guard;
pub mod socket;
pub mod splice;
pub mod wire;

#[cfg(test)]
mod tests;
