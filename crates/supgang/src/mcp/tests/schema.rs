//! The published `fleet` output schema declares every serialized field.

use std::error::Error;

use serde_json::{Value, json};

/// Every key a fully populated fleet connection serializes must be declared in
/// the published output schema, which forbids additional properties. A field
/// added to the Rust type without the schema makes MCP clients reject `fleet`.
#[test]
fn fleet_connection_fields_are_all_declared_in_the_output_schema() -> Result<(), Box<dyn Error>> {
    use crate::cli_peer_types::{PathStatistics, PeerConnection, PeerRoute, RelayIdentity};

    let tools: Value = serde_json::from_str(include_str!("../../../assets/mcp-tools.json"))?;
    let fleet = tools
        .as_array()
        .and_then(|tools| tools.iter().find(|tool| tool.get("name") == Some(&json!("fleet"))))
        .ok_or("missing fleet tool")?;
    let path = PathStatistics {
        rtt_ms: 1,
        congestion_window_bytes: 1,
        congestion_events: 0,
        sent_packets: 1,
        lost_packets: 0,
        current_mtu: 1200,
        black_holes_detected: 0,
    };
    let direct = serde_json::to_value(PeerConnection {
        remote_address: Some("192.0.2.1:44330".to_owned()),
        route: Some(PeerRoute::Direct),
        received_datagrams: 1,
        sent_datagrams: 1,
        path: Some(path.clone()),
        active_tunnels: Some(0),
        tunnel_limit: Some(1),
    })?;
    // A relayed row: no address, and a route naming its relay (ADR 0016).
    let relayed = serde_json::to_value(PeerConnection {
        remote_address: None,
        route: Some(PeerRoute::Relayed {
            relay: RelayIdentity {
                node_id: "ab".repeat(32),
                name: Some("pro".to_owned()),
            },
        }),
        received_datagrams: 1,
        sent_datagrams: 1,
        path: Some(path),
        active_tunnels: Some(0),
        tunnel_limit: Some(1),
    })?;
    let relay = relayed.pointer("/route/relay").ok_or("missing relay")?;
    let required = fleet
        .pointer("/outputSchema/$defs/PeerConnection/required")
        .and_then(Value::as_array)
        .ok_or("missing required list")?;
    for key in required {
        let key = key.as_str().ok_or("required key is not a string")?;
        assert!(relayed.get(key).is_some(), "a relayed row lacks required {key}");
    }
    for (definition, value) in [
        ("PeerConnection", &direct),
        ("PeerConnection", &relayed),
        ("PathStatistics", direct.get("path").ok_or("missing path")?),
        ("RelayIdentity", relay),
    ] {
        let declared = fleet
            .pointer(&format!("/outputSchema/$defs/{definition}/properties"))
            .and_then(Value::as_object)
            .ok_or("missing schema definition")?;
        for key in value.as_object().ok_or("not an object")?.keys() {
            assert!(
                declared.contains_key(key),
                "{definition}.{key} is not in the fleet output schema"
            );
        }
    }
    let routes = fleet
        .pointer("/outputSchema/$defs/PeerRoute/oneOf")
        .and_then(Value::as_array)
        .ok_or("missing route variants")?;
    for value in [&direct, &relayed] {
        let route = value.get("route").and_then(Value::as_object).ok_or("missing route")?;
        let kind = route.get("kind").ok_or("missing kind")?;
        let variant = routes
            .iter()
            .find(|variant| variant.pointer("/properties/kind/const") == Some(kind))
            .ok_or("route kind is not declared")?;
        for key in route.keys() {
            assert!(
                variant.pointer(&format!("/properties/{key}")).is_some(),
                "route.{key} is not declared for its kind"
            );
        }
    }
    Ok(())
}

/// The fleet's own fields, the revoked members with no saved contact among
/// them, are declared too.
#[test]
fn fleet_revocation_fields_are_declared_in_the_output_schema() -> Result<(), Box<dyn Error>> {
    use crate::cli_peer_types::{PeersOutput, RevokedMemberRow};

    let tools: Value = serde_json::from_str(include_str!("../../../assets/mcp-tools.json"))?;
    let fleet = tools
        .as_array()
        .and_then(|tools| tools.iter().find(|tool| tool.get("name") == Some(&json!("fleet"))))
        .ok_or("missing fleet tool")?;
    let output = serde_json::to_value(PeersOutput {
        schema: crate::cli_peer::PEERS_SCHEMA.to_owned(),
        status: "ok".to_owned(),
        this_computer: None,
        peers: Vec::new(),
        update_notice: None,
        revocation_serial: Some(1),
        revoked_without_contact: vec![RevokedMemberRow {
            node_id: "ab".repeat(32),
            fingerprint: "abababab".to_owned(),
            status: "revoked".to_owned(),
        }],
    })?;
    for (path, value) in [
        ("/outputSchema/properties", &output),
        (
            "/outputSchema/$defs/RevokedMemberRow/properties",
            output.pointer("/revoked_without_contact/0").ok_or("missing row")?,
        ),
    ] {
        let declared = fleet.pointer(path).and_then(Value::as_object).ok_or("missing schema")?;
        for key in value.as_object().ok_or("not an object")?.keys() {
            assert!(declared.contains_key(key), "{key} is not declared at {path}");
        }
    }
    let limit = fleet.pointer("/outputSchema/properties/revoked_without_contact/maxItems");
    assert_eq!(limit, Some(&json!(crate::revocation::MAX_REVOKED_NODES)));
    Ok(())
}

/// The status tool's local-service report, with a hold, is declared in full.
#[test]
fn status_local_service_fields_are_declared_in_the_output_schema() -> Result<(), Box<dyn Error>> {
    use crate::platform_service::local_health::{Facts, assess};

    let tools: Value = serde_json::from_str(include_str!("../../../assets/mcp-tools.json"))?;
    let status = tools
        .as_array()
        .and_then(|tools| tools.iter().find(|tool| tool.get("name") == Some(&json!("status"))))
        .ok_or("missing status tool")?;
    let hold = crate::service_hold::Hold {
        reason: "away".to_owned(),
        since: 1,
    };
    for list in ["/outputSchema/required", "/outputSchema/properties"] {
        let declared = status.pointer(list).ok_or("missing status schema")?;
        let named = declared.as_array().map_or_else(
            || declared.get("local_service").is_some(),
            |names| names.contains(&json!("local_service")),
        );
        assert!(named, "local_service is missing from {list}");
    }
    let service = serde_json::to_value(assess(&Facts::NotInstalled, false, Ok(Some(hold)), "supgang"))?;
    for (path, value) in [
        ("/outputSchema/$defs/LocalService", &service),
        (
            "/outputSchema/$defs/ServiceHold",
            service.get("hold").ok_or("missing hold")?,
        ),
    ] {
        let schema = status.pointer(path).ok_or("missing schema")?;
        let declared = schema
            .get("properties")
            .and_then(Value::as_object)
            .ok_or("missing properties")?;
        let keys = value.as_object().ok_or("not an object")?;
        for key in keys.keys() {
            assert!(declared.contains_key(key), "{key} is not declared at {path}");
        }
        let required = schema
            .get("required")
            .and_then(Value::as_array)
            .ok_or("missing required list")?;
        assert_eq!(required.len(), keys.len(), "{path} does not require every field");
    }
    Ok(())
}
