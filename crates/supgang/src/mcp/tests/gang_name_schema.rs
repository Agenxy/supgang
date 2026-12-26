//! The fleet and resolve output schemas declare the owner-assigned gang name,
//! and the fleet schema a member's silence.

use std::error::Error;

use serde_json::{Value, json};

#[test]
fn a_gang_name_row_validates_against_the_fleet_and_resolve_schemas() -> Result<(), Box<dyn Error>> {
    let tools: Value = serde_json::from_str(include_str!("../../../assets/mcp-tools.json"))?;
    let find = |name: &str| {
        tools
            .as_array()
            .and_then(|tools| tools.iter().find(|tool| tool.get("name") == Some(&json!(name))))
            .ok_or_else(|| format!("missing {name} tool"))
    };
    let fleet = find("fleet")?;
    let row = serde_json::to_value(crate::cli_peer_types::PeerRow {
        name: "Basement".to_owned(),
        name_source: "device-signed".to_owned(),
        gang_name: Some("nas".into()),
        tags: vec!["home".to_owned()],
        fingerprint: "01010101".to_owned(),
        node_id: "01".repeat(32),
        connected: Some(true),
        // A relayed connection, so one row carries both peers/v7 additions.
        connection: Some(crate::cli_peer_types::PeerConnection {
            remote_address: None,
            route: Some(crate::cli_peer_types::PeerRoute::Relayed {
                relay: crate::cli_peer_types::RelayIdentity {
                    node_id: "ab".repeat(32),
                    name: Some("pro".to_owned()),
                },
            }),
            received_datagrams: 1,
            sent_datagrams: 1,
            path: None,
            active_tunnels: Some(0),
            tunnel_limit: Some(1),
        }),
        blocked: true,
        status: "fresh".to_owned(),
        generation: 0,
        sequence: 1,
        expires_at: 2,
        candidate_count: 0,
        addresses: Vec::new(),
        services: Vec::new(),
        release: None,
        silence: Some(crate::cli_peer_types::PeerSilence {
            unheard_seconds: 50_000,
            silent_after_seconds: 43_200,
            silent: false,
            exempt: Some("tagged away".to_owned()),
        }),
    })?;
    assert_eq!(row.get("gang_name"), Some(&json!("nas")));
    assert_eq!(row.pointer("/connection/route/kind"), Some(&json!("relayed")));
    let declared = fleet
        .pointer("/outputSchema/$defs/PeerRow/properties")
        .and_then(Value::as_object)
        .ok_or("missing PeerRow schema")?;
    for key in row.as_object().ok_or("not an object")?.keys() {
        assert!(
            declared.contains_key(key),
            "PeerRow.{key} is not in the fleet output schema"
        );
    }
    let connection_schema = fleet
        .pointer("/outputSchema/$defs/PeerConnection/properties")
        .and_then(Value::as_object)
        .ok_or("missing PeerConnection schema")?;
    for key in row
        .get("connection")
        .and_then(Value::as_object)
        .ok_or("missing connection")?
        .keys()
    {
        assert!(
            connection_schema.contains_key(key),
            "PeerConnection.{key} is not in the fleet output schema"
        );
    }
    let silence_schema = fleet
        .pointer("/outputSchema/$defs/PeerSilence")
        .ok_or("missing PeerSilence schema")?;
    let silence = row.get("silence").and_then(Value::as_object).ok_or("missing silence")?;
    for key in silence.keys() {
        assert!(
            silence_schema.pointer(&format!("/properties/{key}")).is_some(),
            "PeerSilence.{key} is not in the fleet output schema"
        );
    }
    for required in silence_schema
        .get("required")
        .and_then(Value::as_array)
        .ok_or("missing PeerSilence required list")?
    {
        let key = required.as_str().ok_or("required key is not a string")?;
        assert!(silence.contains_key(key), "a silence row lacks required {key}");
    }
    for declared_type in [
        declared.get("gang_name"),
        find("resolve")?.pointer("/outputSchema/properties/gang_name"),
    ] {
        assert_eq!(
            declared_type.and_then(|property| property.get("type")),
            Some(&json!(["string", "null"])),
            "gang_name must be declared as an optional string"
        );
    }
    let resolved = serde_json::to_value(crate::cli_peer_types::ResolveOutput {
        schema: "supgang.resolve/v5".to_owned(),
        status: "ok".to_owned(),
        node_id: "01".repeat(32),
        name: "Basement".to_owned(),
        gang_name: Some("nas".to_owned()),
        tags: Vec::new(),
        fingerprint: "01010101".to_owned(),
        generation: 0,
        sequence: 1,
        issued_at: 1,
        expires_at: 2,
        candidates: Vec::new(),
        services: Vec::new(),
    })?;
    let declared = find("resolve")?
        .pointer("/outputSchema/properties")
        .and_then(Value::as_object)
        .ok_or("missing resolve schema")?;
    for key in resolved.as_object().ok_or("not an object")?.keys() {
        assert!(declared.contains_key(key), "resolve.{key} is not in the output schema");
    }
    Ok(())
}
