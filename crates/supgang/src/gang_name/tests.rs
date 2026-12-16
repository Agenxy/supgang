use super::{
    GANG_NAMES_VERSION, GangName, GangNameBook, GangNameEntry, GangNameError, GangNameLookup, GangNameMap,
    GangNameUpdate, MAX_GANG_NAME_ENTRIES, MAX_SIGNED_GANG_NAMES_BYTES, SignedGangNameMap, decode_announce,
    decode_signed_gang_names, encode_announce, encode_signed_gang_names,
};
use crate::{
    identity::RootIdentity,
    ids::NodeId,
    revocation::{REVOCATION_VERSION, RevocationList},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn name(text: &str) -> Result<GangName, GangNameError> {
    GangName::parse(text)
}

fn set(map: Option<&GangNameMap>, root: &RootIdentity, text: &str, node: NodeId, replace: bool) -> GangNameMap {
    let update = GangNameUpdate::Set {
        name: GangName::parse(text).unwrap_or_else(|_| unreachable!()),
        node_id: node,
        replace,
    };
    GangNameMap::next(map, root.hive_id(), &update, 100)
        .ok()
        .flatten()
        .unwrap_or_else(|| unreachable!())
}

#[test]
fn gang_names_are_lowercase_dns_labels() -> TestResult {
    assert_eq!(name("NAS")?.as_str(), "nas");
    assert_eq!(name("office-mac-2")?.as_str(), "office-mac-2");
    assert_eq!(name(&"z".repeat(63))?.as_str().len(), 63);
    for invalid in ["", "-nas", "nas-", "na s", "nas.local", "über", &"a".repeat(64), "na_s"] {
        assert!(
            matches!(name(invalid), Err(GangNameError::InvalidName)),
            "{invalid} accepted"
        );
    }
    assert!(matches!(name("deadbeef"), Err(GangNameError::FingerprintLike)));
    assert_eq!(name("cafe")?.as_str(), "cafe");
    Ok(())
}

#[test]
fn signed_map_round_trips_and_refuses_another_signer() -> TestResult {
    let root = RootIdentity::generate()?;
    let impostor = RootIdentity::generate()?;
    let node = NodeId::from_bytes([7; 32]);
    let map = set(None, &root, "nas", node, false);
    let signed = SignedGangNameMap::sign(map.clone(), &root)?;
    let decoded = decode_signed_gang_names(&encode_signed_gang_names(&signed)?)?;
    decoded.verify(&root.verifying_key())?;
    assert_eq!(
        decoded.map.get(&name("nas")?).and_then(|entry| entry.node_id),
        Some(node)
    );

    // A map signed by any key but this hive's root is refused, whether it
    // names this hive or its own.
    let forged = SignedGangNameMap {
        map: map.clone(),
        signature: SignedGangNameMap::sign(
            GangNameMap {
                hive_id: impostor.hive_id(),
                ..map.clone()
            },
            &impostor,
        )?
        .signature,
    };
    assert!(matches!(
        forged.verify(&root.verifying_key()),
        Err(GangNameError::InvalidSignature)
    ));
    let foreign = SignedGangNameMap::sign(
        GangNameMap {
            hive_id: impostor.hive_id(),
            ..map
        },
        &impostor,
    )?;
    assert!(matches!(
        foreign.verify(&root.verifying_key()),
        Err(GangNameError::HiveRootMismatch)
    ));
    assert!(matches!(
        SignedGangNameMap::sign(decoded.map.clone(), &impostor),
        Err(GangNameError::HiveRootMismatch)
    ));

    let mut changed = decoded;
    changed.map.issued_at = 101;
    assert!(matches!(
        changed.verify(&root.verifying_key()),
        Err(GangNameError::InvalidSignature)
    ));
    Ok(())
}

#[test]
fn reassignment_needs_replace_and_removal_keeps_the_name_reserved() -> TestResult {
    let root = RootIdentity::generate()?;
    let first = NodeId::from_bytes([1; 32]);
    let second = NodeId::from_bytes([2; 32]);
    let map = set(None, &root, "nas", first, false);
    assert_eq!(map.serial, 1);
    let hive = root.hive_id();
    let take = GangNameUpdate::Set {
        name: name("nas")?,
        node_id: second,
        replace: false,
    };
    assert!(matches!(
        GangNameMap::next(Some(&map), hive, &take, 100),
        Err(GangNameError::NameTaken)
    ));
    let rename = GangNameUpdate::Set {
        name: name("storage")?,
        node_id: first,
        replace: false,
    };
    assert!(matches!(
        GangNameMap::next(Some(&map), hive, &rename, 100),
        Err(GangNameError::NodeAlreadyNamed)
    ));
    let same = GangNameUpdate::Set {
        name: name("nas")?,
        node_id: first,
        replace: false,
    };
    assert!(GangNameMap::next(Some(&map), hive, &same, 100)?.is_none());

    let renamed = set(Some(&map), &root, "storage", first, true);
    assert_eq!(renamed.serial, 2);
    assert_eq!(renamed.name_of(&first), Some(&name("storage")?));
    assert_eq!(renamed.get(&name("nas")?).map(|entry| entry.node_id), Some(None));

    let removed = GangNameMap::next(
        Some(&renamed),
        hive,
        &GangNameUpdate::Remove { name: name("storage")? },
        90,
    )?
    .ok_or("removal changed nothing")?;
    assert_eq!(removed.serial, 3);
    assert_eq!(removed.issued_at, 100, "issue time never moves backwards");
    assert!(removed.name_of(&first).is_none());
    assert!(matches!(
        GangNameMap::next(
            Some(&removed),
            hive,
            &GangNameUpdate::Remove { name: name("absent")? },
            100
        ),
        Err(GangNameError::UnknownName)
    ));
    Ok(())
}

#[test]
fn shape_rejects_duplicate_nodes_disorder_and_overflow() -> TestResult {
    let root = RootIdentity::generate()?;
    let node = NodeId::from_bytes([3; 32]);
    let entry = |text: &str, node_id| -> Result<GangNameEntry, GangNameError> {
        Ok(GangNameEntry {
            name: name(text)?,
            node_id,
        })
    };
    let base = GangNameMap {
        version: GANG_NAMES_VERSION,
        hive_id: root.hive_id(),
        serial: 1,
        issued_at: 1,
        entries: vec![entry("alpha", Some(node))?, entry("beta", Some(node))?],
    };
    assert!(matches!(base.validate_shape(), Err(GangNameError::NodeNamedTwice)));
    let unordered = GangNameMap {
        entries: vec![entry("beta", None)?, entry("alpha", None)?],
        ..base
    };
    assert!(matches!(unordered.validate_shape(), Err(GangNameError::Unordered)));
    let zero = GangNameMap {
        serial: 0,
        entries: Vec::new(),
        ..base
    };
    assert!(matches!(zero.validate_shape(), Err(GangNameError::InvalidSerial)));

    // The largest possible map still fits its signed byte budget.
    let mut entries = (0..MAX_GANG_NAME_ENTRIES)
        .map(|index| entry(&format!("{index:0>3}-{}", "n".repeat(59)), None))
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    for (index, value) in entries.iter_mut().enumerate() {
        let mut bytes = [0_u8; 32];
        bytes
            .get_mut(..8)
            .ok_or("short node")?
            .copy_from_slice(&u64::try_from(index)?.to_be_bytes());
        value.node_id = Some(NodeId::from_bytes(bytes));
    }
    let full = GangNameMap { entries, ..base };
    let signed = SignedGangNameMap::sign(full.clone(), &root)?;
    assert!(encode_signed_gang_names(&signed)?.len() <= MAX_SIGNED_GANG_NAMES_BYTES);
    assert!(matches!(
        GangNameMap::next(
            Some(&full),
            root.hive_id(),
            &GangNameUpdate::Set {
                name: name("one-more")?,
                node_id: NodeId::from_bytes([0xff; 32]),
                replace: true,
            },
            1
        ),
        Err(GangNameError::Full)
    ));
    Ok(())
}

#[test]
fn lookup_is_exact_and_refuses_removed_and_revoked_names() -> TestResult {
    let root = RootIdentity::generate()?;
    let live = NodeId::from_bytes([1; 32]);
    let revoked = NodeId::from_bytes([2; 32]);
    let map = set(None, &root, "nas", live, false);
    let map = set(Some(&map), &root, "old-mac", revoked, false);
    let map = set(Some(&map), &root, "gone", NodeId::from_bytes([3; 32]), false);
    let map = GangNameMap::next(
        Some(&map),
        root.hive_id(),
        &GangNameUpdate::Remove { name: name("gone")? },
        100,
    )?
    .ok_or("unchanged")?;
    let revocations = RevocationList {
        version: REVOCATION_VERSION,
        hive_id: root.hive_id(),
        serial: 1,
        issued_at: 1,
        revoked_nodes: vec![revoked],
    };
    let book = GangNameBook::new(Some(&map), &revocations);
    assert_eq!(book.lookup("NAS"), GangNameLookup::Bound(live));
    assert_eq!(book.lookup("na"), GangNameLookup::Unknown);
    assert_eq!(book.lookup("nass"), GangNameLookup::Unknown);
    assert_eq!(book.lookup("old-mac"), GangNameLookup::Revoked(revoked));
    assert_eq!(book.lookup("gone"), GangNameLookup::Removed);
    assert_eq!(book.lookup("not a label"), GangNameLookup::Unknown);
    assert_eq!(GangNameBook::default().lookup("nas"), GangNameLookup::Unknown);
    Ok(())
}

#[test]
fn announce_is_canonical_and_bounded() -> TestResult {
    let encoded = encode_announce(42)?;
    assert_eq!(decode_announce(&encoded)?, 42);
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(decode_announce(&trailing).is_err());
    assert!(decode_announce(&encode_announce(0)?).is_err());
    // Neither existing datagram decoder accepts an announcement, so an older
    // member ignores it instead of misreading it.
    assert!(crate::rendezvous::decode(&encoded).is_err());
    assert!(crate::release::decode_frame(&encoded).is_err());
    assert!(crate::relay_grant::wire::decode_announcement(&encoded).is_err());
    Ok(())
}

/// The gang-name and relay-grant announcements have distinct datagram kinds,
/// and each decoder refuses the other's kind even in its own shape.
#[test]
fn gang_name_and_relay_grant_announcements_refuse_each_others_kind() -> TestResult {
    let frame = |fields: u64, kind: u8, digest: bool| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut output = Vec::new();
        let mut encoder = minicbor::Encoder::new(&mut output);
        encoder.array(fields)?.u8(1)?.u8(kind)?.u64(7)?;
        if digest {
            encoder.bytes(&[9_u8; 32])?;
        }
        Ok(output)
    };
    let gang = encode_announce(7)?;
    let relay = crate::relay_grant::wire::encode_announcement(&crate::relay_grant::wire::Announcement {
        serial: 7,
        digest: [9; 32],
    })?;
    assert_eq!(gang.get(2), Some(&5), "gang-name announce is datagram kind 5");
    assert_eq!(relay.get(2), Some(&4), "relay-grant announce is datagram kind 4");
    assert!(decode_announce(&relay).is_err());
    assert!(crate::relay_grant::wire::decode_announcement(&gang).is_err());
    // Each kind in the other's exact shape is still refused.
    assert_eq!(frame(3, 5, false)?, gang);
    assert_eq!(frame(4, 4, true)?, relay);
    assert!(decode_announce(&frame(3, 4, false)?).is_err());
    assert!(crate::relay_grant::wire::decode_announcement(&frame(4, 5, true)?).is_err());
    Ok(())
}
