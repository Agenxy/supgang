use super::{Identity, Recipient, bech32, encrypt};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn bech32_accepts_bip173_vectors_and_refuses_invalid_strings() -> Result<(), Box<dyn std::error::Error>> {
    for valid in [
        "A12UEL5L",
        "a12uel5l",
        "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
        "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
        "11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j",
        "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
        "?1ezyfcl",
    ] {
        let lower = valid.to_ascii_lowercase();
        let separator = lower.rfind('1').ok_or("separator")?;
        let (hrp, rest) = lower.split_at(separator);
        let values = rest
            .bytes()
            .skip(1)
            .map(|byte| {
                b"qpzry9x8gf2tvdw0s3jn54khce6mua7l"
                    .iter()
                    .position(|candidate| *candidate == byte)
                    .and_then(|value| u8::try_from(value).ok())
                    .ok_or("charset")
            })
            .collect::<Result<Vec<_>, _>>()?;
        assert!(bech32::verify_checksum(hrp.as_bytes(), &values), "{valid}");
    }
    for invalid in [
        "pzry9x0s0muk",
        "1pzry9x0s0muk",
        "x1b4n0q5v",
        "li1dgmt3",
        "A1G7SGD8",
        "10a06t8",
        "1qzzfhee",
        "a12UEL5L",
    ] {
        assert!(bech32::decode(invalid).is_err(), "{invalid}");
    }
    let encoded = bech32::encode("age", &[7_u8; 32])?;
    assert_eq!(bech32::decode(&encoded)?, ("age".to_owned(), vec![7_u8; 32]));
    Ok(())
}

/// `testdata/example.age` and its key from the age v1.2.1 Go module (BSD-3-Clause),
/// produced by the reference implementation; the key is a published test key.
#[test]
fn decrypts_the_reference_age_x25519_example() -> Result<(), Box<dyn std::error::Error>> {
    let encrypted = hex::decode(include_str!("../../tests/fixtures/age-reference-x25519-v1.hex").trim())?;
    let identity = Identity::parse("AGE-SECRET-KEY-184JMZMVQH3E6U0PSL869004Y3U2NYV7R30EU99CSEDNPH02YUVFSZW44VU")?;
    assert_eq!(identity.decrypt(&encrypted)?.as_slice(), b"Black lives matter.");
    assert!(Identity::generate()?.decrypt(&encrypted).is_err());
    let mut changed = encrypted;
    *changed.last_mut().ok_or("empty")? ^= 1;
    assert!(identity.decrypt(&changed).is_err());
    Ok(())
}

#[test]
fn x25519_round_trip_wrong_identity_and_tamper_refusal() -> Result<(), Box<dyn std::error::Error>> {
    let identity = Identity::generate()?;
    let recipient = identity.recipient()?;
    assert!(recipient.as_str().starts_with("age1"));
    assert_eq!(recipient.as_str().len(), 62);
    let plaintext = b"test-only share text\n";
    let encrypted = encrypt(plaintext, &recipient)?;
    assert!(encrypted.starts_with(b"age-encryption.org/v1\n-> X25519 "));
    assert_eq!(identity.decrypt(&encrypted)?.as_slice(), plaintext);
    // The stanza carries an ephemeral share, never the recipient key itself.
    assert!(!encrypted.windows(32).any(|window| window == recipient.key()));
    assert!(!encrypted.windows(4).any(|window| window == b"age1"));
    // Two encryptions of the same plaintext differ.
    assert_ne!(encrypt(plaintext, &recipient)?.as_slice(), encrypted.as_slice());
    assert!(Identity::generate()?.decrypt(&encrypted).is_err());
    for index in [40, encrypted.len() - 40, encrypted.len() - 1] {
        let mut changed = encrypted.to_vec();
        *changed.get_mut(index).ok_or("index")? ^= 1;
        assert!(identity.decrypt(&changed).is_err(), "tamper at {index}");
    }
    assert!(encrypt(b"", &recipient).is_err());
    Ok(())
}

#[test]
fn recipient_parser_refuses_malformed_and_foreign_keys() -> Result<(), Box<dyn std::error::Error>> {
    let good = Identity::generate()?.recipient()?;
    let text = good.as_str();
    assert_eq!(Recipient::parse(text)?, good);
    let upper = text.to_ascii_uppercase();
    let mut flipped = text.to_owned().into_bytes();
    let last = flipped.last_mut().ok_or("empty")?;
    *last = if *last == b'q' { b'p' } else { b'q' };
    let flipped = String::from_utf8(flipped)?;
    let secret_like = bech32::encode("age-secret-key-", &[9_u8; 32])?.to_ascii_uppercase();
    let plugin = bech32::encode("age1yubikey", &[9_u8; 33])?;
    let short = bech32::encode("age", &[9_u8; 31])?;
    let long = bech32::encode("age", &[9_u8; 33])?;
    let low_order = bech32::encode("age", &[0_u8; 32])?;
    let identity_point = {
        let mut one = [0_u8; 32];
        one[0] = 1;
        bech32::encode("age", &one)?
    };
    let too_long = format!("{text}{}", "q".repeat(40));
    for bad in [
        "",
        "age1",
        "age",
        upper.as_str(),
        flipped.as_str(),
        secret_like.as_str(),
        plugin.as_str(),
        short.as_str(),
        long.as_str(),
        low_order.as_str(),
        identity_point.as_str(),
        too_long.as_str(),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
        " age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
    ] {
        assert!(Recipient::parse(bad).is_err(), "{bad:?}");
    }
    Ok(())
}

#[test]
fn two_encodings_of_one_point_reduce_to_one_canonical_u_and_only_the_canonical_one_parses() -> TestResult {
    use super::canonical_u;
    let good = Identity::generate()?.recipient()?;
    let mut high_bit = *good.key();
    *high_bit.last_mut().ok_or("key")? |= 0x80;
    assert_eq!(canonical_u(&high_bit), *good.key());
    assert_eq!(canonical_u(good.key()), good.canonical_key());

    // u = 9 (the base point) and u = 9 + p name the same point.
    let mut nine = [0_u8; 32];
    *nine.first_mut().ok_or("key")? = 9;
    let mut nine_plus_p = [0xff_u8; 32];
    *nine_plus_p.first_mut().ok_or("key")? = 0xed + 9;
    *nine_plus_p.last_mut().ok_or("key")? = 0x7f;
    assert_eq!(canonical_u(&nine_plus_p), nine);
    let mut p_exact = [0xff_u8; 32];
    *p_exact.first_mut().ok_or("key")? = 0xed;
    *p_exact.last_mut().ok_or("key")? = 0x7f;
    assert_eq!(canonical_u(&p_exact), [0_u8; 32]);
    let mut below_p = p_exact;
    *below_p.first_mut().ok_or("key")? = 0xec;
    assert_eq!(canonical_u(&below_p), below_p);

    assert!(Recipient::parse(&bech32::encode("age", &nine)?).is_ok());
    for alias in [high_bit, nine_plus_p] {
        let problem = Recipient::parse(&bech32::encode("age", &alias)?)
            .err()
            .ok_or("expected refusal")?;
        assert!(problem.contains("canonical u-coordinate"), "{problem}");
    }
    Ok(())
}

#[test]
fn post_quantum_keys_are_refused_with_a_keygen_hint_before_any_length_check() -> Result<(), Box<dyn std::error::Error>>
{
    // age 1.3+ `age-keygen` writes ML-KEM-768 hybrid recipients of about 1960 characters.
    let pq_recipient = format!("age1pq1{}", "q".repeat(1953));
    for text in [pq_recipient.as_str(), "age1pq1", "AGE1PQ1QQQQ"] {
        assert_eq!(Recipient::parse(text), Err(super::PQ_RECIPIENT_REFUSAL), "{text}");
    }
    assert!(super::PQ_RECIPIENT_REFUSAL.contains("age-keygen -pq=false"));
    let pq_identity = format!("AGE-SECRET-KEY-PQ-1{}", "Q".repeat(58));
    let refusal = Identity::parse(&pq_identity).err().ok_or("expected refusal")?;
    assert!(refusal.contains("age-keygen -pq=false"), "{refusal}");

    // A classic key whose Bech32 data happens to begin `pq` still parses: the
    // first byte 0x08 encodes as `p`, the next five zero bits as `q`.
    let mut key = [1_u8; 32];
    key[0] = 0x08;
    key[1] = 0x00;
    let classic = bech32::encode("age", &key)?;
    assert!(
        classic.starts_with("age1pq") && !classic.starts_with("age1pq1"),
        "{classic}"
    );
    assert_eq!(classic.len(), 62);
    assert_eq!(Recipient::parse(&classic)?.as_str(), classic);
    Ok(())
}
