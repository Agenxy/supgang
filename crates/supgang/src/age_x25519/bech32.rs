//! Minimal bounded BIP-173 Bech32 (not Bech32m), as age uses for keys.

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATORS: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
const CHECKSUM_LEN: usize = 6;
/// Upper bound on any accepted string; age secret keys are 74 characters.
const MAX_TEXT: usize = 128;

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    let mut checksum: u32 = 1;
    for value in values {
        let top = checksum >> 25;
        checksum = ((checksum & 0x01ff_ffff) << 5) ^ u32::from(value);
        for (bit, generator) in GENERATORS.iter().enumerate() {
            if (top >> bit) & 1 == 1 {
                checksum ^= generator;
            }
        }
    }
    checksum
}

fn hrp_expand(hrp: &[u8]) -> impl Iterator<Item = u8> + '_ {
    hrp.iter()
        .map(|byte| byte >> 5)
        .chain(core::iter::once(0))
        .chain(hrp.iter().map(|byte| byte & 0x1f))
}

/// Verify a complete checksum over already lowercased HRP and 5-bit values.
pub fn verify_checksum(hrp: &[u8], values: &[u8]) -> bool {
    polymod(hrp_expand(hrp).chain(values.iter().copied())) == 1
}

fn create_checksum(hrp: &[u8], values: &[u8]) -> [u8; CHECKSUM_LEN] {
    let modulus = polymod(
        hrp_expand(hrp)
            .chain(values.iter().copied())
            .chain([0_u8; CHECKSUM_LEN]),
    ) ^ 1;
    core::array::from_fn(|index| {
        let shift = 5 * (5 - index);
        u8::try_from((modulus >> shift) & 0x1f).unwrap_or(0)
    })
}

fn to_five_bits(data: &[u8]) -> Vec<u8> {
    let mut values = Vec::with_capacity(data.len() * 8 / 5 + 1);
    let mut accumulator: u32 = 0;
    let mut bits = 0_u32;
    for byte in data {
        accumulator = (accumulator << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            values.push(u8::try_from((accumulator >> bits) & 0x1f).unwrap_or(0));
        }
        accumulator &= (1 << bits) - 1;
    }
    if bits > 0 {
        values.push(u8::try_from((accumulator << (5 - bits)) & 0x1f).unwrap_or(0));
    }
    values
}

fn from_five_bits(values: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut data = Vec::with_capacity(values.len() * 5 / 8);
    let mut accumulator: u32 = 0;
    let mut bits = 0_u32;
    for value in values {
        accumulator = (accumulator << 5) | u32::from(*value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            data.push(u8::try_from((accumulator >> bits) & 0xff).unwrap_or(0));
        }
        accumulator &= (1 << bits) - 1;
    }
    if bits >= 5 || accumulator != 0 {
        return Err("bech32 payload has invalid padding");
    }
    Ok(data)
}

/// Encode bytes under a lowercase HRP.
///
/// # Errors
/// Refuses an empty, non-lowercase, or out-of-range HRP and an over-long result.
pub fn encode(hrp: &str, data: &[u8]) -> Result<String, &'static str> {
    let hrp_bytes = hrp.as_bytes();
    if hrp_bytes.is_empty()
        || !hrp_bytes
            .iter()
            .all(|byte| (33..=126).contains(byte) && !byte.is_ascii_uppercase())
    {
        return Err("invalid bech32 human-readable part");
    }
    let values = to_five_bits(data);
    let checksum = create_checksum(hrp_bytes, &values);
    let mut text = String::with_capacity(hrp.len() + 1 + values.len() + CHECKSUM_LEN);
    text.push_str(hrp);
    text.push('1');
    for value in values.iter().chain(checksum.iter()) {
        text.push(char::from(
            *CHARSET.get(usize::from(*value)).ok_or("bech32 value out of range")?,
        ));
    }
    if text.len() > MAX_TEXT {
        return Err("bech32 string is too long");
    }
    Ok(text)
}

/// Decode a Bech32 string, returning the lowercased HRP and payload bytes.
///
/// # Errors
/// Refuses over-long or mixed-case text, a missing separator, an empty HRP,
/// an unknown character, a short or invalid checksum, and nonzero padding.
pub fn decode(text: &str) -> Result<(String, Vec<u8>), &'static str> {
    if text.len() > MAX_TEXT {
        return Err("bech32 string is too long");
    }
    let bytes = text.as_bytes();
    if !bytes.iter().all(|byte| (33..=126).contains(byte)) {
        return Err("bech32 string has a character outside printable ASCII");
    }
    let has_lower = bytes.iter().any(u8::is_ascii_lowercase);
    let has_upper = bytes.iter().any(u8::is_ascii_uppercase);
    if has_lower && has_upper {
        return Err("bech32 string has mixed case");
    }
    let lower = text.to_ascii_lowercase();
    let separator = lower.rfind('1').ok_or("bech32 separator is missing")?;
    let (hrp, rest) = lower.split_at(separator);
    let payload = rest.get(1..).ok_or("bech32 separator is missing")?;
    if hrp.is_empty() || payload.len() < CHECKSUM_LEN {
        return Err("bech32 string is too short");
    }
    let mut values = Vec::with_capacity(payload.len());
    for byte in payload.bytes() {
        let value = CHARSET
            .iter()
            .position(|candidate| *candidate == byte)
            .ok_or("bech32 string has an invalid character")?;
        values.push(u8::try_from(value).map_err(|_| "bech32 value out of range")?);
    }
    if !verify_checksum(hrp.as_bytes(), &values) {
        return Err("bech32 checksum is invalid");
    }
    let data_len = values.len() - CHECKSUM_LEN;
    let data = from_five_bits(values.get(..data_len).ok_or("bech32 string is too short")?)?;
    Ok((hrp.to_owned(), data))
}
