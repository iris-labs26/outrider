//! Minimal zero-dependency Base64 encoder and decoder (RFC 4648 standard alphabet).

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Minimal zero-dependency Base64 encoder (RFC 4648 standard alphabet).
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let chunks = data.chunks(3);
    for chunk in chunks {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
        out.push(ALPHABET[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Minimal zero-dependency Base64 decoder (RFC 4648).
#[allow(dead_code)]
pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    const DECODE: [u8; 128] = {
        let mut table = [0xFFu8; 128];
        let alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut i = 0;
        while i < 64 {
            table[alpha[i] as usize] = i as u8;
            i += 1;
        }
        table
    };
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| *b != b'\n' && *b != b'\r' && *b != b' ')
        .collect();
    if !clean.len().is_multiple_of(4) {
        return Err("Invalid base64 length".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for chunk in clean.chunks(4) {
        let mut val = 0u32;
        let mut pad = 0;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                pad += 1;
            } else if b >= 128 || DECODE[b as usize] == 0xFF {
                return Err(format!("Invalid base64 character: {}", b as char));
            } else {
                val |= (DECODE[b as usize] as u32) << (6 * (3 - i));
            }
        }
        out.push((val >> 16) as u8);
        if pad < 2 {
            out.push((val >> 8) as u8);
        }
        if pad < 1 {
            out.push(val as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base64_encode_decode_roundtrip() {
        let test_cases: &[&[u8]] = &[
            b"",
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
            b"\x00\x01\x02\x03\xff\xfe\xfd",
            b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00",
        ];
        for &tc in test_cases {
            let encoded = base64_encode(tc);
            let decoded = base64_decode(&encoded).expect("decode should succeed");
            assert_eq!(tc, decoded.as_slice());
        }
    }

    #[test]
    fn test_base64_invalid_inputs() {
        assert!(base64_decode("invalid_len").is_err());
        assert!(base64_decode("!!!!").is_err());
    }
}
