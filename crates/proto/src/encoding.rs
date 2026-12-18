//! Text encodings for keys and IDs.

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use data_encoding::{Encoding, Specification};
use std::sync::OnceLock;

/// Crockford base32 (no I, L, O or U), used for everything a person reads or types: account IDs
/// and account keys. Decoding is case-insensitive.
pub fn crockford() -> &'static Encoding {
    static ENC: OnceLock<Encoding> = OnceLock::new();
    ENC.get_or_init(|| {
        let mut spec = Specification::new();
        spec.symbols.push_str("0123456789ABCDEFGHJKMNPQRSTVWXYZ");
        spec.translate.from.push_str("abcdefghjkmnpqrstvwxyzoOiIlL");
        spec.translate.to.push_str("ABCDEFGHJKMNPQRSTVWXYZ001111");
        spec.encoding().expect("valid base32 specification")
    })
}

/// Strips the characters people put in to make codes readable: dashes, spaces and underscores.
pub fn strip_separators(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '-' | ' ' | '_' | '\t' | '\n' | '\r'))
        .collect()
}

/// Splits a code into groups of four separated by dashes: `ABCD-EFGH-…`.
pub fn group4(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    chars
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

/// Standard base64 without padding, for keys and ciphertext on the wire.
pub fn b64(bytes: &[u8]) -> String {
    STANDARD_NO_PAD.encode(bytes)
}

pub fn unb64(s: &str) -> Option<Vec<u8>> {
    STANDARD_NO_PAD.decode(s.trim_end_matches('=')).ok()
}

/// Decodes base64 into exactly `N` bytes.
pub fn unb64_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    unb64(s)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crockford_round_trip_and_lenient_decoding() {
        let bytes = [0x12u8, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x01, 0x23];
        let text = crockford().encode(&bytes);
        assert_eq!(text.len(), 16);
        assert_eq!(
            crockford().decode(text.to_lowercase().as_bytes()).unwrap(),
            bytes
        );
        // O and I/L are read as 0 and 1
        let zero = crockford().encode(&[0u8; 5]);
        assert_eq!(
            crockford()
                .decode(zero.replace('0', "O").as_bytes())
                .unwrap(),
            [0u8; 5]
        );
    }

    #[test]
    fn grouping() {
        assert_eq!(group4("ABCDEFGHIJ"), "ABCD-EFGH-IJ");
        assert_eq!(strip_separators("AB-CD EF_GH"), "ABCDEFGH");
    }

    #[test]
    fn base64_lengths() {
        assert_eq!(unb64_array::<4>(&b64(&[1, 2, 3, 4])), Some([1, 2, 3, 4]));
        assert_eq!(unb64_array::<5>(&b64(&[1, 2, 3, 4])), None);
        assert_eq!(unb64("not base64!"), None);
    }
}
