//! Safety numbers: 60 digits both sides compare to confirm they hold each other's real keys.

use sha2::{Digest, Sha512};

const ITERATIONS: usize = 5200;

pub fn safety_number(a: &[u8; 32], b: &[u8; 32]) -> String {
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    let mut digest = Sha512::new()
        .chain_update(b"detectline-messenger/safety-number/v1")
        .chain_update(first)
        .chain_update(second)
        .finalize();
    for _ in 0..ITERATIONS {
        digest = Sha512::new()
            .chain_update(digest)
            .chain_update(first)
            .chain_update(second)
            .finalize();
    }
    digest[..60]
        .chunks(5)
        .map(|c| {
            let n = c.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b)) % 100_000;
            format!("{n:05}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_for_both_sides_and_sixty_digits() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let n = safety_number(&a, &b);
        assert_eq!(n, safety_number(&b, &a));
        assert_eq!(n.replace(' ', "").len(), 60);
        assert_ne!(n, safety_number(&a, &[3u8; 32]));
    }
}
