//! Small helpers: hex, SHA-256, big-endian numbers, random bytes.

pub fn hex(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(D[(b >> 4) as usize] as char);
        s.push(D[(b & 15) as usize] as char);
    }
    s
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let v = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    s.chunks(2).map(|p| Some(v(p[0])? << 4 | v(p[1])?)).collect()
}

/// Lowercase hex of exactly `bytes` bytes.
pub fn is_hex(s: &str, bytes: usize) -> bool {
    s.len() == bytes * 2 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

#[cfg(feature = "tap")]
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(feature = "tap")]
pub fn random_bytes<const N: usize>() -> [u8; N] {
    use rand_core::{OsRng, RngCore};
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

/// The powers of two an amount is, largest first, none above `top` (0: no cap). It makes as many pieces as
/// `binary_len` counts: count them first where the amount is not bounded.
pub fn binary(n: u64, top: u64) -> Vec<u64> {
    let mut out = Vec::new();
    let cap = if top > 0 { top } else { 1u64 << 62 };
    let mut d = 1u64;
    // `d <= n / 2` is `d * 2 <= n` with no overflow at a top of 2^63
    while d <= n / 2 && d <= cap / 2 {
        d *= 2;
    }
    let mut rest = n;
    while d >= 1 {
        while rest >= d {
            out.push(d);
            rest -= d;
        }
        d /= 2;
    }
    out
}

/// How many pieces `binary(n, top)` cuts, counted without making them: `n` in pieces of the largest power
/// of two at most `n` and the cap, then the rest in its own bits.
pub fn binary_len(n: u64, top: u64) -> usize {
    let cap = if top > 0 { top } else { 1u64 << 62 };
    let mut d = 1u64;
    while d <= n / 2 && d <= cap / 2 {
        d *= 2;
    }
    (n / d) as usize + (n % d).count_ones() as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binary_cuts() {
        assert_eq!(binary(13, 0), vec![8, 4, 1]);
        assert_eq!(binary(0, 0), Vec::<u64>::new());
        assert_eq!(binary(20, 4), vec![4, 4, 4, 4, 4]);
        assert_eq!(unhex("0aFf"), Some(vec![10, 255]));
        assert_eq!(hex(&[1, 171]), "01ab");
    }

    /// The cut as it was before `d * 2` could overflow (rust-core-1): kept to compare against.
    fn old_binary(n: u64, top: u64) -> Vec<u64> {
        let mut out = Vec::new();
        let cap = if top > 0 { top } else { 1u64 << 62 };
        let mut d = 1u64;
        while d * 2 <= n && d * 2 <= cap {
            d *= 2;
        }
        let mut rest = n;
        while d >= 1 {
            while rest >= d {
                out.push(d);
                rest -= d;
            }
            d /= 2;
        }
        out
    }

    /// At a top of 2^63 and an amount of 2^63 or more, the cut ends (it overflowed in a debug build and
    /// never ended in a release one).
    #[test]
    fn binary_at_the_top_bit_ends() {
        let all = binary(u64::MAX, 1 << 63);
        assert_eq!(all.len(), 64);
        assert_eq!(all[0], 1 << 63);
        assert_eq!(all.iter().fold(0u64, |a, b| a.checked_add(*b).unwrap()), u64::MAX);
        assert_eq!(binary(0xC000_0000_0000_0000, 1 << 63), vec![1 << 63, 1 << 62]);
        assert_eq!(binary(u64::MAX, 0).len(), 3 + 62, "no cap: 2^62 at most");
        assert_eq!(binary_len(u64::MAX, 1 << 63), 64);
        assert_eq!(binary_len(1 << 38, 1 << 15), 1 << 23, "counted, not made");
    }

    /// `binary_len` is `binary().len()`, and the cut is the one it was, for every amount to 2^12 and a
    /// spread to 10^6, at no cap and at every power of two to 2^20.
    #[test]
    fn binary_is_unchanged_and_binary_len_counts_it() {
        let tops: Vec<u64> = std::iter::once(0).chain((0..=20).map(|k| 1u64 << k)).collect();
        let amounts = (0..=4096u64).chain((4097..=1_000_000).step_by(997)).chain([1_000_000]);
        for n in amounts {
            for &top in &tops {
                // a cut of more than 2^14 pieces is left out: it only costs time (no cap is a top of 2^62)
                let cap = if top == 0 { 1u64 << 62 } else { top };
                if n / cap > 1 << 14 {
                    continue;
                }
                let b = binary(n, top);
                assert_eq!(b, old_binary(n, top), "binary({n}, {top})");
                assert_eq!(binary_len(n, top), b.len(), "binary_len({n}, {top})");
            }
        }
    }
}
