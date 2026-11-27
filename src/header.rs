//! Bitcoin block headers for the card's clock (doc §4.7, `08b-block-headers.js`).
//! The card checks the work itself; these checks only keep a phone from carrying junk.

use crate::util::sha256;

/// The most a header given to a card may be ahead of the reader's clock, in seconds.
pub const AHEAD_MOST: i64 = 2 * 3600;

/// The header's time (bytes 68..72, little-endian).
pub fn time(h: &[u8]) -> Option<u32> {
    (h.len() == 80).then(|| u32::from_le_bytes([h[68], h[69], h[70], h[71]]))
}

/// Double SHA-256, as the chain displays it (byte-reversed) in hex.
pub fn hash_hex(h: &[u8]) -> String {
    let mut d = sha256(&[&sha256(&[h])]);
    d.reverse();
    crate::util::hex(&d)
}

/// The 256-bit target `bits` names, big-endian; None where it names none.
pub fn target(bits: u32) -> Option<[u8; 32]> {
    let exp = (bits >> 24) as usize;
    let mant = bits & 0x00ff_ffff;
    if mant & 0x0080_0000 != 0 || exp > 32 || mant == 0 {
        return None;
    }
    let mut t = [0u8; 32];
    let m = [(mant >> 16) as u8, (mant >> 8) as u8, mant as u8];
    for (k, b) in m.iter().enumerate() {
        // byte k of the mantissa sits at position exp-1-k from the right
        let from_right = exp as isize - 1 - k as isize;
        if from_right >= 0 && (from_right as usize) < 32 {
            t[31 - from_right as usize] = *b;
        } else if *b != 0 && from_right < 0 {
            // bits shifted out below the last byte: fine (they vanish)
        }
    }
    Some(t)
}

/// 80 bytes, its work at or under its own target, and its time no more than two hours ahead of `now`
/// (a reader MUST NOT give a card a header further ahead: the network's own rule).
pub fn usable(h: &[u8], now: u64) -> bool {
    if h.len() != 80 {
        return false;
    }
    let bits = u32::from_le_bytes([h[72], h[73], h[74], h[75]]);
    let Some(t) = target(bits) else { return false };
    let mut d = sha256(&[&sha256(&[h])]);
    d.reverse();
    if d > t {
        return false;
    }
    let tm = time(h).unwrap_or(0) as i64;
    tm - now as i64 <= AHEAD_MOST
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::unhex;

    #[test]
    fn genesis_has_its_work() {
        let g = unhex("0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c").unwrap();
        assert_eq!(hash_hex(&g), "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");
        assert_eq!(time(&g), Some(1231006505));
        assert!(usable(&g, 1231006505));
        // an old header is not refused (the card ignores one older than its clock); one ahead is, past two hours
        assert!(usable(&g, 1231006505 + 4 * 3600));
        assert!(usable(&g, 1231006505 - 2 * 3600));
        assert!(!usable(&g, 1231006505 - 2 * 3600 - 1));
        let mut spoiled = g.clone();
        spoiled[79] ^= 1;
        assert!(!usable(&spoiled, 1231006505));
    }
}
