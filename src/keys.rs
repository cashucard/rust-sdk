//! What a receiver checks with a mint's keys before it trusts the card:
//!
//! - **the mint's proof kept with each piece** (NUT-12, `GET_DLEQ`'s e, s and r): a piece is counted or
//!   paid with only once the proof holds for its secret (built with the date's keys), its C, and the
//!   mint's key for its amount in its keyset. A piece whose proof fails, or that has none, is left
//!   out, so it never takes good pieces down with it in one signature;
//! - **the path of an opening's key** in its keyset's tree (`KEYSET_KEYS` P1 = 3), which the card wants
//!   before it writes its own change back: leaves `SHA-256(00 ‖ amount (8) ‖ K (33))` in increasing
//!   amount over every key the mint lists for the keyset (64 at most), padded to a power of two with
//!   `SHA-256(02)`, nodes `SHA-256(01 ‖ left ‖ right)`.

use std::collections::BTreeMap;
use std::str::FromStr;

use cashu::nuts::nut00::Proof;
use cashu::nuts::nut01::{PublicKey, SecretKey};
use cashu::nuts::nut12::ProofDleq;

use crate::parse::Dleq;
use crate::util::{sha256, unhex};

/// The most keys a card keeps a keyset's tree of.
pub const KEYS_MOST: usize = 64;

/// Whether the mint's proof `dleq` (e ‖ s ‖ r) holds for a piece of `amount` whose secret is
/// `secret` and whose unblinded signature is `c_hex`, signed by the mint's key `k_hex`.
pub fn piece_proof_holds(secret: &str, c_hex: &str, amount: u64, keyset_id: &str, k_hex: &str, dleq: &Dleq) -> bool {
    let part = |i: usize| SecretKey::from_slice(&dleq[i * 32..(i + 1) * 32]).ok();
    let (Some(e), Some(s), Some(r)) = (part(0), part(1), part(2)) else { return false };
    let Ok(c) = PublicKey::from_hex(c_hex) else { return false };
    let Ok(k) = PublicKey::from_hex(k_hex) else { return false };
    let Ok(secret) = cashu::secret::Secret::from_str(secret) else { return false };
    let Ok(id) = cashu::nuts::nut02::Id::from_str(keyset_id) else { return false };
    let mut p = Proof::new(cashu::Amount::from(amount), id, secret, c);
    p.dleq = Some(ProofDleq::new(e, s, r));
    p.verify_dleq(k).is_ok()
}

fn leaf(amount: u64, k: &[u8]) -> [u8; 32] {
    sha256(&[&[0u8], &amount.to_be_bytes(), k])
}

/// The levels of a keyset's tree, the leaves first and the top last.
fn levels(keys: &BTreeMap<u64, String>) -> Option<Vec<Vec<[u8; 32]>>> {
    if keys.is_empty() || keys.len() > KEYS_MOST {
        return None;
    }
    let mut level: Vec<[u8; 32]> = Vec::new();
    for (a, k) in keys {
        let k = unhex(k).filter(|k| k.len() == 33)?;
        level.push(leaf(*a, &k));
    }
    let pad = sha256(&[&[2u8]]);
    while !level.len().is_power_of_two() {
        level.push(pad);
    }
    let mut all = vec![level];
    while all.last().map(|l| l.len()).unwrap_or(0) > 1 {
        let up: Vec<[u8; 32]> = all.last().unwrap().chunks(2).map(|p| sha256(&[&[1u8], &p[0], &p[1]])).collect();
        all.push(up);
    }
    Some(all)
}

/// The top of a keyset's tree.
pub fn top(keys: &BTreeMap<u64, String>) -> Option<[u8; 32]> {
    levels(keys).map(|l| l.last().unwrap()[0])
}

/// The path that shows `k_hex` for `amount` to be one of the keyset's keys: the leaf's index and the
/// siblings from the leaf up. None where the key is not the keyset's key for that amount.
pub fn path(keys: &BTreeMap<u64, String>, amount: u64, k_hex: &str) -> Option<(u8, Vec<[u8; 32]>)> {
    if keys.get(&amount).map(|k| k.eq_ignore_ascii_case(k_hex)) != Some(true) {
        return None;
    }
    let at = keys.keys().position(|a| *a == amount)?;
    let all = levels(keys)?;
    let mut i = at;
    let mut out = Vec::new();
    for l in &all[..all.len() - 1] {
        out.push(l[i ^ 1]);
        i >>= 1;
    }
    Some((at as u8, out))
}

/// Folds a leaf up its path, as the card does (bit h of the index: the node at height h is a right child).
pub fn fold(amount: u64, k: &[u8], index: u8, path: &[[u8; 32]]) -> [u8; 32] {
    let mut node = leaf(amount, k);
    for (h, sib) in path.iter().enumerate() {
        node = if (index >> h) & 1 == 1 { sha256(&[&[1u8], sib, &node]) } else { sha256(&[&[1u8], &node, sib]) };
    }
    node
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(n: usize) -> BTreeMap<u64, String> {
        (0..n)
            .map(|i| {
                let sk = SecretKey::from_slice(&[i as u8 + 1; 32]).unwrap();
                (1u64 << i, sk.public_key().to_hex())
            })
            .collect()
    }

    #[test]
    fn every_key_folds_to_the_top() {
        for n in [1usize, 2, 3, 5, 8, 21, 64] {
            let ks = keys(n);
            let t = top(&ks).unwrap();
            for (a, k) in &ks {
                let (i, p) = path(&ks, *a, k).unwrap();
                assert!(p.len() <= 6);
                assert_eq!(fold(*a, &unhex(k).unwrap(), i, &p), t, "{n} keys, amount {a}");
            }
            // another key for the amount is no key of the keyset
            let other = SecretKey::from_slice(&[0x77; 32]).unwrap().public_key().to_hex();
            assert!(path(&ks, 1, &other).is_none());
        }
        assert!(top(&keys(0)).is_none());
    }
}
