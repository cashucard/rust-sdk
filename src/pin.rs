//! The sealed PIN, card software 3.0 (`VERIFY_PIN` P1 = 1 and `GET_NONCE` P1 = 1, labels
//! `CashuCard/seal` and `CashuCard/pinkey`; the card's side is `unseal` in the applet).
//!
//! head  = x(e·pinKey) ‖ E(65, uncompressed) ‖ nonce(16) ‖ INS
//! block = SHA256("CashuCard/seal" ‖ [i] ‖ head [‖ ciphertext for i = 0])
//! data  = E ‖ (block ⊕ keystream from i = 1) ‖ first 16 bytes of block 0 over the ciphertext

use crate::util::sha256;
use bitcoin::secp256k1::{ecdh, PublicKey, SecretKey};
use cashu::SECP256K1;

pub const SEAL_LABEL: &[u8] = b"CashuCard/seal";
pub const PINKEY_LABEL: &[u8] = b"CashuCard/pinkey";

/// 4 to 8 ASCII digits. The caller wipes what it gets (`zeroize::Zeroizing`).
pub fn pin_ascii(pin: &str) -> Option<Vec<u8>> {
    if (4..=8).contains(&pin.len()) && pin.bytes().all(|c| c.is_ascii_digit()) {
        Some(pin.as_bytes().to_vec())
    } else {
        None
    }
}

/// length ‖ digits ‖ zeros to 9 bytes, in a fixed block on the stack (no buffer that grows and leaves a
/// copy behind). The caller wipes it (`zeroize::Zeroizing`). More than 8 digits are cut to 8.
pub fn pin_block(ascii: &[u8]) -> [u8; 9] {
    let n = ascii.len().min(8);
    let mut b = [0u8; 9];
    b[0] = n as u8;
    b[1..1 + n].copy_from_slice(&ascii[..n]);
    b
}

/// GET_NONCE P1=1's 113 bytes, checked: the PIN key must be signed by the card key
/// over SHA256("CashuCard/pinkey" ‖ pinKey). Returns (nonce, pinKey).
///
/// The signature binds the PIN key alone, not the nonce: the 16 nonce bytes are taken on the word of
/// whatever answered, and a device that replays an earlier answer of the card's passes this check. The PIN
/// stays sealed to the card's PIN key all the same, and the card opens an envelope only under the nonce it
/// gave itself; but a passing check proves nothing about who answered or when, so nothing that ends an
/// obligation (a leftover's confirmation among them) may rest on it.
pub fn check_pin_key(answer: &[u8], card_key: &[u8]) -> Option<([u8; 16], [u8; 33])> {
    if answer.len() != 113 {
        return None;
    }
    let nonce: [u8; 16] = answer[..16].try_into().ok()?;
    let pin_key: [u8; 33] = answer[16..49].try_into().ok()?;
    if pin_key[0] != 2 && pin_key[0] != 3 {
        return None;
    }
    PublicKey::from_slice(&pin_key).ok()?;
    let digest = sha256(&[PINKEY_LABEL, &pin_key]);
    if crate::secret::verify_card_signature(card_key, &digest, &answer[49..113]) {
        Some((nonce, pin_key))
    } else {
        None
    }
}

fn block(i: u8, head: &[u8], more: &[u8]) -> [u8; 32] {
    sha256(&[SEAL_LABEL, &[i], head, more])
}

/// `clear` sealed for instruction `ins` under (nonce, pinKey). `eph`: the message's own
/// secret key, fresh unless a test needs the same envelope twice.
pub fn seal(pin_key: &[u8; 33], nonce: &[u8; 16], ins: u8, clear: &[u8], eph: Option<[u8; 32]>) -> Result<Vec<u8>, String> {
    let mut e = match eph {
        Some(k) => SecretKey::from_slice(&k).map_err(|x| x.to_string())?,
        None => SecretKey::new(&mut bitcoin::secp256k1::rand::thread_rng()),
    };
    let big_e = PublicKey::from_secret_key(&SECP256K1, &e).serialize_uncompressed();
    let pk = PublicKey::from_slice(pin_key).map_err(|x| x.to_string())?;
    // the shared point and the message's secret are as good as the PIN to whoever sees the envelope: wiped
    let mut point = ecdh::shared_secret_point(&pk, &e);
    e.non_secure_erase();
    let mut head = Vec::with_capacity(32 + 65 + 16 + 1);
    head.extend_from_slice(&point[..32]);
    zeroize::Zeroize::zeroize(&mut point);
    head.extend_from_slice(&big_e);
    head.extend_from_slice(nonce);
    head.push(ins);
    let mut out = Vec::with_capacity(clear.len());
    for (k, chunk) in clear.chunks(32).enumerate() {
        // the keystream and the shared point are as good as the PIN to whoever sees the envelope: wiped
        let mut ks = block(1 + k as u8, &head, &[]);
        out.extend(chunk.iter().zip(ks.iter()).map(|(a, b)| a ^ b));
        zeroize::Zeroize::zeroize(&mut ks);
    }
    let tag = block(0, &head, &out);
    zeroize::Zeroize::zeroize(&mut head);
    let mut data = big_e.to_vec();
    data.extend_from_slice(&out);
    data.extend_from_slice(&tag[..16]);
    Ok(data)
}

/// The card's side: open an envelope with the PIN key's secret. None where it does not open.
pub fn open(pin_secret: &[u8; 32], nonce: &[u8; 16], ins: u8, data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 65 + 1 + 16 || data[0] != 4 {
        return None;
    }
    let big_e = &data[..65];
    let ct = &data[65..data.len() - 16];
    let tag = &data[data.len() - 16..];
    let sk = SecretKey::from_slice(pin_secret).ok()?;
    let pk = PublicKey::from_slice(big_e).ok()?;
    let point = ecdh::shared_secret_point(&pk, &sk);
    let mut head = point[..32].to_vec();
    head.extend_from_slice(big_e);
    head.extend_from_slice(nonce);
    head.push(ins);
    if block(0, &head, ct)[..16] != *tag {
        return None;
    }
    let mut clear = Vec::with_capacity(ct.len());
    for (k, chunk) in ct.chunks(32).enumerate() {
        let ks = block(1 + k as u8, &head, &[]);
        clear.extend(chunk.iter().zip(ks.iter()).map(|(a, b)| a ^ b));
    }
    Some(clear)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_opens_and_spoils() {
        let pin_secret = [0x31u8; 32];
        let sk = SecretKey::from_slice(&pin_secret).unwrap();
        let pin_key = PublicKey::from_secret_key(&SECP256K1, &sk).serialize();
        let nonce = [0x22u8; 16];
        let clear = pin_block(b"5678");
        assert_eq!(crate::util::hex(&clear), "043536373800000000");
        let env = seal(&pin_key, &nonce, 0x40, &clear, None).unwrap();
        assert_eq!(env.len(), 90);
        assert_eq!(open(&pin_secret, &nonce, 0x40, &env).unwrap(), clear);
        // another instruction, another nonce, a spoiled tag or body: nothing opens
        assert!(open(&pin_secret, &nonce, 0x41, &env).is_none());
        assert!(open(&pin_secret, &[0x23; 16], 0x40, &env).is_none());
        let mut t = env.clone();
        *t.last_mut().unwrap() ^= 1;
        assert!(open(&pin_secret, &nonce, 0x40, &t).is_none());
        let mut b = env.clone();
        b[65] ^= 1;
        assert!(open(&pin_secret, &nonce, 0x40, &b).is_none());
        // the same ephemeral key gives the same envelope
        let a1 = seal(&pin_key, &nonce, 0x40, &clear, Some([9; 32])).unwrap();
        let a2 = seal(&pin_key, &nonce, 0x40, &clear, Some([9; 32])).unwrap();
        assert_eq!(a1, a2);
    }
}
