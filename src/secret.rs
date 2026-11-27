//! Keys per load, the secret a card piece is locked with, and the one-signature (NUT-11 SIG_ALL)
//! message, written by hand: no JSON library touches them, since a reordered key or a space is a
//! piece nobody can spend.
//!
//! **Keys per load (3.0).** A piece of date D is locked to the card's key for that date, `P + t·G`,
//! never to the card key P itself, and a dated piece names `R + u·G` as its refund key. A till does
//! not know the card's secret c: it takes t and `R + u·G` from SPEND_ALL_BEGIN's answer and works
//! out `P + t·G` itself (`date_key`). The card signs a payment of date D with `d + t`, so its
//! signature is checked against `P + t·G`.

use crate::util::{is_hex, sha256};
use bitcoin::secp256k1::{schnorr::Signature, Message, PublicKey, Scalar, XOnlyPublicKey};
use cashu::SECP256K1;

/// The tag of AUTH's message.
pub const AUTH_LABEL: &[u8] = b"CashuCard/auth";

/// `P + t·G`, compressed: the card's key for the date whose tweak is `t` (big-endian, below the
/// curve's order). t = 0 gives P itself.
pub fn date_key(card_key: &[u8], t: &[u8; 32]) -> Result<[u8; 33], String> {
    let p = PublicKey::from_slice(card_key).map_err(|e| e.to_string())?;
    if t.iter().all(|b| *b == 0) {
        return Ok(p.serialize());
    }
    let s = Scalar::from_be_bytes(*t).map_err(|_| "a tweak past the curve's order".to_string())?;
    Ok(p.add_exp_tweak(&SECP256K1, &s).map_err(|e| e.to_string())?.serialize())
}

/// `["P2PK",{"nonce":…,"data":<date key>,"tags":[…,["sigflag","SIG_ALL"]]}]`: the secret of a piece of
/// `date` locked to `key` (`P + t·G` of that date). A dated piece names `refund` (`R + u·G` of the
/// date) and its locktime; an undated one names neither.
pub fn card_secret(nonce: &str, key: &str, date: u32, refund: &str) -> Result<String, String> {
    if !is_hex(nonce, 32) {
        return Err("a nonce that is not 32 bytes of lowercase hex".into());
    }
    let point = |k: &str| is_hex(k, 33) && (k.starts_with("02") || k.starts_with("03"));
    if !point(key) {
        return Err("not a card's key".into());
    }
    let mut text = format!("[\"P2PK\",{{\"nonce\":\"{nonce}\",\"data\":\"{key}\",\"tags\":[");
    if date != 0 {
        if !point(refund) {
            return Err("a piece with a date needs its refund key".into());
        }
        text.push_str(&format!("[\"locktime\",\"{date}\"],[\"refund\",\"{refund}\"],"));
    }
    text.push_str("[\"sigflag\",\"SIG_ALL\"]]}]");
    Ok(text)
}

/// The keys one payment's pieces are locked to, as a till learns them from SPEND_ALL_BEGIN: the date
/// key `P + t·G` and the date's refund key `R + u·G` ("" for an undated payment or a card with no
/// refund key), both as lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct DateKeys {
    pub date: u32,
    pub key: String,
    pub refund: String,
}

impl DateKeys {
    /// From the card key P and BEGIN's answer for a payment of `date`.
    pub fn of(card_key: &[u8], date: u32, begun: &crate::parse::Begun) -> Result<DateKeys, String> {
        let key = crate::util::hex(&date_key(card_key, &begun.t)?);
        let refund = if date == 0 { String::new() } else { begun.refund.map(|r| crate::util::hex(&r)).unwrap_or_default() };
        Ok(DateKeys { date, key, refund })
    }
    /// The secret of a piece of this date.
    pub fn secret(&self, nonce: &str) -> Result<String, String> {
        card_secret(nonce, &self.key, self.date, &self.refund)
    }
}

/// An input of the swap the card signs for: its secret text and C (hex).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignedInput {
    pub id: String,
    pub amount: u64,
    pub secret: String,
    #[serde(rename = "C")]
    pub c: String,
}

/// An output of that swap: amount and B_ (hex).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignedOutput {
    pub id: String,
    pub amount: u64,
    #[serde(rename = "B_")]
    pub b_: String,
}

/// `Σ (secret ‖ C) ‖ Σ (decimal amount ‖ B_)`, ASCII, hex lowercase.
pub fn all_message(inputs: &[SignedInput], outputs: &[SignedOutput]) -> String {
    let mut m = String::new();
    for p in inputs {
        m.push_str(&p.secret);
        m.push_str(&p.c.to_ascii_lowercase());
    }
    for o in outputs {
        m.push_str(&o.amount.to_string());
        m.push_str(&o.b_.to_ascii_lowercase());
    }
    m
}

pub fn digest(message: &str) -> [u8; 32] {
    sha256(&[message.as_bytes()])
}

/// BIP-340 by `key` (x-only of a compressed key) over a 32-byte digest. A payment's signature is
/// checked against its date key `P + t·G`; the PIN key's and AUTH's against P.
pub fn verify_card_signature(key: &[u8], message_digest: &[u8; 32], sig: &[u8]) -> bool {
    if key.len() != 33 || sig.len() != 64 {
        return false;
    }
    let Ok(x) = XOnlyPublicKey::from_slice(&key[1..]) else { return false };
    let Ok(s) = Signature::from_slice(sig) else { return false };
    let msg = Message::from_digest(*message_digest);
    SECP256K1.verify_schnorr(&s, &msg, &x).is_ok()
}

/// AUTH's message: SHA-256(T ‖ T ‖ reader (16) ‖ card (16) ‖ P (33)), T = SHA-256("CashuCard/auth").
pub fn auth_message(reader: &[u8; 16], card: &[u8; 16], card_key: &[u8]) -> [u8; 32] {
    let t = sha256(&[AUTH_LABEL]);
    sha256(&[&t, &t, reader, card, card_key])
}

/// Whether AUTH's 80-byte answer (the card's 16 bytes, then its signature) proves the card holds P.
pub fn verify_auth(card_key: &[u8], reader: &[u8; 16], answer: &[u8]) -> bool {
    if answer.len() != 80 {
        return false;
    }
    let card: [u8; 16] = answer[..16].try_into().unwrap();
    verify_card_signature(card_key, &auth_message(reader, &card, card_key), &answer[16..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_shapes() {
        let key = format!("02{}", "fa".repeat(32));
        let refund = format!("03{}", "11".repeat(32));
        let n = "4a".repeat(32);
        assert_eq!(card_secret(&n, &key, 0, "").unwrap(), format!("[\"P2PK\",{{\"nonce\":\"{n}\",\"data\":\"{key}\",\"tags\":[[\"sigflag\",\"SIG_ALL\"]]}}]"));
        assert_eq!(
            card_secret(&n, &key, 7, &refund).unwrap(),
            format!("[\"P2PK\",{{\"nonce\":\"{n}\",\"data\":\"{key}\",\"tags\":[[\"locktime\",\"7\"],[\"refund\",\"{refund}\"],[\"sigflag\",\"SIG_ALL\"]]}}]")
        );
        assert!(card_secret(&n.to_uppercase(), &key, 0, "").is_err());
        assert!(card_secret(&n, &key, 5, "").is_err());
        assert!(card_secret("00", &key, 0, "").is_err());
    }

    #[test]
    fn a_zero_tweak_is_the_card_key() {
        let p = crate::util::unhex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
        assert_eq!(date_key(&p, &[0; 32]).unwrap().to_vec(), p);
        let mut one = [0u8; 32];
        one[31] = 1;
        // G + G = 2G
        assert_eq!(crate::util::hex(&date_key(&p, &one).unwrap()), "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5");
    }
}
