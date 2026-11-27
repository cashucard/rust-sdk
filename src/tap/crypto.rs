//! The tap's crypto on RustCrypto (and dalek's X25519),
//! byte for byte: labels, derived UUIDs, commitment, transcript, keys, code, seal, padding.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::util::sha256;

pub const COMMIT_LABEL: &[u8] = b"foxy tap v2 commit";
pub const TRANSCRIPT_LABEL: &[u8] = b"foxy tap v2";
pub const CODE_LABEL: &[u8] = b"foxy tap v2 code";
pub const KEYS_INFO: &[u8] = b"foxy tap v2 keys";
pub const IN_LABEL: &[u8] = b"foxy tap v2 in";
pub const OUT_LABEL: &[u8] = b"foxy tap v2 out";
pub const NEAR_LEFT_LABEL: &[u8] = b"foxy tap v2 near left";
pub const NEAR_RIGHT_LABEL: &[u8] = b"foxy tap v2 near right";

/// The wire version (`TapCrypto.version`). The labels say "v2" on purpose and never change.
pub const VERSION: u8 = 3;
pub const NONCE_LEN: usize = 16;

pub const OFFER_SIZE: usize = 2048;
pub const RESULT_SIZE: usize = 256;
pub const CHANGE_SIZE: usize = 2048;
pub const PAYMENT_BLOCK: usize = 4096;
pub const MOST_PAYMENT: usize = 48 * 1024;
/// A payment in parts: at most this much in all.
pub const MOST_PAYMENT_TOTAL: usize = 128 * 1024;
/// The most of a message's own bytes one part carries: eleven blocks, less the four that say how long it is.
pub const PART_BODY: usize = 11 * PAYMENT_BLOCK - 4;

/// First 16 bytes of SHA256(label ‖ service), as a UUID's 16 bytes.
pub fn derive(label: &[u8], service: &[u8; 16]) -> [u8; 16] {
    let d = sha256(&[label, service]);
    d[..16].try_into().unwrap()
}

pub fn in_characteristic(service: &[u8; 16]) -> [u8; 16] {
    derive(IN_LABEL, service)
}
pub fn out_characteristic(service: &[u8; 16]) -> [u8; 16] {
    derive(OUT_LABEL, service)
}
pub fn near_characteristic(service: &[u8; 16], left: bool) -> [u8; 16] {
    derive(if left { NEAR_LEFT_LABEL } else { NEAR_RIGHT_LABEL }, service)
}

/// RFC 4122 text, uppercase as Swift's `uuidString`.
pub fn uuid_string(b: &[u8; 16]) -> String {
    let h = crate::util::hex(b).to_uppercase();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

pub fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let h: String = s.chars().filter(|c| *c != '-').collect();
    crate::util::unhex(&h)?.try_into().ok()
}

/// A fresh random (version 4) service UUID.
pub fn new_service() -> [u8; 16] {
    let mut b: [u8; 16] = crate::util::random_bytes();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    b
}

pub fn commitment(p: &[u8], np: &[u8]) -> [u8; 32] {
    sha256(&[COMMIT_LABEL, p, np])
}

pub fn transcript(version: u8, service: &[u8; 16], r: &[u8], p: &[u8], nr: &[u8], np: &[u8]) -> [u8; 32] {
    sha256(&[TRANSCRIPT_LABEL, &[version], service, r, p, nr, np])
}

#[derive(Clone)]
pub struct Keys {
    /// receiver → payer
    pub k_rp: [u8; 32],
    /// payer → receiver
    pub k_pr: [u8; 32],
    pub code: String,
    pub transcript: [u8; 32],
}

pub fn keys(shared: &[u8; 32], th: &[u8; 32]) -> Keys {
    let hk = Hkdf::<Sha256>::new(Some(th), shared);
    let mut okm = [0u8; 64];
    hk.expand(KEYS_INFO, &mut okm).expect("64 bytes is a valid HKDF length");
    let d = sha256(&[CODE_LABEL, th, shared]);
    let n = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
    Keys { k_rp: okm[..32].try_into().unwrap(), k_pr: okm[32..].try_into().unwrap(), code: format!("{:04}", n % 10_000), transcript: *th }
}

/// 4 zero bytes ‖ counter as u64 big-endian.
pub fn nonce(counter: u64) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[4..].copy_from_slice(&counter.to_be_bytes());
    b
}

/// ChaCha20-Poly1305 (IETF), AAD = transcript ‖ kind; out = ciphertext ‖ tag.
pub fn seal(message: &[u8], key: &[u8; 32], counter: u64, th: &[u8; 32], kind: u8) -> Vec<u8> {
    let c = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut aad = th.to_vec();
    aad.push(kind);
    c.encrypt(Nonce::from_slice(&nonce(counter)), Payload { msg: message, aad: &aad }).expect("sealing cannot fail")
}

pub fn open(sealed: &[u8], key: &[u8; 32], counter: u64, th: &[u8; 32], kind: u8) -> Option<Vec<u8>> {
    if sealed.len() <= 16 {
        return None;
    }
    let c = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut aad = th.to_vec();
    aad.push(kind);
    c.decrypt(Nonce::from_slice(&nonce(counter)), Payload { msg: sealed, aad: &aad }).ok()
}

/// length u32 BE ‖ body ‖ zeros to `size`; None when it does not fit.
pub fn pad(body: &[u8], size: usize) -> Option<Vec<u8>> {
    if body.len() + 4 > size {
        return None;
    }
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out.resize(size, 0);
    Some(out)
}

/// Padded up to the next whole 4,096 block, at most 48 KB.
pub fn pad_payment(body: &[u8]) -> Option<Vec<u8>> {
    let need = body.len() + 4;
    if need > MOST_PAYMENT {
        return None;
    }
    pad(body, need.div_ceil(PAYMENT_BLOCK) * PAYMENT_BLOCK)
}

pub fn unpad(padded: &[u8]) -> Option<Vec<u8>> {
    if padded.len() < 4 {
        return None;
    }
    let n = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if 4 + n > padded.len() {
        return None;
    }
    Some(padded[4..4 + n].to_vec())
}

/// Two bytes of length (big-endian) in front of a message.
pub fn framed(message: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(message.len() + 2);
    v.extend_from_slice(&(message.len() as u16).to_be_bytes());
    v.extend_from_slice(message);
    v
}

/// The framing's reassembly (`TapProtocol.Bytes`).
pub struct Assembler {
    pub limit: usize,
    pub buffer: Vec<u8>,
}

pub enum Assembled {
    More,
    Done(Vec<u8>),
    Bad,
}

impl Assembler {
    pub fn new(limit: usize) -> Self {
        Assembler { limit, buffer: Vec::new() }
    }
    pub fn add(&mut self, piece: &[u8]) -> Assembled {
        self.buffer.extend_from_slice(piece);
        if self.buffer.len() < 2 {
            return Assembled::More;
        }
        let want = u16::from_be_bytes([self.buffer[0], self.buffer[1]]) as usize;
        if want == 0 || want > self.limit {
            return Assembled::Bad;
        }
        if self.buffer.len() < 2 + want {
            return Assembled::More;
        }
        if self.buffer.len() != 2 + want {
            return Assembled::Bad;
        }
        let body = self.buffer[2..].to_vec();
        self.buffer.clear();
        Assembled::Done(body)
    }
    /// The kind byte of the message arriving, once it is known.
    pub fn kind(&self) -> Option<u8> {
        self.buffer.get(2).copied()
    }
}
