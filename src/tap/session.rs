//! The messages of one tap with no radio in them, for either role.
//!
//! ```text
//! M1  payer → receiver   01 version ‖ commitment
//! M2  receiver → payer   02 version ‖ r ‖ nr
//! M3  payer → receiver   03 p ‖ np; the receiver checks the commitment
//! M4  receiver → payer   04 the offer, sealed (2,048)
//! M5  payer → receiver   05 ecash, sealed in 4,096 blocks; 0D its parts, 0E its size
//! M6  receiver → payer   06 what became of the ecash (256)
//! M7  receiver → payer   07 change: a token locked to the payer's key (2,048, or blocks)
//! M8  payer → receiver   08 the payer has the change written down (256)
//! M10 payer → receiver   0A a word: paid, gave up, deciding (256)
//! M11 receiver → payer   0B terms: a later invoice (2,048)
//! M12 payer → receiver   0C say again what was sealed from counter n on (256)
//! ```

use x25519_dalek::{PublicKey, StaticSecret};

use super::crypto::{self, Keys, NONCE_LEN, VERSION};

pub mod kind {
    pub const COMMIT: u8 = 0x01;
    pub const HELLO: u8 = 0x02;
    pub const REVEAL: u8 = 0x03;
    pub const OFFER: u8 = 0x04;
    pub const PAYMENT: u8 = 0x05;
    pub const RESULT: u8 = 0x06;
    pub const CHANGE: u8 = 0x07;
    pub const CHANGE_TAKEN: u8 = 0x08;
    pub const ASKING: u8 = 0x09;
    pub const WORD: u8 = 0x0A;
    pub const TERMS: u8 = 0x0B;
    pub const AGAIN: u8 = 0x0C;
    pub const PAYMENT_PART: u8 = 0x0D;
    pub const PAYMENT_SIZE: u8 = 0x0E;
}

/// Whether a kind byte carries ecash or announces it.
pub fn carries_ecash(k: Option<u8>) -> bool {
    matches!(k, Some(kind::PAYMENT | kind::PAYMENT_PART | kind::PAYMENT_SIZE))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Payer,
    Receiver,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Put this message (kind ‖ body, not yet framed) on the wire.
    Send(Vec<u8>),
    Waiting,
    /// Both sides hold the keys: the four digits.
    Linked(String),
    /// The other phone speaks another version (2: a phone from before the version byte).
    OtherVersion {
        theirs: u8,
        reply: Option<Vec<u8>>,
    },
    /// M4 at the payer: the offer's text, as bytes.
    Offer(Vec<u8>),
    /// M11 at the payer.
    Terms(Vec<u8>),
    /// M6 at the payer.
    Result(String),
    /// M7 at the payer.
    Change(String),
    /// M5 at the receiver, whole.
    Payment(String),
    /// M5's announced size at the receiver.
    PaymentSize(usize),
    /// M10 at the receiver: the payer's word, as text.
    Word(String),
    /// M8 at the receiver.
    ChangeTaken,
    /// M12 at the receiver: say again what was sealed from this counter on.
    Again(u64),
    /// Drop the link; the reason is for the log, never the wire.
    Stop(String),
}

pub struct Session {
    pub role: Role,
    pub service: [u8; 16],
    secret: StaticSecret,
    my_nonce: [u8; NONCE_LEN],
    their_commit: Option<[u8; 32]>,
    keys: Option<Keys>,
    sent: u64,
    heard: u64,
    gathered: Vec<u8>,
    /// What this receiver sealed that a payer may ask to hear again (M6 and M7).
    repeatable: Vec<(u64, Vec<u8>)>,
}

impl Session {
    pub fn new(role: Role, service: [u8; 16]) -> Self {
        Self::with_keys(role, service, crate::util::random_bytes(), crate::util::random_bytes())
    }

    /// Fixed keys, for the document's vectors.
    pub fn with_keys(role: Role, service: [u8; 16], private: [u8; 32], nonce: [u8; NONCE_LEN]) -> Self {
        Session { role, service, secret: StaticSecret::from(private), my_nonce: nonce, their_commit: None, keys: None, sent: 0, heard: 0, gathered: vec![], repeatable: vec![] }
    }

    pub fn public_key(&self) -> [u8; 32] {
        PublicKey::from(&self.secret).to_bytes()
    }

    pub fn code(&self) -> Option<String> {
        self.keys.as_ref().map(|k| k.code.clone())
    }

    pub fn keys(&self) -> Option<&Keys> {
        self.keys.as_ref()
    }

    /// M1, the payer's first word.
    pub fn begin(&self) -> Vec<u8> {
        let mut m = vec![kind::COMMIT, VERSION];
        m.extend_from_slice(&crypto::commitment(&self.public_key(), &self.my_nonce));
        m
    }

    fn settle(&mut self, r: &[u8; 32], nr: &[u8], p: &[u8; 32], np: &[u8]) -> bool {
        let other = if self.role == Role::Payer { r } else { p };
        let shared = self.secret.diffie_hellman(&PublicKey::from(*other));
        if !shared.was_contributory() {
            return false;
        }
        let th = crypto::transcript(VERSION, &self.service, r, p, nr, np);
        self.keys = Some(crypto::keys(shared.as_bytes(), &th));
        true
    }

    fn open_theirs(&mut self, k: u8, rest: &[u8]) -> Option<Vec<u8>> {
        let keys = self.keys.as_ref()?;
        let key = if self.role == Role::Payer { &keys.k_rp } else { &keys.k_pr };
        let opened = crypto::open(rest, key, self.heard, &keys.transcript, k)?;
        let body = crypto::unpad(&opened)?;
        self.heard += 1;
        Some(body)
    }

    fn text(&mut self, k: u8, rest: &[u8], what: &str) -> Result<String, Step> {
        let body = self.open_theirs(k, rest).ok_or_else(|| Step::Stop(format!("{what} that would not open")))?;
        String::from_utf8(body).map_err(|_| Step::Stop(format!("{what} that is not text")))
    }

    /// One whole message off the wire (kind ‖ body).
    pub fn received(&mut self, msg: &[u8]) -> Step {
        let Some((&k, rest)) = msg.split_first() else { return Step::Stop("an empty message".into()) };
        let linked = self.keys.is_some();
        let r = |x: Result<String, Step>, f: fn(String) -> Step| x.map(f).unwrap_or_else(|s| s);
        match (self.role, k) {
            (Role::Receiver, kind::COMMIT) if !linked => {
                // one promise a session: a second would be answered with the same key and nonce, which lets a
                // phone between the two pick a promise that shows both screens one code
                if self.their_commit.is_some() {
                    return Step::Stop("a second promise".into());
                }
                if rest.len() == 32 {
                    return Step::OtherVersion { theirs: 2, reply: None };
                }
                let Some(&theirs) = rest.first() else { return Step::Stop("a promise of the wrong size".into()) };
                if theirs != VERSION {
                    return Step::OtherVersion { theirs, reply: Some(vec![kind::HELLO, VERSION]) };
                }
                if rest.len() != 33 {
                    return Step::Stop("a promise of the wrong size".into());
                }
                self.their_commit = Some(rest[1..].try_into().unwrap());
                let mut m2 = vec![kind::HELLO, VERSION];
                m2.extend_from_slice(&self.public_key());
                m2.extend_from_slice(&self.my_nonce);
                Step::Send(m2)
            }
            (Role::Payer, kind::HELLO) if !linked => {
                if rest.len() == 32 + NONCE_LEN {
                    return Step::OtherVersion { theirs: 2, reply: None };
                }
                let Some(&theirs) = rest.first() else { return Step::Stop("a hello of the wrong size".into()) };
                if theirs != VERSION {
                    return Step::OtherVersion { theirs, reply: None };
                }
                if rest.len() != 1 + 32 + NONCE_LEN {
                    return Step::Stop("a hello of the wrong size".into());
                }
                let rk: [u8; 32] = rest[1..33].try_into().unwrap();
                let nr = rest[33..].to_vec();
                let (p, np) = (self.public_key(), self.my_nonce);
                if !self.settle(&rk, &nr, &p, &np) {
                    return Step::Stop("that key is not a key".into());
                }
                let mut m3 = vec![kind::REVEAL];
                m3.extend_from_slice(&p);
                m3.extend_from_slice(&np);
                Step::Send(m3)
            }
            (Role::Receiver, kind::REVEAL) if !linked => {
                if rest.len() != 32 + NONCE_LEN {
                    return Step::Stop("a reveal of the wrong size".into());
                }
                let Some(promised) = self.their_commit else { return Step::Stop("a reveal with no promise".into()) };
                let (p, np) = rest.split_at(32);
                // the promise is the whole protection: a key not promised was chosen after seeing ours
                if crypto::commitment(p, np) != promised {
                    return Step::Stop("the key shown is not the key promised".into());
                }
                let pk: [u8; 32] = p.try_into().unwrap();
                let (rk, nr) = (self.public_key(), self.my_nonce);
                if !self.settle(&rk, &nr, &pk, np) {
                    return Step::Stop("that key is not a key".into());
                }
                Step::Linked(self.code().unwrap_or_default())
            }
            (Role::Payer, kind::OFFER) if linked => match self.open_theirs(k, rest) {
                Some(b) => Step::Offer(b),
                None => Step::Stop("an offer that would not open".into()),
            },
            (Role::Payer, kind::TERMS) if linked => match self.open_theirs(k, rest) {
                Some(b) => Step::Terms(b),
                None => Step::Stop("terms that would not open".into()),
            },
            (Role::Payer, kind::RESULT) if linked => r(self.text(k, rest, "a result"), Step::Result),
            (Role::Payer, kind::CHANGE) if linked => r(self.text(k, rest, "change"), Step::Change),
            (Role::Receiver, kind::WORD) if linked => r(self.text(k, rest, "a word"), Step::Word),
            (Role::Receiver, kind::PAYMENT) if linked => match self.open_theirs(k, rest) {
                Some(b) => {
                    let mut whole = std::mem::take(&mut self.gathered);
                    whole.extend(b);
                    match String::from_utf8(whole) {
                        Ok(t) => Step::Payment(t),
                        Err(_) => Step::Stop("a payment whose parts do not read as text".into()),
                    }
                }
                None => Step::Stop("a payment that would not open".into()),
            },
            (Role::Receiver, kind::PAYMENT_PART) if linked => match self.open_theirs(k, rest) {
                Some(b) => {
                    self.gathered.extend(b);
                    if self.gathered.len() > crypto::MOST_PAYMENT_TOTAL {
                        self.gathered.clear();
                        return Step::Stop("a payment bigger than any payer sends".into());
                    }
                    Step::Waiting
                }
                None => Step::Stop("part of a payment that would not open".into()),
            },
            (Role::Receiver, kind::PAYMENT_SIZE) if linked => match self.text(k, rest, "a size").ok().and_then(|t| t.parse::<usize>().ok()) {
                Some(n) if n > 0 => Step::PaymentSize(n),
                _ => Step::Stop("a size that would not open".into()),
            },
            (Role::Receiver, kind::AGAIN) if linked => match self.text(k, rest, "a repeat request").ok().and_then(|t| t.parse::<u64>().ok()) {
                Some(n) => Step::Again(n),
                None => Step::Stop("a repeat request that would not read".into()),
            },
            (Role::Receiver, kind::CHANGE_TAKEN) if linked => match self.open_theirs(k, rest) {
                Some(_) => Step::ChangeTaken,
                None => Step::Stop("a change receipt that would not open".into()),
            },
            _ => Step::Stop(format!("a message of kind {k:02x} where it does not belong")),
        }
    }

    fn seal(&mut self, k: u8, padded: &[u8]) -> Option<Vec<u8>> {
        let keys = self.keys.as_ref()?;
        let key = if self.role == Role::Payer { &keys.k_pr } else { &keys.k_rp };
        let sealed = crypto::seal(padded, key, self.sent, &keys.transcript, k);
        let used = self.sent;
        self.sent += 1;
        let mut m = vec![k];
        m.extend(sealed);
        if self.role == Role::Receiver && (k == kind::RESULT || k == kind::CHANGE) {
            self.repeatable.push((used, m.clone()));
            if self.repeatable.len() > 8 {
                self.repeatable.remove(0);
            }
        }
        Some(m)
    }

    /// Seal `text` as `k`, padded to `size`. None when it does not fit, before a counter is used.
    pub fn seal_text(&mut self, k: u8, text: &[u8], size: usize) -> Option<Vec<u8>> {
        let padded = crypto::pad(text, size)?;
        self.seal(k, &padded)
    }

    /// M5 (or a part of it): ecash, padded to a whole 4,096 block (at most 48 KB).
    pub fn seal_payment(&mut self, k: u8, text: &[u8]) -> Option<Vec<u8>> {
        let padded = crypto::pad_payment(text)?;
        self.seal(k, &padded)
    }

    /// M7: change in one flat size when it fits, else whole blocks up to eleven; None when larger.
    pub fn seal_change(&mut self, token: &str) -> Option<Vec<u8>> {
        let body = token.as_bytes();
        let padded = crypto::pad(body, crypto::CHANGE_SIZE).or_else(|| if body.len() <= crypto::PART_BODY { crypto::pad_payment(body) } else { None })?;
        self.seal(kind::CHANGE, &padded)
    }

    /// The frames sealed under `counter` or later, oldest first (M12).
    pub fn frames_since(&self, counter: u64) -> Vec<Vec<u8>> {
        self.repeatable.iter().filter(|(c, _)| *c >= counter).map(|(_, f)| f.clone()).collect()
    }
}
