//! The card's commands (APDUs) and status words, card software 3.0 (the Cashu card protocol's
//! `spec/APDU.md`, major version `03`).

/// The card's applet, whole: `F0`, "CASHUCARD" and `01`. Selected by the whole name: its package's
/// ten bytes also begin the card's opener and its tag class, which answer no version.
pub const AID: [u8; 11] = [0xF0, 0x43, 0x41, 0x53, 0x48, 0x55, 0x43, 0x41, 0x52, 0x44, 0x01];

/// The applet name of card software 1.x, which a 3.0 card does not answer to. Selected only to tell
/// an older card from no card at all, after the card refused [`AID`] with `6A82`: nothing else is
/// ever sent to it.
pub const OLDER_AID: [u8; 10] = [0xF0, 0x46, 0x4F, 0x58, 0x59, 0x43, 0x41, 0x52, 0x44, 0x01];

/// The major version this library speaks. Every minor of it is taken; every other major is refused
/// before any command that moves money. A minor never changes what a reader sends or reads (3.1 is
/// 3.0's wire with shorter waits), so a minor not known yet is taken too: refusing it would leave a
/// holder's money on a card no reader takes.
pub const MAJOR: u8 = 0x03;

/// The minors of 3 this library was built against and tested with: 0 (3.0) and 1 (3.1).
/// Informational: every minor is taken.
pub const MINORS_KNOWN: [u8; 2] = [0, 1];

/// Class byte of every applet instruction.
pub const CLA: u8 = 0xB0;

pub mod ins {
    pub const INFO: u8 = 0x01;
    pub const KEY: u8 = 0x10;
    pub const BALANCE: u8 = 0x11;
    /// AUTH: the card proves it holds its key (no PIN, nothing burned).
    pub const AUTH: u8 = 0x15;
    pub const CARD: u8 = 0x16;
    pub const PIECES: u8 = 0x17;
    pub const GET_CHANGE: u8 = 0x19;
    pub const DLEQ: u8 = 0x1A;
    /// CERT_READ: the issuer's certificate for the card key, if one was written.
    pub const CERT_READ: u8 = 0x1C;
    pub const BEGIN: u8 = 0x22;
    pub const OUTPUTS: u8 = 0x23;
    pub const SIGN_ALL: u8 = 0x24;
    pub const AGAIN: u8 = 0x25;
    pub const CHANGE: u8 = 0x26;
    /// LOAD_CHANGE: an opening of the card's own change made into its piece (any reader, no PIN).
    pub const LOAD_CHANGE: u8 = 0x27;
    /// LOAD_PROOF: pieces made for the card by this reader, under the PIN given in this tap.
    pub const LOAD_PROOF: u8 = 0x30;
    pub const HEADER: u8 = 0x36;
    pub const TELL: u8 = 0x37;
    /// KEYSET_KEYS; a receiver sends only P1 = 3, showing an opening's key.
    pub const KEYSET_KEYS: u8 = 0x38;
    pub const VERIFY: u8 = 0x40;
    pub const NONCE: u8 = 0x44;
}

/// KEYSET_KEYS' P1 for showing an opening's key: the only form a receiver sends.
pub const SHOW_KEY: u8 = 0x03;

/// The instructions a receiver ever sends after SELECT. A transport carries nothing else
/// (`gate_allows`): never an owner's command, a teaching, a reset, a lock or `REFRESH` (`53`, which
/// was 1.x's `LOAD_CHANGE`). GET_BALANCE (`11`), AUTH (`15`), GET_OUTBOX (`1B`) and CERT_READ (`1C`)
/// are never sent by this library and are not carried either.
pub const RECEIVER_INS: [u8; 18] = [
    ins::INFO,
    ins::KEY,
    ins::CARD,
    ins::PIECES,
    ins::GET_CHANGE,
    ins::DLEQ,
    ins::BEGIN,
    ins::OUTPUTS,
    ins::SIGN_ALL,
    ins::AGAIN,
    ins::CHANGE,
    ins::LOAD_CHANGE,
    ins::LOAD_PROOF,
    ins::HEADER,
    ins::TELL,
    ins::KEYSET_KEYS,
    ins::VERIFY,
    ins::NONCE,
];

fn select_of(aid: &[u8]) -> Vec<u8> {
    let mut v = vec![0x00, 0xA4, 0x04, 0x00, aid.len() as u8];
    v.extend_from_slice(aid);
    v.push(0x00);
    v
}

/// SELECT by the whole name: `00 A4 04 00 0B <AID> 00`.
pub fn select() -> Vec<u8> {
    select_of(&AID)
}

/// SELECT of the 1.x name, only to say that the card is an older one.
pub fn select_older() -> Vec<u8> {
    select_of(&OLDER_AID)
}

/// `B0 ins p1 p2 [Lc data] [Le]`.
pub fn command(ins: u8, p1: u8, p2: u8, data: &[u8], le: Option<u8>) -> Vec<u8> {
    assert!(data.len() <= 255, "short APDUs only");
    let mut v = vec![CLA, ins, p1, p2];
    if !data.is_empty() {
        v.push(data.len() as u8);
        v.extend_from_slice(data);
    }
    if let Some(le) = le {
        v.push(le);
    }
    v
}

/// An APDU read as its parts (short form only): class, instruction, P1, P2, the data, and Le.
struct Parts<'a> {
    cla: u8,
    ins: u8,
    p1: u8,
    p2: u8,
    data: &'a [u8],
    le: Option<u8>,
}

fn parts(a: &[u8]) -> Option<Parts<'_>> {
    if a.len() < 4 {
        return None;
    }
    let (data, le) = match a.len() {
        4 => (&a[4..4], None),
        5 => (&a[4..4], Some(a[4])),
        n => {
            let lc = a[4] as usize;
            if lc == 0 {
                return None;
            }
            if n == 5 + lc {
                (&a[5..5 + lc], None)
            } else if n == 6 + lc {
                (&a[5..5 + lc], Some(a[5 + lc]))
            } else {
                return None;
            }
        }
    };
    Some(Parts { cla: a[0], ins: a[1], p1: a[2], p2: a[3], data, le })
}

/// What a transport may carry: SELECT of the card's applet (or of the 1.x name, to name an older
/// card), byte for byte as `select` and `select_older` write it; and, after a SELECT of the card's
/// applet has answered major 3, only the forms this library itself sends: each instruction with the
/// P1, P2, data length and Le it is sent with, and nothing else.
pub fn gate_allows(apdu: &[u8], selected: bool) -> bool {
    if apdu.len() >= 2 && apdu[0] == 0x00 && apdu[1] == 0xA4 {
        return apdu == select().as_slice() || apdu == select_older().as_slice();
    }
    if !selected {
        return false;
    }
    let Some(c) = parts(apdu) else { return false };
    if c.cla != CLA || !RECEIVER_INS.contains(&c.ins) {
        return false;
    }
    let n = c.data.len();
    let (p1, p2, le) = (c.p1, c.p2, c.le);
    match c.ins {
        // GET_INFO P1 = 4
        ins::INFO => p1 == 4 && p2 == 0 && n == 0 && le == Some(0),
        // GET_PUBKEY
        ins::KEY => p1 == 0 && p2 == 0 && n == 0 && le == Some(0x21),
        // GET_CARD: the record, and the keyset table (P1 = 2); never P1 = 3 (the card secret, sealed)
        ins::CARD => (p1 == 0 || p1 == 2) && p2 == 0 && n == 0 && le == Some(0),
        // GET_PIECES: the short listing from a place, and named places whole, three at most
        ins::PIECES => le == Some(0) && ((p2 == 3 && p1 < 128 && n == 0) || (p2 == 2 && p1 == 0 && (1..=3).contains(&n) && c.data.iter().all(|&x| x < 128))),
        // GET_CHANGE, three pages
        ins::GET_CHANGE => p1 <= 2 && p2 == 0 && n == 0 && le == Some(0),
        // GET_DLEQ, two places (the second FF for none)
        ins::DLEQ => p1 < 128 && (p2 < 128 || p2 == 0xFF) && n == 0 && le == Some(0),
        // SPEND_ALL_BEGIN P1 = 3, 1 to 128 places
        ins::BEGIN => p1 == 3 && p2 == 0 && (1..=128).contains(&n) && c.data.iter().all(|&x| x < 128) && le == Some(0x45),
        // SPEND_ALL_OUTPUTS P1 = 1: the keyset, then one to six outputs of 37 bytes
        ins::OUTPUTS => p1 == 1 && p2 == 0 && n > 8 && (n - 8) % 37 == 0 && n <= 8 + 6 * 37 && le.is_none(),
        // SPEND_ALL_SIGN
        ins::SIGN_ALL => p1 == 0 && p2 == 0 && n == 0 && le == Some(64),
        // SPEND_ALL_AGAIN by digest (P1 = 1); P1 = 0, no data, only to close a payment whose receipt is lost
        ins::AGAIN => p2 == 0 && le == Some(64) && ((p1 == 1 && n == 32) || (p1 == 0 && n == 0)),
        // SPEND_ALL_CHANGE
        ins::CHANGE => p1 == 0 && p2 == 0 && n == 45 && le == Some(0x21),
        // LOAD_CHANGE of one of the eight openings
        ins::LOAD_CHANGE => p1 < 8 && p2 == 2 && n == 194 && le == Some(0x53),
        // LOAD_PROOF of one piece locked to the card (P2 bit 1), the other unit said first (bit 0), always
        // with the mint's proof (P1 = 1); never P1 = 0
        ins::LOAD_PROOF => {
            let unit = (p2 & 1) as usize;
            (p2 == 2 || p2 == 3) && p1 == 1 && n == 81 + 96 + unit && le == Some(2)
        }
        // SET_HEADER, one header
        ins::HEADER => p1 == 0 && p2 == 0 && n == 80 && le == Some(4),
        // TELL_TIME
        ins::TELL => p1 == 0 && p2 == 0 && n == 4 && le.is_none(),
        // KEYSET_KEYS P1 = 3 only (an opening's key shown): opening below 8, index, depth to 6, the path
        ins::KEYSET_KEYS => p1 == SHOW_KEY && p2 == 0 && le.is_none() && n >= 3 && c.data[0] < 8 && c.data[2] <= 6 && n == 3 + 32 * c.data[2] as usize && (c.data[1] as u32) < (1u32 << c.data[2]),
        // VERIFY_PIN, sealed (P1 = 1); never the PIN in clear
        ins::VERIFY => p1 == 1 && p2 == 0 && n == 90 && le.is_none(),
        // GET_NONCE P1 = 1
        ins::NONCE => p1 == 1 && p2 == 0 && n == 0 && le == Some(113),
        _ => false,
    }
}

/// A status word that is not 9000, by its 3.0 meaning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// 63CX. On a card with an owner X is the tries left; on a card with none, the wrong tries in a
    /// row (15 for fifteen or more), and the next try waits.
    WrongPin {
        count: u8,
    },
    /// 6983: the PIN is blocked (a card with an owner only).
    Blocked,
    /// 6984: no PIN set (VERIFY_PIN).
    NoPinYet,
    /// 6982: the PIN (or a grant, or a held tap) is needed and was not given in this tap.
    PinNeeded,
    /// 6A8F: over the day's limit, or past the day's 300 loads.
    DailyLimit,
    /// 6A93: a block header with too little work.
    HeaderRefused,
    /// 6A84: no slot, no change opening, no keyset table, or no paid list.
    Full,
    /// 6986: the card is locked.
    Locked,
    /// 6A8C: no card record, or a factory record.
    NoRecord,
    /// 6A94: at SIGN, the PIN is needed (an allowance of 0, or a blocked PIN); at a load, the piece
    /// is on the card already (or on its paid list).
    PinNeededAtSign,
    /// 6A96: too many places for one signature, or a commit the chip cannot hold.
    TooMany,
    /// 6A97: the card has no PIN, and takes and pays nothing until it is given one.
    NoPin,
    /// 6A98: keep holding; send the same command again.
    KeepHolding,
    /// 6A99: no rate for a payment or load of the other unit on a card with a limit.
    NoRate,
    /// 6A9A: two units in one payment, or a keyset in no entry of the table.
    TwoUnits,
    /// 6A9B: the other unit than the command names.
    OtherUnit,
    /// 6A9C: no room in the keyset table.
    NoTableRoom,
    /// 6A9D: not this tap's to start (the holder's say is needed).
    NotThisTap,
    /// 6A9E: over the no-PIN allowance: the PIN is wanted for the whole payment.
    OverAllowance,
    /// 6A9F: the keyset's keys not taught, or an opening's key not shown.
    KeysNotShown,
    /// 6AA0: a payment with the card's own change in a shape that leaves no record (more than 32
    /// pieces, more than 16 outputs, or an output of 0).
    NoRecordShape,
    /// 6A8E: a dated piece on a card with no refund key.
    DatedNoRefund,
    /// 6A8D: card in use (only an empty card may be changed).
    InUse,
    /// 6A80: wrong data.
    BadData,
    /// 6A82: no such applet.
    NotFound,
    /// 6A86: wrong P1 or P2 (a library fault if a receiver ever sees it).
    BadP1P2,
    /// 6B00: wrong P1/P2 of another kind (the C-whole load form on a card that refuses it).
    WrongP1P2,
    /// 6A88: an empty slot, no signature for that hash, an opening not owed, no certificate.
    EmptyPlace,
    /// 6A83: a slot or opening out of range.
    OutOfRange,
    /// 6985: conditions not satisfied (spent, no payment begun, a payment given up, a time in the
    /// field that claimed an owner or read a history).
    Spent,
    /// 6700: wrong length.
    WrongLength,
    /// 6F00: the chip's arithmetic failed or a signature did not pass the card's own check; nothing
    /// was given or burned.
    SignatureFailed,
    /// 6D00
    Unknown,
    Other(u16),
}

impl Refusal {
    pub fn of(sw: u16) -> Refusal {
        match sw {
            0x6983 => Refusal::Blocked,
            x if x & 0xFFF0 == 0x63C0 => Refusal::WrongPin { count: (x & 0xF) as u8 },
            0x6984 => Refusal::NoPinYet,
            0x6982 => Refusal::PinNeeded,
            0x6A8F => Refusal::DailyLimit,
            0x6A93 => Refusal::HeaderRefused,
            0x6A84 => Refusal::Full,
            0x6986 => Refusal::Locked,
            0x6A8C => Refusal::NoRecord,
            0x6A8D => Refusal::InUse,
            0x6A8E => Refusal::DatedNoRefund,
            0x6A94 => Refusal::PinNeededAtSign,
            0x6A96 => Refusal::TooMany,
            0x6A97 => Refusal::NoPin,
            0x6A98 => Refusal::KeepHolding,
            0x6A99 => Refusal::NoRate,
            0x6A9A => Refusal::TwoUnits,
            0x6A9B => Refusal::OtherUnit,
            0x6A9C => Refusal::NoTableRoom,
            0x6A9D => Refusal::NotThisTap,
            0x6A9E => Refusal::OverAllowance,
            0x6A9F => Refusal::KeysNotShown,
            0x6AA0 => Refusal::NoRecordShape,
            0x6A80 => Refusal::BadData,
            0x6A82 => Refusal::NotFound,
            0x6A86 => Refusal::BadP1P2,
            0x6B00 => Refusal::WrongP1P2,
            0x6A88 => Refusal::EmptyPlace,
            0x6A83 => Refusal::OutOfRange,
            0x6985 => Refusal::Spent,
            0x6700 => Refusal::WrongLength,
            0x6F00 => Refusal::SignatureFailed,
            0x6D00 => Refusal::Unknown,
            x => Refusal::Other(x),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::hex;

    #[test]
    fn commands_are_the_documents_bytes() {
        // the transcript's first line, byte for byte
        assert_eq!(hex(&select()), "00a404000bf04341534855434152440100");
        assert_eq!(hex(&command(ins::INFO, 4, 0, &[], Some(0))), "b001040000");
        assert_eq!(hex(&command(ins::KEY, 0, 0, &[], Some(0))), "b010000000");
        assert_eq!(hex(&command(ins::NONCE, 1, 0, &[], Some(113))), "b044010071");
        assert_eq!(hex(&command(ins::SIGN_ALL, 0, 0, &[], Some(64))), "b024000040");
        assert_eq!(&hex(&command(ins::AGAIN, 1, 0, &[0u8; 32], Some(64)))[..10], "b025010020");
        assert_eq!(hex(&command(ins::PIECES, 0, 2, &[1, 2, 3], Some(0))), "b01700020301020300");
        // BEGIN with the reader's word on keys per load: the transcript's index 110 form
        assert_eq!(hex(&command(ins::BEGIN, 2, 0, &[0], Some(0x45))), "b0220200010045");
        assert_eq!(hex(&command(ins::TELL, 0, 0, &[0x6a, 0xc8, 0x71, 0x7e], None)), "b0370000046ac8717e");
        assert_eq!(&hex(&command(ins::CHANGE, 0, 0, &[0u8; 45], Some(0x21)))[..10], "b02600002d");
        assert_eq!(&hex(&command(ins::LOAD_CHANGE, 5, 2, &[0u8; 194], Some(0x53)))[..10], "b0270502c2");
        assert_eq!(&hex(&command(ins::HEADER, 0, 0, &[0u8; 80], Some(4)))[..10], "b036000050");
        assert_eq!(&hex(&command(ins::VERIFY, 1, 0, &[0u8; 90], None))[..10], "b04001005a");
        assert_eq!(&hex(&command(ins::LOAD_PROOF, 1, 2, &[0u8; 177], Some(2)))[..10], "b0300102b1");
        assert_eq!(&hex(&command(ins::LOAD_PROOF, 1, 3, &[0u8; 178], Some(2)))[..10], "b0300103b2");
    }

    #[test]
    fn gate() {
        assert!(gate_allows(&select(), false));
        assert!(gate_allows(&select_older(), false));
        assert!(!gate_allows(&command(ins::INFO, 4, 0, &[], Some(0)), false));
        assert!(gate_allows(&command(ins::INFO, 4, 0, &[], Some(0)), true));
        assert!(gate_allows(&command(ins::LOAD_CHANGE, 1, 2, &[0u8; 194], Some(0x53)), true));
        assert!(gate_allows(&command(ins::LOAD_PROOF, 1, 2, &[0u8; 177], Some(2)), true));
        assert!(!gate_allows(&command(ins::LOAD_PROOF, 1, 2, &[0u8; 177], Some(2)), false));
        // KEYSET_KEYS shows a key (P1 = 3) and never teaches
        assert!(gate_allows(&command(ins::KEYSET_KEYS, 3, 0, &[0, 0, 0], None), true));
        for p1 in [0u8, 1, 2] {
            assert!(!gate_allows(&command(ins::KEYSET_KEYS, p1, 0, &[0; 8], None), true));
        }
        // REFRESH (53, 1.x's LOAD_CHANGE), GROUP_KEYS, owner commands, CLEAR_SPENT, LOCK and RESET never
        for i in [0x53u8, 0x1D, 0x1E, 0x18, 0x1B, 0x31, 0x32, 0x33, 0x34, 0x41, 0x42, 0x43, 0x45, 0x50, 0x51, 0x52, 0x54, 0x12, 0x20] {
            assert!(!gate_allows(&command(i, 0, 0, &[], None), true), "{i:02x}");
        }
        // the package AID alone (it reaches the opener), the tag's, a bank card's: never
        assert!(!gate_allows(&[0x00, 0xA4, 0x04, 0x00, 0x0A, 0xF0, 0x43, 0x41, 0x53, 0x48, 0x55, 0x43, 0x41, 0x52, 0x44, 0x00], false));
        assert!(!gate_allows(&[0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0, 0, 0x85, 1, 1, 0x00], false));
        assert!(!gate_allows(&[0x00, 0xA4, 0x04, 0x00, 0x07, 0xA0, 0, 0, 0, 0x03, 0x10, 0x10, 0x00], false));
        assert!(!gate_allows(&[0x80, 0xA8, 0x00, 0x00], true));
    }

    /// Only the exact forms this library sends pass, byte for byte.
    #[test]
    fn gate_takes_only_the_forms_sent() {
        let sent = [
            command(ins::INFO, 4, 0, &[], Some(0)),
            command(ins::KEY, 0, 0, &[], Some(0x21)),
            command(ins::CARD, 0, 0, &[], Some(0)),
            command(ins::CARD, 2, 0, &[], Some(0)),
            command(ins::PIECES, 5, 3, &[], Some(0)),
            command(ins::PIECES, 0, 2, &[1, 2, 3], Some(0)),
            command(ins::GET_CHANGE, 2, 0, &[], Some(0)),
            command(ins::DLEQ, 1, 0xFF, &[], Some(0)),
            command(ins::BEGIN, 3, 0, &[0, 1], Some(0x45)),
            command(ins::OUTPUTS, 1, 0, &[0; 8 + 37 * 6], None),
            command(ins::SIGN_ALL, 0, 0, &[], Some(64)),
            command(ins::AGAIN, 1, 0, &[0; 32], Some(64)),
            command(ins::AGAIN, 0, 0, &[], Some(64)),
            command(ins::CHANGE, 0, 0, &[0; 45], Some(0x21)),
            command(ins::LOAD_CHANGE, 7, 2, &[0; 194], Some(0x53)),
            command(ins::LOAD_PROOF, 1, 3, &[0; 178], Some(2)),
            command(ins::HEADER, 0, 0, &[0; 80], Some(4)),
            command(ins::TELL, 0, 0, &[0; 4], None),
            command(ins::KEYSET_KEYS, 3, 0, &[1, 5, 3, 0, 0, 0].iter().copied().chain([0u8; 93]).collect::<Vec<_>>(), None),
            command(ins::VERIFY, 1, 0, &[0; 90], None),
            command(ins::NONCE, 1, 0, &[], Some(113)),
        ];
        for a in &sent {
            assert!(gate_allows(a, true), "{}", hex(a));
        }
        let never = [
            command(ins::VERIFY, 0, 0, b"1234", None),             // the PIN in clear
            command(ins::CARD, 3, 0, &[4; 65], Some(0)),           // the card secret, sealed
            command(ins::PIECES, 0, 0, &[], Some(0)),              // a page with the history
            command(ins::NONCE, 0, 0, &[], Some(0x10)),            // the owner's nonce
            command(ins::AGAIN, 0, 0, &[0; 32], Some(64)),         // P1 = 0 with data
            command(ins::AGAIN, 1, 0, &[], Some(64)),              // P1 = 1 with no digest
            command(ins::LOAD_PROOF, 0, 0x0B, &[0; 243], Some(3)), // C whole, three pieces
            command(ins::LOAD_PROOF, 0, 2, &[0; 81], Some(1)),     // a piece with no proof
            command(ins::BEGIN, 2, 0, &[0], Some(0x45)),           // no word on keys per load
            command(ins::KEYSET_KEYS, 3, 0, &[0, 0, 0, 0], None),  // a path of the wrong length
            command(ins::KEYSET_KEYS, 3, 0, &[8, 0, 0], None),     // an opening past 8
            command(ins::INFO, 4, 0, &[], None),                   // no Le
            command(0x11, 0, 0, &[], Some(0)),                     // GET_BALANCE: never sent
            command(0x15, 0, 0, &[0; 16], Some(0x50)),             // AUTH: never sent
            command(0x1B, 1, 0, &[0, 0, 0x10], None),              // GET_OUTBOX: never sent
            command(0x1C, 0xFF, 0, &[], Some(0)),                  // CERT_READ: never sent
        ];
        for a in &never {
            assert!(!gate_allows(a, true), "{}", hex(a));
        }
        // SELECT: only the two names, byte for byte
        let mut odd = vec![0x00, 0xA4, 0x04, 0x0C, 0x0B];
        odd.extend_from_slice(&AID);
        odd.push(0);
        assert!(!gate_allows(&odd, false));
        let mut trailing = select();
        trailing.extend_from_slice(&[0xDE, 0xAD]);
        assert!(!gate_allows(&trailing, false));
        assert!(!gate_allows(&[0x00, 0xA4, 0x04, 0x00], false));
        // a class byte other than B0 (logical channels, secure messaging)
        assert!(!gate_allows(&[0xB1, 0x01, 4, 0, 0], true));
        // a length byte that does not match the data
        assert!(!gate_allows(&[0xB0, 0x37, 0, 0, 5, 1, 2, 3, 4], true));
    }

    #[test]
    fn status_words() {
        assert_eq!(Refusal::of(0x63C2), Refusal::WrongPin { count: 2 });
        assert_eq!(Refusal::of(0x6983), Refusal::Blocked);
        assert_eq!(Refusal::of(0x6A94), Refusal::PinNeededAtSign);
        assert_eq!(Refusal::of(0x6A9E), Refusal::OverAllowance);
        assert_eq!(Refusal::of(0x6AA0), Refusal::NoRecordShape);
        assert_eq!(Refusal::of(0x6F00), Refusal::SignatureFailed);
        assert_eq!(Refusal::of(0x6A9F), Refusal::KeysNotShown);
        assert_eq!(Refusal::of(0x6A97), Refusal::NoPin);
    }
}
