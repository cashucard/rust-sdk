//! Reading the card's answers, byte for byte as the Cashu card protocol 3.0 (`spec/APDU.md`) gives
//! them: GET_INFO, GET_CARD (the record and the keyset table), GET_PIECES (the short listing and
//! named slots), GET_CHANGE, GET_DLEQ, SPEND_ALL_BEGIN and CERT_READ's head.
//!
//! **Hidden fields.** A card says its history only to a reader that gave the PIN or the owner's
//! grant in the tap. To any other reader those bytes are zeros, and a zero there is *not* a value:
//! the day's window and what it signed for, the payment limit, the rate, the last unit, the no-PIN
//! window's start and the loads left today. They are kept here as read and named `*_hidden`; this
//! library makes no decision on them.

use crate::util::{hex, u32_at};

pub const PIECE_BYTES: usize = 81;
pub const SLOT_BYTES: usize = 82;
/// The places of a 3.0 card.
pub const PLACES: u8 = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinState {
    None,
    Set,
    Blocked,
}

/// GET_INFO (30, 42, 43, 51 or 59 bytes; P1 = 0 to 4). Each longer form is the shorter one and more.
#[derive(Debug, Clone)]
pub struct Info {
    pub major: u8,
    pub minor: u8,
    pub places: u8,
    pub unspent: u8,
    pub spent: u8,
    pub empty: u8,
    /// byte 6: `FF` on every 3.0 card; informational only
    pub capabilities: u8,
    pub pin: PinState,
    pub format: u8,
    /// byte 9: tries left on a card with an owner. On a card with no owner it is the chip's counter,
    /// refilled before each try, and says nothing: never show it as "tries left" there.
    pub tries: u8,
    pub locked: bool,
    pub has_record: bool,
    /// the daily limit, in the card's unit (0: none)
    pub daily_limit: u32,
    pub owner: bool,
    /// the card's clock (the newest header's time); said to anyone
    pub now: u32,
    pub window_start_hidden: u32,
    pub spent_today_hidden: u32,
    /// change of the card's own is owed (said to anyone)
    pub change_due: bool,
    pub pay_limit_hidden: u32,
    /// what the card signs for without its PIN in its no-PIN window (said to anyone)
    pub allowance: u32,
    /// what has been signed for without the PIN in the window that runs (said to anyone)
    pub allowance_counted: u32,
    pub tag_off: bool,
    /// the card keeps its keyset table
    pub table_kept: bool,
    pub rate_hidden: u32,
    pub entries: u8,
    pub unmarked: u8,
    pub last_unit_hidden: u8,
    pub no_pin_window_hidden: u32,
    /// bytes 55 and 56: the profiles the card keeps
    pub profiles: [u8; 2],
    pub loads_left_hidden: u16,
    /// how many bytes the card answered
    pub length: usize,
}

impl Info {
    pub fn version(&self) -> String {
        format!("{}.{}", self.major, self.minor)
    }
    /// The card keeps its paid list (byte 55 bit 7): without it the card takes no `LOAD_PROOF`.
    pub fn paid_list(&self) -> bool {
        self.length >= 57 && self.profiles[0] & 0x80 != 0
    }
    /// Keys per load (byte 56 bit 1): part of every 3.0 card.
    pub fn keys_per_load(&self) -> bool {
        self.length >= 57 && self.profiles[1] & 0x02 != 0
    }
    /// What remains of the no-PIN allowance in its window: `allowance − counted`, never brought back by
    /// the clock (the window ends only at an arming, which a till cannot see). None where the card has
    /// no PIN set (it pays nothing then) or a blocked one.
    pub fn no_pin_left(&self) -> Option<u32> {
        match self.pin {
            PinState::Set => Some(self.allowance.saturating_sub(self.allowance_counted)),
            _ => None,
        }
    }
    /// Whether the card will want its PIN for a payment whose pieces come to `pieces` (the no-PIN
    /// allowance counts the whole of a payment's pieces, its own change with them). A blocked PIN
    /// pays nothing at all; a card with no PIN pays nothing at all.
    pub fn needs_pin(&self, pieces: u64) -> bool {
        match self.no_pin_left() {
            None => true,
            Some(0) => true,
            Some(left) => pieces > left as u64,
        }
    }
}

pub fn info(b: &[u8]) -> Result<Info, String> {
    if ![30, 42, 43, 51, 59].contains(&b.len()) {
        return Err(format!("GET_INFO of {} bytes", b.len()));
    }
    let n = b.len();
    let at4 = |i: usize| if n >= i + 4 { u32_at(b, i) } else { 0 };
    let at1 = |i: usize| if n > i { b[i] } else { 0 };
    Ok(Info {
        major: b[0],
        minor: b[1],
        places: b[2],
        unspent: b[3],
        spent: b[4],
        empty: b[5],
        capabilities: b[6],
        pin: match b[7] {
            0 => PinState::None,
            1 => PinState::Set,
            _ => PinState::Blocked,
        },
        format: b[8],
        tries: b[9],
        locked: b[10] == 1,
        has_record: b[11] == 1,
        daily_limit: u32_at(b, 12),
        owner: b[16] == 1,
        now: u32_at(b, 17),
        window_start_hidden: u32_at(b, 21),
        spent_today_hidden: u32_at(b, 25),
        change_due: b[29] == 1,
        pay_limit_hidden: at4(30),
        allowance: at4(34),
        allowance_counted: at4(38),
        tag_off: at1(42) == 1,
        table_kept: at1(43) == 1,
        rate_hidden: at4(44),
        entries: at1(48),
        unmarked: at1(49),
        last_unit_hidden: at1(50),
        no_pin_window_hidden: at4(51),
        profiles: [at1(55), at1(56)],
        loads_left_hidden: if n >= 59 { u16::from_be_bytes([b[57], b[58]]) } else { 0 },
        length: n,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    Sat,
    Usd,
}

impl Unit {
    pub fn as_str(&self) -> &'static str {
        match self {
            Unit::Sat => "sat",
            Unit::Usd => "usd",
        }
    }
    pub fn of(s: &str) -> Option<Unit> {
        match s.to_ascii_lowercase().as_str() {
            "sat" => Some(Unit::Sat),
            "usd" => Some(Unit::Usd),
            _ => None,
        }
    }
}

/// GET_CARD P1 = 0: always 109 bytes and the mint.
#[derive(Debug, Clone)]
pub struct Record {
    pub format: u8,
    pub set: bool,
    pub unit: Option<Unit>,
    /// the daily limit, in the card's unit
    pub limit: u32,
    /// R, the record's refund key ("" for none). A dated piece names R + u·G for its date, never R.
    pub refund_key: String,
    pub header_bits: String,
    pub header_hash_hidden: String,
    pub rolls_hidden: u8,
    pub budget: u8,
    pub armed_hidden: bool,
    /// the no-PIN window's switch: false the window of 24 hours, true none
    pub no_window: bool,
    pub mint: String,
    /// three characters, or "" for none (zeros)
    pub design: String,
}

impl Record {
    /// A maker's blank: mint "-".
    pub fn factory_blank(&self) -> bool {
        self.mint == "-"
    }
}

pub fn record(b: &[u8]) -> Result<Record, String> {
    if b.len() < 109 {
        return Err("record too short".into());
    }
    let m = b[105] as usize;
    if m > 77 || b.len() != 109 + m {
        return Err("record length is not its mint's".into());
    }
    let refund = &b[7..40];
    let mint: String = b[106..106 + m].iter().map(|&c| c as char).collect();
    let d = &b[106 + m..109 + m];
    let design = if d.iter().all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit()) { d.iter().map(|&c| c as char).collect() } else { String::new() };
    let zero = |s: &[u8]| s.iter().all(|c| *c == 0);
    Ok(Record {
        format: b[0],
        set: b[1] == 1,
        unit: match b[2] {
            0 => Some(Unit::Sat),
            1 => Some(Unit::Usd),
            _ => None,
        },
        limit: u32_at(b, 3),
        refund_key: if zero(refund) { String::new() } else { hex(refund) },
        header_bits: if zero(&b[40..44]) { String::new() } else { hex(&b[40..44]) },
        header_hash_hidden: if zero(&b[44..76]) { String::new() } else { hex(&b[44..76]) },
        rolls_hidden: b[76],
        budget: b[77],
        armed_hidden: b[78] == 1,
        no_window: b[87] == 1,
        mint,
        design,
    })
}

/// GET_CARD P1 = 2: the keyset table, keyset → unit, and whether the card knows its keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableEntry {
    pub keyset: String,
    pub unit: Unit,
    /// the holder's mark (`0x80`)
    pub marked: bool,
    /// the card was taught this keyset's keys (`0x02`): it makes change only in such a keyset
    pub keys_known: bool,
}

pub fn table(b: &[u8]) -> Result<Vec<TableEntry>, String> {
    if b.is_empty() {
        return Err("empty table".into());
    }
    let n = b[0] as usize;
    if n > 6 || b.len() != 1 + n * 9 {
        return Err("table of the wrong length".into());
    }
    let mut out: Vec<TableEntry> = Vec::new();
    for k in 0..n {
        let at = 1 + k * 9;
        let state = b[at + 8];
        // in use, and none of the bits the card keeps to itself (2 to 5)
        if state & 0x40 == 0 || state & 0x3C != 0 {
            return Err("table entry not in use".into());
        }
        let e = TableEntry { keyset: hex(&b[at..at + 8]), unit: if state & 1 != 0 { Unit::Usd } else { Unit::Sat }, marked: state & 0x80 != 0, keys_known: state & 0x02 != 0 };
        if out.iter().any(|x| x.keyset == e.keyset) {
            return Err("a keyset twice in the table".into());
        }
        out.push(e);
    }
    Ok(out)
}

/// One place on the card. A short listing leaves `nonce` and `c` empty (`bare`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    pub place: u8,
    pub unspent: bool,
    pub keyset: String,
    pub amount: u32,
    pub nonce: String,
    pub c: String,
    pub date: u32,
    pub bare: bool,
}

/// An 81-byte piece: keyset(8) amount(4) nonce(32) C(33) date(4).
pub fn piece(place: u8, b: &[u8]) -> Slot {
    Slot { place, unspent: true, keyset: hex(&b[0..8]), amount: u32_at(b, 8), nonce: hex(&b[12..44]), c: hex(&b[44..77]), date: u32_at(b, 77), bare: false }
}

/// 82 bytes: status then the piece. None for an empty place, and for 82 zeros (a spent place, to a
/// reader with neither the PIN nor the grant).
pub fn slot(place: u8, b: &[u8]) -> Result<Option<Slot>, String> {
    if b.len() != SLOT_BYTES {
        return Err("a place of the wrong size".into());
    }
    match b[0] {
        0 => Ok(None),
        1 => Ok(Some(piece(place, &b[1..]))),
        2 => Ok(Some(Slot { unspent: false, ..piece(place, &b[1..]) })),
        _ => Err("a place in no state".into()),
    }
}

pub struct Page {
    pub next: u8,
    pub slots: Vec<Slot>,
}

/// The short listing (P2 = 3), from `from` up to the page's `next` (128 at the end).
pub fn page_short(b: &[u8], from: u8) -> Result<Page, String> {
    let end = PLACES;
    let bad = || Err("a short page that does not read".to_string());
    if b.is_empty() || b.len() > 255 {
        return bad();
    }
    let next = b[0];
    if !(next > from && next <= end) {
        return bad();
    }
    let (mut at, mut last, mut slots) = (1usize, from as i32 - 1, Vec::new());
    let (mut keyset, mut date, mut named) = (String::new(), 0u32, false);
    while at < b.len() {
        let tag = b[at];
        let place = tag & 127;
        at += 1;
        if (place as i32) <= last || place < from || place >= next {
            return bad();
        }
        last = place as i32;
        if tag & 0x80 != 0 {
            if at + 12 > b.len() {
                return bad();
            }
            keyset = hex(&b[at..at + 8]);
            date = u32_at(b, at + 8);
            named = true;
            at += 12;
        } else if !named {
            return bad();
        }
        if at + 1 > b.len() {
            return bad();
        }
        let size = b[at];
        at += 1;
        let amount = if size == 0xFF {
            if at + 4 > b.len() {
                return bad();
            }
            let a = u32_at(b, at);
            at += 4;
            a
        } else if size <= 31 {
            1u32 << size
        } else {
            0
        };
        if amount == 0 {
            return bad();
        }
        slots.push(Slot { place, unspent: true, keyset: keyset.clone(), amount, nonce: String::new(), c: String::new(), date, bare: true });
    }
    Ok(Page { next, slots })
}

/// One opening of the card's own change, as GET_CHANGE lists it: 83 bytes.
#[derive(Debug, Clone)]
pub struct Opening {
    pub number: u8,
    pub amount: u32,
    pub keyset: String,
    pub date: u32,
    pub b_: String,
    pub k: String,
}

pub fn openings(b: &[u8]) -> Result<Vec<Opening>, String> {
    if b.is_empty() {
        return Err("no count".into());
    }
    let n = b[0] as usize;
    if n > 3 || b.len() != 1 + n * 83 {
        return Err("openings of the wrong length".into());
    }
    let list: Vec<Opening> = (0..n)
        .map(|k| {
            let o = &b[1 + k * 83..1 + (k + 1) * 83];
            Opening { number: o[0], amount: u32_at(o, 1), keyset: hex(&o[5..13]), date: u32_at(o, 13), b_: hex(&o[17..50]), k: hex(&o[50..83]) }
        })
        .collect();
    if list.iter().any(|o| o.number > 7) {
        return Err("an opening past 7".into());
    }
    Ok(list)
}

/// SPEND_ALL_BEGIN's 69 bytes: the sum, t of the payment's date, and R + u·G (None for zeros: a
/// card with no refund key, or an undated payment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Begun {
    pub sum: u32,
    pub t: [u8; 32],
    pub refund: Option<[u8; 33]>,
}

pub fn begun(b: &[u8]) -> Result<Begun, String> {
    if b.len() != 69 {
        return Err(format!("BEGIN's answer of {} bytes", b.len()));
    }
    let t: [u8; 32] = b[4..36].try_into().unwrap();
    let r: [u8; 33] = b[36..69].try_into().unwrap();
    let refund = if r.iter().all(|x| *x == 0) {
        None
    } else if r[0] == 2 || r[0] == 3 {
        Some(r)
    } else {
        return Err("BEGIN's refund key is not a point".into());
    };
    Ok(Begun { sum: u32_at(b, 0), t, refund })
}

/// The mint's NUT-12 proof kept with a piece: e, s and r (32 bytes each).
pub type Dleq = [u8; 96];

/// GET_DLEQ for `n` places (one or two): for each, `Some(e ‖ s ‖ r)` or None (`00`: no proof kept).
pub fn dleqs(b: &[u8], n: usize) -> Result<Vec<Option<Dleq>>, String> {
    let mut at = 0usize;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        match b.get(at) {
            Some(0) => {
                out.push(None);
                at += 1;
            }
            Some(1) if b.len() >= at + 97 => {
                out.push(Some(b[at + 1..at + 97].try_into().unwrap()));
                at += 97;
            }
            _ => return Err("GET_DLEQ's answer does not read".into()),
        }
    }
    if at != b.len() {
        return Err("GET_DLEQ's answer runs on".into());
    }
    Ok(out)
}

/// CERT_READ P1 = FF's four bytes: whether a certificate is sealed, its version, its length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertHead {
    pub sealed: bool,
    pub version: u8,
    pub length: u16,
}

pub fn cert_head(b: &[u8]) -> Result<CertHead, String> {
    if b.len() != 4 {
        return Err("CERT_READ's head is four bytes".into());
    }
    Ok(CertHead { sealed: b[0] == 1, version: b[1], length: u16::from_be_bytes([b[2], b[3]]) })
}

/// GET_BALANCE P1 = 1: for each unit, its code, its pieces and their sum.
pub fn balances(b: &[u8]) -> Result<Vec<(u8, u8, u32)>, String> {
    if b.is_empty() || b.len() != 1 + b[0] as usize * 6 {
        return Err("GET_BALANCE's answer does not read".into());
    }
    Ok((0..b[0] as usize).map(|k| (b[1 + k * 6], b[2 + k * 6], u32_at(b, 3 + k * 6))).collect())
}

/// The eight-byte keyset form a card holds: a 16-hex id, or a v2 id's first 8 bytes.
pub fn short_id(id: &str) -> String {
    let h = id.to_ascii_lowercase();
    if h.len() == 16 && crate::util::is_hex(&h, 8) {
        return h;
    }
    if h.len() == 66 && h.starts_with("01") && crate::util::is_hex(&h, 33) {
        return h[..16].to_string();
    }
    String::new()
}

/// The mint's full id for a card's eight bytes, only when exactly one of `ids` begins that way.
pub fn full_id<'a>(short: &str, ids: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let want = short.to_ascii_lowercase();
    if want.len() != 16 {
        return None;
    }
    let found: Vec<String> = ids.into_iter().map(|s| s.to_ascii_lowercase()).filter(|id| short_id(id) == want).collect();
    if found.len() == 1 {
        found.into_iter().next()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::unhex;

    #[test]
    fn info_of_a_new_card() {
        // the transcript's index 1 (version bytes as a 3.0 card answers them)
        let i = info(&unhex("030080000080ff0004030000000000000000000000000000000000000000").unwrap()).unwrap();
        assert_eq!(i.version(), "3.0");
        assert_eq!(i.places, 128);
        assert_eq!(i.empty, 128);
        assert_eq!(i.format, 4);
        assert_eq!(i.pin, PinState::None);
        assert!(i.needs_pin(1));
        assert_eq!(i.no_pin_left(), None);
    }

    #[test]
    fn short_ids() {
        assert_eq!(short_id("0059534ce0bfa19a"), "0059534ce0bfa19a");
        let v2 = format!("01{}", "ab".repeat(32));
        assert_eq!(short_id(&v2), format!("01{}", "ab".repeat(7)));
        assert_eq!(full_id("01ababababababab", [v2.as_str(), "00ffffffffffffff"]), Some(v2.clone()));
        let other = format!("01{}{}", "ab".repeat(7), "cd".repeat(25));
        assert_eq!(full_id("01ababababababab", [v2.as_str(), other.as_str()]), None);
    }

    #[test]
    fn table_keys_and_marks() {
        let mut b = vec![2u8];
        b.extend_from_slice(&[0, 0x59, 0x53, 0x4c, 0xe0, 0xbf, 0xa1, 0x9a, 0x42]);
        b.extend_from_slice(&[0, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0xC1]);
        let t = table(&b).unwrap();
        assert!(t[0].keys_known && !t[0].marked && t[0].unit == Unit::Sat);
        assert!(!t[1].keys_known && t[1].marked && t[1].unit == Unit::Usd);
        // the card's own bits (loaded, set-up, taught this tap) are never shown
        let mut bad = b.clone();
        bad[9] = 0x46;
        assert!(table(&bad).is_err());
    }
}
