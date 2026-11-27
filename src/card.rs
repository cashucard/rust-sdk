//! Talking to the card (card software 3.x: 3.0 and 3.1) over a platform `NfcTransport`: select, read, clock,
//! sealed PIN, the one-signature payment with keys per load, the card's own change and its write-back.
//!
//! The holder sets the pace. A card that makes the holder wait answers "not yet" (`00 01` at SIGN,
//! `6A98` at VERIFY_PIN on a card with no owner) and is asked again at once, for as long as it asks:
//! this module adds no delay of its own. It counts the time spent in those answers (`waited`) apart
//! from every other answer (`worked`).

use std::time::{Duration, Instant};

use crate::apdu::{self, ins, Refusal};
use crate::parse::{self, Begun, Dleq, Info, Opening, Record, Slot, TableEntry};
use crate::pin;
use crate::traits::{Clock, NfcError, NfcTransport};
use crate::util::{hex, u32_at};

/// The most "not yet" answers one payment can have at SIGN, and a few more: a 3.0 card's own bound is
/// 1,022 (ten for the first limit's worth over its limit on one payment, four for each after), a 3.1
/// card's 508 (two a limit's worth past the first, with no larger first step: 2 x 254). One bound for
/// every minor, above both, so that no card of major 3 (a minor not known yet among them) is given up
/// while it keeps its own rule: at about 0.47 to 0.75 s an asking, 3.1's longest wait holds the card
/// about 4 to 6.5 minutes, 3.0's about 8 to 13. A card that asks past it is not a card of this
/// protocol. Counted apart from VERIFY_PIN's "keep holding" answers (`Card::sign_waits`,
/// `Card::pin_waits`).
pub const SIGN_WAITS_MOST: u32 = 1_030;
/// The most "keep holding" answers one VERIFY_PIN can have on a card with no owner (16,384 at the
/// longest wait), and a stretch more.
pub const PIN_WAITS_MOST: u32 = 16_384 + 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardFault {
    /// The card left the field (or the transport failed).
    Gone,
    Cancelled,
    NoReader,
    /// No card of this protocol answered: not the card, or its opener (`9000` with no version).
    NotACard,
    /// A card of an earlier major version (1.x answers the 1.x name, 2.x answers `02 xx`): it needs
    /// an update before this library reads or pays from it. Nothing was sent to it past SELECT.
    OlderCard {
        major: u8,
        minor: u8,
    },
    /// A status word other than 9000.
    Refused(Refusal, u16),
    /// An answer that does not read.
    Malformed(String),
    /// The transport was asked to carry what the gate refuses.
    Gated,
    /// The caller's stop (`PayListener::stop`): no further command was sent.
    Stopped,
    /// The PIN given is not 4 to 8 digits: nothing was sent to the card.
    BadPin,
}

impl From<NfcError> for CardFault {
    fn from(e: NfcError) -> Self {
        match e {
            NfcError::Gone | NfcError::Other { .. } => CardFault::Gone,
            NfcError::Cancelled => CardFault::Cancelled,
            NfcError::NoReader => CardFault::NoReader,
        }
    }
}

/// One session with a card: SELECT first, then only the receiver's B0 instructions.
pub struct Card<'a> {
    t: &'a dyn NfcTransport,
    /// the caller's stop, asked before every command
    stop: Option<&'a dyn Fn() -> bool>,
    selected: bool,
    pub version: (u8, u8),
    /// time spent in the card's "not yet" and "keep holding" answers
    pub waited: Duration,
    /// time spent in every other answer
    pub worked: Duration,
    /// how many "not yet" / "keep holding" answers, both kinds
    pub waits: u32,
    /// how many "not yet" answers SPEND_ALL_SIGN gave (held to `SIGN_WAITS_MOST`)
    pub sign_waits: u32,
    /// how many "keep holding" answers VERIFY_PIN gave (held to `PIN_WAITS_MOST`)
    pub pin_waits: u32,
}

/// Everything a tap reads with no PIN.
#[derive(Debug, Clone)]
pub struct CardRead {
    pub info: Info,
    pub key: Vec<u8>,
    pub record: Record,
    pub table: Vec<TableEntry>,
    /// the unspent places, as the short listing gives them (`bare`: no nonce, no C)
    pub slots: Vec<Slot>,
    /// the card's clock before and after this tap's header, and what was done
    pub clock_was: u32,
    pub clock_now: u32,
    pub header_sent: bool,
    pub header_refused: Option<u16>,
    pub told_time: bool,
}

impl CardRead {
    pub fn key_hex(&self) -> String {
        hex(&self.key)
    }
    pub fn unspent(&self) -> impl Iterator<Item = &Slot> {
        self.slots.iter().filter(|s| s.unspent)
    }
}

pub enum SignAnswer {
    Signature(Vec<u8>),
    NotYet,
}

impl<'a> Card<'a> {
    pub fn new(t: &'a dyn NfcTransport) -> Self {
        Card { t, stop: None, selected: false, version: (0, 0), waited: Duration::ZERO, worked: Duration::ZERO, waits: 0, sign_waits: 0, pin_waits: 0 }
    }

    /// The same, with the caller's stop asked before every command: once it says true, nothing more is
    /// sent (`CardFault::Stopped`). The library adds no wait of its own either way.
    pub fn with_stop(t: &'a dyn NfcTransport, stop: &'a dyn Fn() -> bool) -> Self {
        Card { stop: Some(stop), ..Card::new(t) }
    }

    /// One command; answers (data, sw). Its time goes to `worked` (a wait moves it to `waited`).
    /// Crate-private: what goes to the card is only what this library's own calls send, through the gate.
    pub(crate) fn ask(&mut self, a: &[u8]) -> Result<(Vec<u8>, u16), CardFault> {
        if !apdu::gate_allows(a, self.selected) {
            return Err(CardFault::Gated);
        }
        if self.stop.map(|f| f()).unwrap_or(false) {
            return Err(CardFault::Stopped);
        }
        let began = Instant::now();
        let r = self.t.transceive(a.to_vec());
        self.worked += began.elapsed();
        let r = r?;
        if r.len() < 2 {
            return Err(CardFault::Gone);
        }
        let sw = u16::from_be_bytes([r[r.len() - 2], r[r.len() - 1]]);
        Ok((r[..r.len() - 2].to_vec(), sw))
    }

    /// One command, counted as the card's wait when its answer was "not yet" (SIGN's `00 01`) or
    /// "keep holding" (VERIFY_PIN's `6A98`), each counted apart.
    fn ask_wait(&mut self, a: &[u8]) -> Result<(Vec<u8>, u16), CardFault> {
        let began = Instant::now();
        let r = self.ask(a)?;
        let not_yet = a.get(1) == Some(&apdu::ins::SIGN_ALL) && r.1 == 0x9000 && r.0 == [0, 1];
        let holding = a.get(1) == Some(&apdu::ins::VERIFY) && r.1 == 0x6A98;
        if not_yet {
            self.sign_waits += 1;
        }
        if holding {
            self.pin_waits += 1;
        }
        if not_yet || holding {
            let d = began.elapsed();
            self.worked = self.worked.saturating_sub(d);
            self.waited += d;
            self.waits += 1;
        }
        Ok(r)
    }

    /// One command that must answer 9000.
    pub fn want(&mut self, a: &[u8]) -> Result<Vec<u8>, CardFault> {
        let (d, sw) = self.ask(a)?;
        if sw != 0x9000 {
            return Err(CardFault::Refused(Refusal::of(sw), sw));
        }
        Ok(d)
    }

    pub fn say(&self, line: &str) {
        self.t.say(line.to_string());
    }

    /// SELECT by the whole name. A 3.x card answers its version, two bytes, major `03` (`03 00`, `03 01`,
    /// or a minor not known yet: every minor is taken and read the same way, since a minor never
    /// changes the wire); every other major is an older card. A card that does not know the name (`6A82`) is asked by the 1.x name
    /// only to say whether it is an older card.
    pub fn select(&mut self) -> Result<(u8, u8), CardFault> {
        self.selected = false;
        let (d, sw) = self.ask(&apdu::select())?;
        if sw == 0x9000 && d.len() == 2 {
            if d[0] != apdu::MAJOR {
                return Err(CardFault::OlderCard { major: d[0], minor: d[1] });
            }
            self.selected = true;
            self.version = (d[0], d[1]);
            return Ok(self.version);
        }
        if sw == 0x6A82 {
            let (d, sw) = self.ask(&apdu::select_older())?;
            if sw == 0x9000 && d.len() == 2 {
                return Err(CardFault::OlderCard { major: d[0], minor: d[1] });
            }
        }
        Err(CardFault::NotACard)
    }

    /// GET_INFO P1 = 4: 59 bytes.
    pub fn info(&mut self) -> Result<Info, CardFault> {
        let d = self.want(&apdu::command(ins::INFO, 4, 0, &[], Some(0)))?;
        let i = parse::info(&d).map_err(CardFault::Malformed)?;
        if i.major != apdu::MAJOR {
            return Err(CardFault::OlderCard { major: i.major, minor: i.minor });
        }
        Ok(i)
    }

    pub fn key(&mut self) -> Result<Vec<u8>, CardFault> {
        let d = self.want(&apdu::command(ins::KEY, 0, 0, &[], Some(0x21)))?;
        if d.len() != 33 || (d[0] != 2 && d[0] != 3) || bitcoin::secp256k1::PublicKey::from_slice(&d).is_err() {
            return Err(CardFault::Malformed("the card's key".into()));
        }
        Ok(d)
    }

    pub fn record(&mut self) -> Result<Record, CardFault> {
        let d = self.want(&apdu::command(ins::CARD, 0, 0, &[], Some(0)))?;
        parse::record(&d).map_err(CardFault::Malformed)
    }

    /// The keyset table (empty on a card with none).
    pub fn table(&mut self) -> Result<Vec<TableEntry>, CardFault> {
        let d = self.want(&apdu::command(ins::CARD, 2, 0, &[], Some(0)))?;
        parse::table(&d).map_err(CardFault::Malformed)
    }

    /// TELL_TIME (a note) and SET_HEADER (a header later than the card's clock, and never more than
    /// two hours ahead of this reader's own clock). Neither fails the tap; only a card that is gone does.
    pub fn clock(&mut self, info: &mut Info, clock: &dyn Clock) -> Result<(bool, bool, Option<u16>), CardFault> {
        let now = clock.now();
        let (_, sw) = self.ask(&apdu::command(ins::TELL, 0, 0, &(now as u32).to_be_bytes(), None))?;
        let told = sw == 0x9000;
        let Some(h) = clock.latest_header() else { return Ok((told, false, None)) };
        if !crate::header::usable(&h, now) {
            return Ok((told, false, None));
        }
        let Some(t) = crate::header::time(&h) else { return Ok((told, false, None)) };
        if t <= info.now {
            return Ok((told, false, None));
        }
        let (d, sw) = self.ask(&apdu::command(ins::HEADER, 0, 0, &h, Some(4)))?;
        if sw != 0x9000 || d.len() != 4 {
            return Ok((told, true, Some(sw)));
        }
        if u32_at(&d, 0) != info.now {
            *info = self.info()?;
        }
        Ok((told, true, None))
    }

    /// Every unspent place, by the short listing (P2 = 3), page by page to the end.
    pub fn listing(&mut self, info: &Info) -> Result<Vec<Slot>, CardFault> {
        let mut slots = Vec::new();
        if info.unspent == 0 {
            return Ok(slots);
        }
        let mut from = 0u8;
        for _ in 0..parse::PLACES {
            let d = self.want(&apdu::command(ins::PIECES, from, 3, &[], Some(0)))?;
            let page = parse::page_short(&d, from).map_err(CardFault::Malformed)?;
            slots.extend(page.slots);
            if page.next >= parse::PLACES {
                break;
            }
            from = page.next;
        }
        Ok(slots)
    }

    /// Named places whole, three to a command. A place read as 82 zeros is None (empty, or spent to a
    /// reader without the PIN).
    pub fn named(&mut self, places: &[u8]) -> Result<Vec<Option<Slot>>, CardFault> {
        let mut out = Vec::new();
        for some in places.chunks(3) {
            let d = self.want(&apdu::command(ins::PIECES, 0, 2, some, Some(0)))?;
            if d.len() != some.len() * parse::SLOT_BYTES {
                return Err(CardFault::Malformed("named places".into()));
            }
            for (k, &p) in some.iter().enumerate() {
                out.push(parse::slot(p, &d[k * parse::SLOT_BYTES..(k + 1) * parse::SLOT_BYTES]).map_err(CardFault::Malformed)?);
            }
        }
        Ok(out)
    }

    /// The mint's proofs kept with these places, two to a command (None: none kept).
    pub fn dleqs(&mut self, places: &[u8]) -> Result<Vec<Option<Dleq>>, CardFault> {
        let mut out = Vec::new();
        for two in places.chunks(2) {
            let p2 = two.get(1).copied().unwrap_or(0xFF);
            let d = self.want(&apdu::command(ins::DLEQ, two[0], p2, &[], Some(0)))?;
            out.extend(parse::dleqs(&d, two.len()).map_err(CardFault::Malformed)?);
        }
        Ok(out)
    }

    /// The whole read of a tap: SELECT, GET_INFO, the clock, GET_PUBKEY, GET_CARD, the table, the
    /// short listing.
    pub fn read(&mut self, clock: &dyn Clock) -> Result<CardRead, CardFault> {
        self.select()?;
        let mut info = self.info()?;
        let was = info.now;
        let (told, sent, refused) = self.clock(&mut info, clock)?;
        let key = self.key()?;
        let record = self.record()?;
        let table = if info.table_kept { self.table()? } else { Vec::new() };
        let slots = self.listing(&info)?;
        Ok(CardRead { clock_now: info.now, info, key, record, table, slots, clock_was: was, header_sent: sent, header_refused: refused, told_time: told })
    }

    /// The PIN shown to the card, sealed (GET_NONCE P1 = 1, its PIN key held to the card key). On a
    /// card with no owner a wrong try makes the next one wait: the card answers "keep holding" (6A98)
    /// and the same envelope is sent again, at once, for as long as it does. `holding` is told each
    /// such answer. A card that says it has an owner (`owner`) never answers 6A98 (the applet's
    /// `waitOwed` runs only on a card with none): from one that does, it is refused at once. The
    /// PIN's digits, their block and the envelope's clear text are wiped once sent.
    pub fn verify_pin(&mut self, card_key: &[u8], pin_text: &str, owner: bool, holding: &mut dyn FnMut(u32)) -> Result<(), CardFault> {
        let ascii = zeroize::Zeroizing::new(pin::pin_ascii(pin_text).ok_or(CardFault::BadPin)?);
        let d = self.want(&apdu::command(ins::NONCE, 1, 0, &[], Some(113)))?;
        let (nonce, pin_key) = pin::check_pin_key(&d, card_key).ok_or(CardFault::Malformed("the PIN key is not signed by the card".into()))?;
        let block = zeroize::Zeroizing::new(pin::pin_block(&ascii));
        let env = pin::seal(&pin_key, &nonce, ins::VERIFY, &block[..], None).map_err(CardFault::Malformed)?;
        let a = apdu::command(ins::VERIFY, 1, 0, &env, None);
        for n in 1..=PIN_WAITS_MOST {
            let (_, sw) = self.ask_wait(&a)?;
            match sw {
                0x9000 => return Ok(()),
                0x6A98 if owner => return Err(CardFault::Refused(Refusal::KeepHolding, sw)),
                0x6A98 => holding(n),
                w => return Err(CardFault::Refused(Refusal::of(w), w)),
            }
        }
        Err(CardFault::Malformed("the card asked to be held past any wait it can owe".into()))
    }

    /// SPEND_ALL_BEGIN with the reader's word on keys per load and units (P1 = 3): the sum, t and
    /// R + u·G of the places' date. Asked before any PIN: it burns nothing, and the payment it begins
    /// is given up by any command but OUTPUTS, CHANGE and SIGN.
    pub fn begin(&mut self, places: &[u8]) -> Result<Begun, CardFault> {
        let d = self.want(&apdu::command(ins::BEGIN, 3, 0, places, Some(0x45)))?;
        parse::begun(&d).map_err(CardFault::Malformed)
    }

    /// Outputs, six to a command, each command naming the outputs' keyset first (P1 = 1).
    pub fn outputs(&mut self, keyset8: &[u8; 8], outs: &[(u32, [u8; 33])]) -> Result<(), CardFault> {
        for six in outs.chunks(6) {
            let mut data = keyset8.to_vec();
            for (a, b) in six {
                data.extend_from_slice(&a.to_be_bytes());
                data.extend_from_slice(b);
            }
            self.want(&apdu::command(ins::OUTPUTS, 1, 0, &data, None))?;
        }
        Ok(())
    }

    /// One change output the card makes for itself in `keyset8`, bound to the mint's key K. Answers
    /// the card's B_ (33 bytes).
    pub fn change(&mut self, amount: u32, k: &[u8; 33], keyset8: &[u8; 8]) -> Result<[u8; 33], CardFault> {
        let mut data = amount.to_be_bytes().to_vec();
        data.extend_from_slice(k);
        data.extend_from_slice(keyset8);
        let d = self.want(&apdu::command(ins::CHANGE, 0, 0, &data, Some(0x21)))?;
        let b: [u8; 33] = d.as_slice().try_into().map_err(|_| CardFault::Malformed("the card's change".into()))?;
        if (b[0] != 2 && b[0] != 3) || bitcoin::secp256k1::PublicKey::from_slice(&b).is_err() {
            return Err(CardFault::Malformed("the card's change is not a point".into()));
        }
        Ok(b)
    }

    /// SPEND_ALL_SIGN once: the signature, or "not yet" (counted as the card's wait).
    pub fn sign(&mut self) -> Result<SignAnswer, CardFault> {
        let (d, sw) = self.ask_wait(&apdu::command(ins::SIGN_ALL, 0, 0, &[], Some(64)))?;
        if sw != 0x9000 {
            return Err(CardFault::Refused(Refusal::of(sw), sw));
        }
        match d.len() {
            64 => Ok(SignAnswer::Signature(d)),
            2 if d == [0, 1] => Ok(SignAnswer::NotYet),
            _ => Err(CardFault::Malformed("SIGN's answer".into())),
        }
    }

    /// SPEND_ALL_AGAIN P1 = 1: the signature of the payment whose SIG_ALL message hashes to `digest`,
    /// from the card's last sixteen receipts (only its no-PIN payments, without the PIN in this tap).
    pub fn again(&mut self, digest: &[u8; 32]) -> Result<Vec<u8>, CardFault> {
        let d = self.want(&apdu::command(ins::AGAIN, 1, 0, digest, Some(64)))?;
        if d.len() != 64 {
            return Err(CardFault::Malformed("AGAIN's answer".into()));
        }
        Ok(d)
    }

    /// SPEND_ALL_AGAIN P1 = 0: the last signature the card gave, which may be another payment's (the
    /// caller holds it to its own digest and key). Asked only to close a payment whose receipt is gone
    /// from the card's ring; with no PIN in this tap the card gives only a no-PIN payment's.
    pub fn again_last(&mut self) -> Result<Vec<u8>, CardFault> {
        let d = self.want(&apdu::command(ins::AGAIN, 0, 0, &[], Some(64)))?;
        if d.len() != 64 {
            return Err(CardFault::Malformed("AGAIN's answer".into()));
        }
        Ok(d)
    }

    /// Every opening the card holds for change not yet written back (pages of 3, 8 at most).
    pub fn openings(&mut self) -> Result<Vec<Opening>, CardFault> {
        let mut all = Vec::new();
        for page in 0..3u8 {
            let d = self.want(&apdu::command(ins::GET_CHANGE, page, 0, &[], Some(0)))?;
            let got = parse::openings(&d).map_err(CardFault::Malformed)?;
            let n = got.len();
            all.extend(got);
            if n < 3 {
                break;
            }
        }
        Ok(all)
    }

    /// KEYSET_KEYS P1 = 3: the opening's key shown to be one of its keyset's keys, by its path in the
    /// keyset's tree (`keys::path`). Any reader, no PIN.
    pub fn show_key(&mut self, opening: u8, index: u8, path: &[[u8; 32]]) -> Result<(), CardFault> {
        let mut data = vec![opening, index, path.len() as u8];
        for p in path {
            data.extend_from_slice(p);
        }
        self.want(&apdu::command(ins::KEYSET_KEYS, apdu::SHOW_KEY, 0, &data, None))?;
        Ok(())
    }

    /// LOAD_CHANGE (P2 = 2): C_ (65, uncompressed) ‖ K (65, uncompressed) ‖ e ‖ s. Answers the place
    /// and the piece.
    pub fn load_change(&mut self, number: u8, c_unc: &[u8; 65], k_unc: &[u8; 65], e: &[u8; 32], s: &[u8; 32]) -> Result<(u8, Slot), CardFault> {
        let mut data = Vec::with_capacity(194);
        data.extend_from_slice(c_unc);
        data.extend_from_slice(k_unc);
        data.extend_from_slice(e);
        data.extend_from_slice(s);
        let d = self.want(&apdu::command(ins::LOAD_CHANGE, number, 2, &data, Some(0x53)))?;
        if d.len() != 83 {
            return Err(CardFault::Malformed("LOAD_CHANGE's answer".into()));
        }
        Ok((d[0], parse::piece(d[0], &d[2..83])))
    }

    /// LOAD_PROOF of one piece made for the card, locked to its date's keys (P2 bit 1), with the
    /// mint's proof e ‖ s ‖ r when there is one. `unit`: the piece's unit (its code: 0 sat, 1 usd), said
    /// first (P2 bit 0, P2 = 03), so a card whose record names the other unit takes it as what it is; `None`
    /// sends P2 = 02, the card's own unit. The card takes it only under the PIN given in this tap.
    /// `Ok(Some(place))`: stored at that place, says the card; `Ok(None)`: 6A94, a piece with that nonce
    /// is on the card already, or on its paid list, says the card. Either is the card's word alone.
    pub fn load_piece(&mut self, unit: Option<u8>, piece: &[u8; 81], proof: &[u8; 96]) -> Result<Option<u8>, CardFault> {
        // always with the mint's proof (P1 = 1): a piece with none is never written
        if proof.iter().all(|b| *b == 0) {
            return Err(CardFault::Malformed("a piece is written only with the mint's proof".into()));
        }
        let mut data = Vec::with_capacity(178);
        if let Some(u) = unit {
            data.push(u);
        }
        data.extend_from_slice(piece);
        data.extend_from_slice(proof);
        let p2 = 0x02 | unit.is_some() as u8;
        let (d, sw) = self.ask(&apdu::command(ins::LOAD_PROOF, 1, p2, &data, Some(2)))?;
        match sw {
            0x9000 if !d.is_empty() => Ok(Some(d[0])),
            0x9000 => Err(CardFault::Malformed("LOAD_PROOF's answer".into())),
            0x6A94 => Ok(None),
            w => Err(CardFault::Refused(Refusal::of(w), w)),
        }
    }
}
