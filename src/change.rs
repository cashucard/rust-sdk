//! The change leg: what a card pays over is the card's.
//!
//! - The card makes its change itself where it can (`SPEND_ALL_CHANGE`, written back with
//!   `LOAD_CHANGE` by any reader, no PIN).
//! - What it cannot make (the leftover) is locked to the card's keys for the payment's date in the very
//!   same swap (`plan::card_output`): no extra swap, no extra fee. The leftover rule (`plan`) takes
//!   this road only as a last resort, with the holder's PIN asked at the till.
//! - Its pieces carry the mint's NUT-12 proof, checked: a piece whose proof is missing or fails stays
//!   owed, unproved, and is never written until the mint gives a proof that holds (asked again by its
//!   B_, NUT-09, at `settle`, `CHANGE_PROOF_ASKS` times); it is never dropped or called junk on the
//!   strength of a proof alone. Proved pieces are written with LOAD_PROOF (P1 = 1, with the proof: never
//!   without it) in a tap where the PIN was given,
//!   at most `PIECES_PER_TAP` a tap. A piece a write began on goes on again only once the mint says
//!   it is unspent (NUT-07). Change never written back stays the card's.
//!
//! No change is ever born unlocked here (the library melts nothing), so there is no lock swap after the
//! take, no thirty-day timer, and nothing the receiver keeps.

use cashu::dhke::hash_to_curve;
use cashu::nuts::nut01::PublicKey;
use serde::{Deserialize, Serialize};

use crate::card::{Card, CardFault, CardRead};
use crate::mint::{read_sig, Keyset, MintClient};
use crate::plan::OwnOutput;
use crate::secret::DateKeys;
use crate::util::unhex;

/// Every state a lot can be in (LEFTOVER.md). A lot an earlier version wrote as `stuck` reads as
/// `locked` with its pieces unproved.
pub const LOT_STATES: [&str; 2] = ["locked", "written"];
/// The most pieces written to a card in one tap (the reference phone app: a payment's change at most 18).
pub const PIECES_PER_TAP: usize = 18;

/// A piece made for the card, with the mint's proof, and whether it is on the card.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CardPiece {
    pub id: String,
    pub amount: u64,
    pub nonce: String,
    #[serde(rename = "C")]
    pub c: String,
    pub date: u32,
    pub e: String,
    pub s: String,
    pub r: String,
    pub written: bool,
    /// a LOAD_PROOF was sent for it: written again only once the mint says it is unspent
    #[serde(default)]
    pub tried: bool,
    /// the mint said it is spent (the card paid with it since): not written again
    #[serde(default)]
    pub spent: bool,
    /// the mint's DLEQ proof for it is missing or did not hold: owed, unproved, never written until the
    /// mint gives one that holds
    #[serde(default)]
    pub bad: bool,
    /// how many times the mint was asked again (NUT-09) for its proof
    #[serde(default)]
    pub asked: u8,
    /// written on the card's word (LOAD_PROOF's answer) and since shown to be so: the mint of its payment
    /// says it is spent (a read of it on the card is a hint only, never this)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub confirmed: bool,
    /// the place LOAD_PROOF said it went to
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<u8>,
}

/// Change owed to the card: the remainder of one payment, locked to the card in the swap it signed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwedLot {
    /// "locked" or "written" ("stuck", an earlier version's, reads as "locked")
    pub state: String,
    /// when it became owed (seconds)
    pub since: u64,
    pub amount: u64,
    pub pieces: Vec<CardPiece>,
    #[serde(default)]
    pub why: String,
    /// the keys its pieces are locked to: the payment's date key `P + t·G` and refund key `R + u·G`
    #[serde(default)]
    pub keys: DateKeys,
    /// what it is: "" a leftover of the payment, `extra` an extra payment made back for the card
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

/// `OwedLot::reason` of an extra payment made back for the card.
pub const REASON_EXTRA: &str = "extra";

impl OwedLot {
    pub fn waiting(&self) -> bool {
        self.state == "locked" || self.state == "stuck"
    }
    /// what is still owed of it, unproved pieces among it
    pub fn owed(&self) -> u64 {
        if self.waiting() {
            self.pieces.iter().filter(|p| !p.written).map(|p| p.amount).sum()
        } else {
            0
        }
    }
    pub fn written(&self) -> u64 {
        self.pieces.iter().filter(|p| p.written && !p.spent).map(|p| p.amount).sum()
    }
    /// what of it went onto the card on the card's word alone, not yet shown to be there
    pub fn unconfirmed(&self) -> u64 {
        self.pieces.iter().filter(|p| p.written && !p.spent && !p.confirmed).map(|p| p.amount).sum()
    }
    /// what of it is owed and unproved: the mint's proof missing or not holding, so not written yet
    pub fn stuck(&self) -> u64 {
        if self.waiting() {
            self.pieces.iter().filter(|p| p.bad && !p.written).map(|p| p.amount).sum()
        } else {
            0
        }
    }
    /// part of `stuck`: asked again `CHANGE_PROOF_ASKS` times with no proof that holds, no longer asked
    pub fn given_up(&self) -> u64 {
        if self.waiting() {
            self.pieces.iter().filter(|p| p.bad && !p.written && p.asked >= crate::pay::CHANGE_PROOF_ASKS).map(|p| p.amount).sum()
        } else {
            0
        }
    }
}

/// The remainder, from the signed swap. A piece whose proof is missing or failed stays owed, unproved.
pub fn locked_lot(pieces: Vec<CardPiece>, keys: &DateKeys, now: u64) -> Option<OwedLot> {
    if pieces.is_empty() {
        return None;
    }
    let unproved = pieces.iter().any(|p| p.bad);
    Some(OwedLot {
        state: "locked".into(),
        since: now,
        amount: pieces.iter().map(|p| p.amount).sum(),
        pieces,
        why: if unproved { UNPROVED.into() } else { String::new() },
        keys: keys.clone(),
        reason: String::new(),
    })
}

/// Why a lot waits on the mint's proof of a piece.
pub const UNPROVED: &str = "the mint's proof of a piece of this change is missing or did not hold: it is asked again, and the piece is written only once it holds";

/// A piece of a lot as the output it was made from (its secret under the lot's keys, its r), to ask
/// the mint again for its signature by B_ (NUT-09).
pub fn output_of(p: &CardPiece, keys: &DateKeys) -> Option<OwnOutput> {
    let secret = keys.secret(&p.nonce).ok()?;
    let r = cashu::nuts::nut01::SecretKey::from_hex(&p.r).ok()?;
    let (b, r) = cashu::dhke::blind_message(secret.as_bytes(), Some(r)).ok()?;
    Some(OwnOutput { amount: p.amount, secret, r: r.to_secret_hex(), b_: b.to_hex(), nonce: p.nonce.clone(), date: p.date })
}

/// A card output, signed, as the piece the card will hold: unblinded, its DLEQ checked (NUT-12). A
/// signature that does not read as the answer to this output (`read_sig`), or whose DLEQ does not hold,
/// is bad: the piece is kept apart, never a failure of the whole answer.
pub fn piece_of(o: &OwnOutput, sig: &serde_json::Value, keyset: &Keyset) -> CardPiece {
    let mut p = CardPiece {
        id: keyset.id.clone(),
        amount: o.amount,
        nonce: o.nonce.clone(),
        c: String::new(),
        date: o.date,
        e: String::new(),
        s: String::new(),
        r: o.r.clone(),
        written: false,
        tried: false,
        spent: false,
        bad: true,
        asked: 0,
        confirmed: false,
        place: None,
    };
    let Some((k, sig)) = keyset.key_for(o.amount).zip(read_sig(sig, &keyset.id, o.amount)) else { return p };
    let Ok(c) = crate::pay::unblind_hex(&sig, &o.r, k) else { return p };
    p.c = c;
    // no proof is as bad as one that fails: never written without it (LOAD_PROOF P1 = 1 only)
    p.bad = sig.dleq.is_none() || !PublicKey::from_hex(k).ok().zip(PublicKey::from_hex(&o.b_).ok()).map(|(kp, bp)| sig.verify_dleq(kp, bp).is_ok()).unwrap_or(false);
    if let (false, Some(d)) = (p.bad, &sig.dleq) {
        p.e = d.e.to_secret_hex();
        p.s = d.s.to_secret_hex();
    }
    p
}

/// Whether the card in the field will take pieces written by this reader: never a locked card, never
/// one that kept no paid list (GET_INFO P1 = 4 byte 55 bit 7), and only under the PIN given in this tap.
pub fn card_takes_pieces(read: &CardRead, pin_given: bool) -> bool {
    !read.info.locked && read.info.paid_list() && pin_given
}

/// The card's piece secret, for its Y (NUT-07).
pub fn y_of(p: &CardPiece, keys: &DateKeys) -> String {
    keys.secret(&p.nonce).ok().and_then(|s| hash_to_curve(s.as_bytes()).ok()).map(|y| y.to_hex()).unwrap_or_default()
}

/// A lot's pieces written on the card's word and not yet shown to be there (at most the tap's budget), asked
/// of the mint (NUT-07) over `tap.client`, which is the mint of the lot's own payment, never one a card's
/// record names. Only the mint's SPENT confirms a piece (the card had it, and paid with it since).
///
/// The card's own reads are hints, never evidence: a relay or a device holding the card's key can answer
/// any read with the nonce and C it saw go by in LOAD_PROOF. Each piece is read at the place LOAD_PROOF
/// named where the tap's listing shows a piece there (a named read of an unspent place needs no PIN); not
/// there, it is looked for among the listed places of its amount, keyset and date (at most
/// `PIECES_PER_TAP` read), and a place found is kept. Then the mint is asked of every piece, found or not:
/// - SPENT: confirmed;
/// - UNSPENT, and not found on the card: owed again (written again, as a tried piece, at a tap with the PIN);
/// - UNSPENT, and found on the card: left as it is (not owed again in this tap, and still unconfirmed);
/// - no answer: left as it is.
///
/// A genuine leftover therefore stays unconfirmed until the card spends it. Answers whether anything changed.
///
/// A read of the card that fails (the card left, the person stopped, or any other fault) is no answer, never
/// "not on the card": the lot is left as it was (nothing owed again, nothing confirmed, the mint not asked) and
/// the fault is answered, so the caller asks the card nothing more in this tap.
pub fn confirm_lot(lot: &mut OwedLot, tap: &mut GiveBackTap) -> Result<bool, CardFault> {
    let unsure: Vec<usize> = (0..lot.pieces.len()).filter(|&j| lot.pieces[j].written && !lot.pieces[j].confirmed && !lot.pieces[j].spent && !lot.pieces[j].bad).take(tap.budget).collect();
    if unsure.is_empty() {
        return Ok(false);
    }
    let same = |s: &crate::parse::Slot, p: &CardPiece| s.nonce.eq_ignore_ascii_case(&p.nonce) && s.c.eq_ignore_ascii_case(&p.c);
    let mut places: Vec<u8> = unsure.iter().filter_map(|&j| lot.pieces[j].place).filter(|pl| tap.read.slots.iter().any(|s| s.place == *pl && s.unspent)).collect();
    places.sort_unstable();
    places.dedup();
    let got = if places.is_empty() { Vec::new() } else { tap.card.named(&places)? };
    let mut changed = false;
    // what the card shows where we look for it: a hint only (it says "do not owe this again in this tap")
    let mut seen = vec![false; lot.pieces.len()];
    let mut rest = Vec::new();
    for &j in &unsure {
        let p = &lot.pieces[j];
        let there = p.place.and_then(|pl| places.iter().position(|x| *x == pl)).and_then(|at| got.get(at).cloned().flatten());
        if there.map(|s| same(&s, p)).unwrap_or(false) {
            seen[j] = true;
        } else {
            rest.push(j);
        }
    }
    /* not at the place its write named (a relay's answer, or a place lost with a write's answer): looked for
     * among the card's unspent places of its amount, keyset and date, by a named read (no PIN needed) */
    let mut look: Vec<u8> = Vec::new();
    for &j in &rest {
        let p = &lot.pieces[j];
        let short = short_id(&p.id);
        for s in tap.read.slots.iter().filter(|s| s.unspent && s.amount as u64 == p.amount && s.date == p.date && s.keyset == short && !places.contains(&s.place)) {
            if !look.contains(&s.place) && look.len() < PIECES_PER_TAP {
                look.push(s.place);
            }
        }
    }
    if !look.is_empty() {
        let got = tap.card.named(&look)?;
        for &j in &rest {
            let p = &lot.pieces[j];
            let found = look.iter().zip(got.iter()).find(|(_, s)| s.as_ref().map(|s| same(s, p)).unwrap_or(false)).map(|(pl, _)| *pl);
            if let Some(pl) = found {
                seen[j] = true;
                if lot.pieces[j].place != Some(pl) {
                    lot.pieces[j].place = Some(pl);
                    changed = true;
                }
            }
        }
    }
    let ys: Vec<String> = unsure.iter().map(|&j| y_of(&lot.pieces[j], &lot.keys)).collect();
    let Ok(states) = tap.client.check_state(&ys) else { return Ok(changed) };
    for (n, &j) in unsure.iter().enumerate() {
        match states.get(n).map(|s| s.as_str()) {
            Some("SPENT") => lot.pieces[j].confirmed = true,
            // not where the card said, and unspent: owed again (its write began, so it goes on only as `tried`)
            Some("UNSPENT") if !seen[j] => {
                lot.pieces[j].written = false;
                lot.pieces[j].tried = true;
                lot.pieces[j].place = None;
                if lot.state == "written" {
                    lot.state = "locked".into();
                }
            }
            _ => continue,
        }
        changed = true;
    }
    Ok(changed)
}

/// What a card's tap did with what was owed to it.
#[derive(Debug, Clone, Default)]
pub struct GiveBackDone {
    pub written: u64,
    pub pieces: u32,
    /// the card left, or a read of it failed: nothing more is asked of it in this tap
    pub gone: bool,
    pub waiting: String,
    pub pin_needed: bool,
}

/// What `give_back` needs of the tap.
pub struct GiveBackTap<'a, 'b> {
    pub card: &'a mut Card<'b>,
    pub read: &'a CardRead,
    pub client: &'a MintClient,
    pub pin_given: bool,
    /// places free on the card now
    pub room: usize,
    /// pieces this tap may still write
    pub budget: usize,
    pub on_step: &'a dyn Fn(usize, usize),
    /// whether lot `k`'s pieces written on the card's word were already all asked of their mint in this tap
    /// (`confirm_lot`), so `give_back` does not ask again; a lot not asked yet is asked here
    pub checked: &'a dyn Fn(usize) -> bool,
}

/// The piece's 81 bytes: keyset(8) amount(4) nonce(32) C(33) date(4).
fn piece_bytes(keyset8: &str, p: &CardPiece) -> Option<[u8; 81]> {
    let mut v = unhex(keyset8)?;
    if v.len() != 8 {
        return None;
    }
    v.extend_from_slice(&(p.amount as u32).to_be_bytes());
    v.extend(unhex(&p.nonce)?);
    v.extend(unhex(&p.c)?);
    v.extend_from_slice(&p.date.to_be_bytes());
    v.try_into().ok()
}

fn proof_bytes(p: &CardPiece) -> Option<[u8; 96]> {
    let pad = |h: &str| format!("{:0>64}", h.to_ascii_lowercase());
    if p.e.is_empty() || p.s.is_empty() || p.r.is_empty() {
        return None;
    }
    unhex(&(pad(&p.e) + &pad(&p.s) + &pad(&p.r)))?.try_into().ok()
}

/// A keyset as the card holds it (8 bytes): a 16-hex id, or a v2 id's first 8 bytes.
pub fn short_id(id: &str) -> String {
    let h = id.to_ascii_lowercase();
    if h.len() == 16 {
        h
    } else if h.len() == 66 && h.starts_with("01") {
        h[..16].to_string()
    } else {
        String::new()
    }
}

/// Write, in this tap, what `lots` hold for the card (`cardWriteOwed`). A piece is marked tried before
/// its LOAD_PROOF; one tried before goes on again only once the mint says it is unspent. `save`
/// journals the row after each step.
/// `unit`: the pieces' unit (its code, said first in each LOAD_PROOF: `Card::load_piece`); `None`, the card's own.
pub fn give_back(lots: &mut [OwedLot], unit: Option<u8>, tap: &mut GiveBackTap, save: &mut dyn FnMut(&[OwedLot]) -> bool) -> GiveBackDone {
    let mut out = GiveBackDone::default();
    let takes = card_takes_pieces(tap.read, tap.pin_given);
    let wait = |out: &mut GiveBackDone, why: &str, pin: bool| {
        if out.waiting.is_empty() {
            out.waiting = why.into();
        }
        out.pin_needed |= pin;
    };
    let n_all: usize = lots.iter().filter(|l| l.waiting()).map(|l| l.pieces.iter().filter(|p| !p.written).count()).sum();
    let mut i = 0usize;
    for k in 0..lots.len() {
        /* pieces written at an earlier tap on the card's word: read at their place now (a hint: found, not owed
         * again in this tap), then asked of the payment's own mint; SPENT confirms; not found and unspent, owed
         * again */
        if !(tap.checked)(k) && lots[k].unconfirmed() > 0 {
            match confirm_lot(&mut lots[k], tap) {
                Ok(true) => {
                    let _ = save(lots);
                }
                Ok(false) => {}
                // a read that failed: nothing more is asked of the card in this tap (the lot is as it was)
                Err(_) => {
                    out.gone = true;
                    wait(&mut out, "the card did not answer a read of its pieces; they are looked for at its next tap", false);
                    return out;
                }
            }
        }
        if !lots[k].waiting() {
            continue;
        }
        if !takes {
            let pin = !tap.read.info.locked && tap.read.info.paid_list();
            lots[k].why = if tap.read.info.locked {
                "the card is locked".into()
            } else if !tap.read.info.paid_list() {
                "the card keeps no paid list and takes no piece".into()
            } else {
                "the card takes change made for it only under its PIN".into()
            };
            let why = lots[k].why.clone();
            wait(&mut out, &why, pin);
            continue;
        }
        let todo = lots[k].pieces.iter().filter(|p| !p.written && !p.bad).count();
        if todo == 0 {
            lots[k].why = UNPROVED.into();
            wait(&mut out, UNPROVED, false);
            continue;
        }
        if todo > tap.room {
            lots[k].why = format!("the card has no room for {todo} more pieces");
            let why = lots[k].why.clone();
            wait(&mut out, &why, false);
            continue;
        }
        // pieces a write began on before: only once the mint says they are unspent (`cardOwedPrune`)
        let doubted: Vec<usize> = (0..lots[k].pieces.len()).filter(|&j| lots[k].pieces[j].tried && !lots[k].pieces[j].written && !lots[k].pieces[j].bad).collect();
        if !doubted.is_empty() {
            let ys: Vec<String> = doubted.iter().map(|&j| y_of(&lots[k].pieces[j], &lots[k].keys)).collect();
            match tap.client.check_state(&ys) {
                Ok(states) => {
                    let mut unsure = false;
                    for (n, &j) in doubted.iter().enumerate() {
                        match states.get(n).map(|s| s.as_str()) {
                            Some("SPENT") => {
                                lots[k].pieces[j].written = true;
                                lots[k].pieces[j].spent = true;
                            }
                            Some("UNSPENT") => {}
                            _ => unsure = true,
                        }
                    }
                    let _ = save(lots);
                    if unsure {
                        lots[k].why = "the mint could not say whether this change is spent".into();
                        let why = lots[k].why.clone();
                        wait(&mut out, &why, false);
                        continue;
                    }
                }
                Err(_) => {
                    lots[k].why = "the mint has not been asked about this change yet".into();
                    let why = lots[k].why.clone();
                    wait(&mut out, &why, false);
                    continue;
                }
            }
        }
        for j in 0..lots[k].pieces.len() {
            if lots[k].pieces[j].written || lots[k].pieces[j].bad {
                continue;
            }
            if tap.budget == 0 {
                wait(&mut out, "the rest goes on at the next tap", false);
                break;
            }
            i += 1;
            (tap.on_step)(i, n_all.max(i));
            let p = lots[k].pieces[j].clone();
            let (Some(bytes), Some(proof)) = (piece_bytes(&short_id(&p.id), &p), proof_bytes(&p)) else {
                lots[k].why = "a piece of the change does not fit a card".into();
                break;
            };
            lots[k].pieces[j].tried = true;
            if !save(lots) {
                wait(&mut out, "the journal would not take a write", false);
                return out;
            }
            match tap.card.load_piece(unit, &bytes, &proof) {
                // written on the card's word: unconfirmed until the payment's own mint shows it spent (a read of the card is a hint only)
                Ok(stored) => {
                    lots[k].pieces[j].written = true;
                    lots[k].pieces[j].place = stored;
                    tap.budget -= 1;
                    if stored.is_some() {
                        out.written += p.amount;
                        out.pieces += 1;
                        tap.room = tap.room.saturating_sub(1);
                    }
                    let _ = save(lots);
                }
                Err(CardFault::Gone) => {
                    out.gone = true;
                    lots[k].why = "the card left before all its change was written".into();
                    let _ = save(lots);
                    return out;
                }
                Err(e) => {
                    lots[k].why = format!("the card refused its change: {e:?}");
                    let pin = matches!(&e, CardFault::Refused(r, _) if matches!(r, crate::apdu::Refusal::PinNeeded));
                    let why = lots[k].why.clone();
                    wait(&mut out, &why, pin);
                    let _ = save(lots);
                    return out;
                }
            }
        }
        if !lots[k].pieces.is_empty() && lots[k].pieces.iter().all(|p| p.written) {
            lots[k].state = "written".into();
            lots[k].why.clear();
            let _ = save(lots);
        } else if lots[k].pieces.iter().any(|p| p.bad && !p.written) {
            lots[k].why = UNPROVED.into();
            wait(&mut out, UNPROVED, false);
            let _ = save(lots);
        }
    }
    out
}
