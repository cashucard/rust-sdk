//! `sale.ecash`: the ecash a phone sent down the tap (M5: a NUT-18 payment with `changeTo`), taken in
//! one swap at its mint into the receiver's own ecash for the price and, for an overpayment, change
//! locked to the key the payer gave (API.md section 5; ecash-take.json).
//!
//! Every check comes before anything is sent, in the order the vectors list them, and is answered 422
//! with nothing taken. The journal holds the swap before it is sent and the signed pieces before 200
//! is answered, since the reference phone app's payer forgets its copy on 200. A mint's "spent" is read as "our earlier
//! answer was lost" only when restoring by our own outputs gives them back; otherwise it is 409.

use std::collections::HashSet;

use crate::json::{self, Value};
use crate::mint::{input_fee, Keyset, MintClient, MintError, MintSaid, PlainProof};
use crate::pay::{self, get_row, new_id, own_piece, put_row, restore_sigs, sale_row, update, Answer, Inner, PayError, PayRow, Step};
use crate::payout::norm;
use crate::plan::{self, OwnOutput};
use crate::secret::SignedOutput;
use crate::util::{binary, binary_len, hex, random_bytes};

/// The most pieces one payment may hold.
pub const PIECES_MOST: usize = 300;

/// What a payer is told, word for word (ecash-take.json's `why`).
pub mod said {
    pub const READ: &str = "That payment does not read.";
    pub const REQUEST: &str = "That payment is for another request.";
    pub const MINT: &str = "That payment is at a mint this request does not take.";
    pub const UNIT: &str = "That payment is in another unit than the request.";
    pub const COUNT: &str = "That payment holds too few or too many pieces.";
    pub const PIECE: &str = "That payment holds a piece that does not read.";
    pub const KEYSET: &str = "That payment holds a piece of a keyset this mint does not list for its unit.";
    pub const TWICE: &str = "That payment names the same piece twice.";
    pub const LOCKED: &str = "That payment holds a locked piece.";
    pub const DLEQ: &str = "That payment holds a piece whose mint proof does not hold.";
    pub const SHORT: &str = "That payment is short of the price after the mint\u{2019}s fee.";
    pub const KEY: &str = "That payment names a change key that is not a key.";
    pub const NO_KEY: &str = "That payment is over the price and names no key for its change.";
    pub const PAID: &str = "This sale is paid already.";
    pub const SPENT: &str = "The mint says a piece of that payment is spent.";
    pub const KEPT: &str = "The change was worth less than its fee and stays with the payment.";
    pub const REFUSED: &str = "The mint refused that payment. Nothing was taken.";
    /// a 504: the payer is told to swap its pieces back to itself before it pays another way (round 5, V1)
    pub const SILENT: &str = "The mint did not answer in time. The payment may have landed. Swap your pieces back to yourself before paying another way.";
    pub const UNREACHED: &str = "The mint could not be reached, so nothing was taken.";
    pub const NOT_NOW: &str = "This receiver cannot take ecash for this sale now.";
    /// the payout holds as much as may wait for delivery
    pub const MOST: &str = "This receiver cannot hold more for delivery now. Nothing was taken.";
    /// no payout answered when the sale opened, or no mint: Lightning only
    pub const LIGHTNING: &str = "This receiver takes Lightning only now. Nothing was taken.";
    /// a card is paying this sale now (its take running, or its claim of the sale not finished): wait (R1)
    pub const CARD: &str = "This sale is being paid by a card. Wait for the cashier.";
    pub const FEE: &str = "That payment is at a mint whose fee is over what this receiver takes.";
    /// the mint's keys for a keyset do not hash to its id, or name another unit or fee than its listing (NUT-02)
    pub const KEYS: &str = "The mint gives keys for this payment\u{2019}s keyset that do not match its id, so this receiver does not take it.";
    pub const PROOF: &str = "The mint\u{2019}s signature on what it gave back could not be checked. Ask the cashier before paying again.";
}

fn answer(status: u16, why: &str) -> Answer {
    Answer { status, why: Some(why.into()), change: None }
}

fn no(why: &str) -> Answer {
    answer(422, why)
}

/// A piece of the payment, read.
struct Piece {
    proof: PlainProof,
    dleq: Option<(String, String, String)>,
}

fn read_piece(v: &Value) -> Option<Piece> {
    let amount = v.get("amount")?.as_u64().filter(|a| *a > 0)?;
    let id = v.get("id")?.as_str()?.to_string();
    let secret = v.get("secret")?.as_str()?.to_string();
    let c = v.get("C")?.as_str()?.to_ascii_lowercase();
    if !crate::util::is_hex(&c, 33) || secret.is_empty() {
        return None;
    }
    let dleq = match v.get("dleq") {
        None | Some(Value::Null) => None,
        Some(d) => Some((d.get("e")?.as_str()?.to_string(), d.get("s")?.as_str()?.to_string(), d.get("r")?.as_str()?.to_string())),
    };
    Some(Piece { proof: PlainProof { id, amount, secret, c }, dleq })
}

/// A NUT-10 secret (`["P2PK", …]`, `["HTLC", …]`): a lock this receiver does not take.
fn locked(secret: &str) -> bool {
    matches!(json::read(secret.as_bytes(), 4), Some(Value::Arr(a)) if a.len() == 2 && a[0].as_str().is_some() && matches!(a[1], Value::Obj(_)))
}

fn dleq_holds(p: &Piece, keyset: &Keyset) -> bool {
    let Some((e, s, r)) = &p.dleq else { return true };
    let proof: Result<cashu::nuts::nut00::Proof, _> = serde_json::from_value(serde_json::json!({
        "amount": p.proof.amount, "id": p.proof.id, "secret": p.proof.secret, "C": p.proof.c,
        "dleq": { "e": e, "s": s, "r": r }
    }));
    let (Ok(proof), Some(k)) = (proof, keyset.key_for(p.proof.amount)) else { return false };
    let Ok(k) = cashu::nuts::nut01::PublicKey::from_hex(k) else { return false };
    proof.verify_dleq(k).is_ok()
}

/// An output locked to `key` (P2PK, no tags): the payer's change.
fn locked_output(amount: u64, key: &str) -> Result<OwnOutput, String> {
    let secret = format!("[\"P2PK\",{{\"nonce\":\"{}\",\"data\":\"{}\",\"tags\":[]}}]", hex(&random_bytes::<32>()), key);
    let (b, r) = cashu::dhke::blind_message(secret.as_bytes(), None).map_err(|e| e.to_string())?;
    Ok(OwnOutput { amount, secret, r: r.to_secret_hex(), b_: b.to_hex(), nonce: String::new(), date: 0 })
}

fn outs_of(row: &PayRow) -> Vec<SignedOutput> {
    row.own_outputs.iter().chain(row.change_outputs.iter()).map(|o| SignedOutput { id: row.keyset.clone(), amount: o.amount, b_: o.b_.clone() }).collect()
}

/// Take the ecash a phone sent for this sale.
pub(crate) fn take(inner: &Inner, sale_id: &str, text: &str) -> Answer {
    let j = inner.journal.as_ref();
    let Some(sale) = sale_row(j, sale_id) else { return no(said::PAID) };
    // the sale paid, closed, or being taken another way: nothing was taken (422, never 409)
    let _hold = match inner.hold(sale_id) {
        Ok(h) => h,
        Err(PayError::JournalInUse) => return no(said::NOT_NOW),
        // a card's take running now, or a card's claim of the sale whose signature is still to be had (R1)
        Err(PayError::SameSale { payment_id }) if payment_id.is_empty() && inner.card_taking(sale_id) => return no(said::CARD),
        Err(PayError::SameSale { payment_id }) if get_row(j, &payment_id).map(|r| r.by == "card" && matches!(r.step, Step::SignAsked | Step::Signed | Step::Planned)).unwrap_or(false) => {
            return no(said::CARD)
        }
        Err(_) => return no(said::PAID),
    };
    if !sale.takes || sale.mints.is_empty() {
        return no(said::LIGHTNING);
    }
    let Some(v) = json::read(text.as_bytes(), 6).filter(|v| matches!(v, Value::Obj(_))) else { return no(said::READ) };
    let Some(Value::Arr(list)) = v.get("proofs") else { return no(said::READ) };
    let (Some(id), Some(mint), Some(unit)) = (v.get("id").and_then(Value::as_str), v.get("mint").and_then(Value::as_str), v.get("unit").and_then(Value::as_str)) else {
        return no(said::READ);
    };
    if !sale.requests.iter().any(|r| r == id) {
        return no(said::REQUEST);
    }
    let mint = norm(mint);
    if !sale.mints.contains(&mint) || !inner.reaches(&mint) {
        return no(said::MINT);
    }
    if unit != sale.unit {
        return no(said::UNIT);
    }
    if list.is_empty() || list.len() > PIECES_MOST {
        return no(said::COUNT);
    }
    let Some(pieces) = list.iter().map(read_piece).collect::<Option<Vec<Piece>>>() else { return no(said::PIECE) };
    let price = if sale.unit == "sat" { sale.sale.sats } else { sale.sale.cents }.unwrap_or(0);
    let client = inner.mint(&mint);
    // nothing is sent before this answers: a mint that cannot be reached took nothing
    let checked = match client.keysets_checked(unit, |id| pieces.iter().any(|p| p.proof.id == id)) {
        Ok(k) => k,
        Err(MintError::KeysetMismatch(_)) => return no(said::KEYS),
        Err(_) => return no(said::UNREACHED),
    };
    // a piece's inactive keyset left out because the mint gave keys that are not its own: the keys, as for an active one
    if pieces.iter().any(|p| checked.mismatched(&p.proof.id)) {
        return no(said::KEYS);
    }
    let keysets = checked.keysets;
    if pieces.iter().any(|p| !keysets.iter().any(|k| k.id == p.proof.id)) {
        return no(said::KEYSET);
    }
    // a fee above one unit an input (`plan::PPK_MOST`): the mint is refused, as a card's is
    if keysets.iter().any(|k| k.input_fee_ppk > plan::PPK_MOST) {
        return no(said::FEE);
    }
    let mut seen = HashSet::new();
    if !pieces.iter().all(|p| seen.insert(p.proof.secret.clone())) {
        return no(said::TWICE);
    }
    if pieces.iter().any(|p| locked(&p.proof.secret)) {
        return no(said::LOCKED);
    }
    if pieces.iter().any(|p| !dleq_holds(p, keysets.iter().find(|k| k.id == p.proof.id).unwrap())) {
        return no(said::DLEQ);
    }
    // an amount no key of its keyset signs (a piece with no DLEQ is not caught above) does not read
    if pieces.iter().any(|p| keysets.iter().find(|k| k.id == p.proof.id).and_then(|k| k.key_for(p.proof.amount)).is_none()) {
        return no(said::PIECE);
    }
    let Some(value) = pieces.iter().try_fold(0u64, |a, p| a.checked_add(p.proof.amount)) else { return no(said::READ) };
    let fee = input_fee(pieces.iter().map(|p| keysets.iter().find(|k| k.id == p.proof.id).map(|k| k.input_fee_ppk).unwrap_or(0)));
    if value < fee || value - fee < price {
        return no(said::SHORT);
    }
    let change_to = match v.get("changeTo") {
        None | Some(Value::Null) => None,
        Some(k) => match k.as_str().map(str::to_ascii_lowercase) {
            Some(k) if k.len() == 66 && (k.starts_with("02") || k.starts_with("03")) && k.bytes().all(|c| c.is_ascii_hexdigit()) && cashu::nuts::nut01::PublicKey::from_hex(&k).is_ok() => Some(k),
            _ => return no(said::KEY),
        },
    };
    // the outputs: the receiver's own at the cheapest active keyset, and change worth more than its fee
    let Some(active) = keysets.iter().filter(|k| k.active && !k.keys.is_empty()).min_by_key(|k| k.input_fee_ppk).cloned() else { return no(said::UNREACHED) };
    let top = active.max_amount();
    let over = value - fee - price;
    // the cuts counted before they are made: never more outputs than one payment may hold (nothing is taken)
    if binary_len(over, top) > PIECES_MOST {
        return no(said::MOST);
    }
    let change_cut = binary(over, top);
    let worth = over > input_fee(std::iter::repeat_n(active.input_fee_ppk, change_cut.len()));
    let (change, kept) = if over > 0 && worth { (over, 0) } else { (0, over) };
    if binary_len(price + kept, top) > PIECES_MOST {
        return no(said::MOST);
    }
    if change > 0 && change_to.is_none() {
        return no(said::NO_KEY);
    }
    if let Ok(acc) = inner.payout.accepts() {
        if inner.over_most(&acc, &mint, unit, price + kept, binary(price + kept, top).len()) {
            return no(said::MOST);
        }
    }
    let own: Result<Vec<OwnOutput>, String> = binary(price + kept, top).into_iter().map(plan::own_output).collect();
    let back: Result<Vec<OwnOutput>, String> = if change > 0 { change_cut.into_iter().map(|a| locked_output(a, change_to.as_deref().unwrap_or(""))).collect() } else { Ok(vec![]) };
    let (Ok(own), Ok(back)) = (own, back) else { return no(said::READ) };
    let mut row = PayRow {
        v: 2,
        id: new_id(),
        sale: sale_id.into(),
        by: "ecash".into(),
        mint: mint.clone(),
        unit: unit.into(),
        price,
        fee,
        step: Step::Taking,
        why: String::new(),
        at: inner.now(),
        own: vec![],
        kept,
        delivery: None,
        reference: None,
        keyset: active.id.clone(),
        card_key: String::new(),
        plan: None,
        shown_total: 0,
        digest: String::new(),
        signature: String::new(),
        change_sigs: vec![],
        owed: vec![],
        refund_key: String::new(),
        format: 0,
        inputs: pieces.into_iter().map(|p| p.proof).collect(),
        own_outputs: own,
        change_outputs: back,
        change_to: change_to.unwrap_or_default(),
        change: None,
        pin_used: false,
        wait_ms: 0,
        work_ms: 0,
        sigs: vec![],
        claim_misses: 0,
        claim_asked: 0,
        extra: String::new(),
        ..Default::default()
    };
    // the swap is in the journal before it is sent
    if inner.advance().is_err() || put_row(j, &row).is_err() {
        return no(said::NOT_NOW);
    }
    let now = inner.now();
    let sent = swap(&client, &mut row, true);
    let sent = after_no_answer(inner, &client, &mut row, sent, now, true);
    finish_with(inner, row, sent, true)
}

/// `PayRow::why` of a phone's take ended without a second send, its sale closed meanwhile (round 5, V1).
pub const WHY_SALE_CLOSED: &str = "sale-closed";

/// A phone's take whose sale was closed (paid another way, or withdrawn) or is held by another payment
/// since: the `extra` it is marked with, never sent to the mint again.
fn late_extra(inner: &Inner, row: &PayRow) -> Option<&'static str> {
    let j = inner.journal.as_ref();
    match row.extra.as_str() {
        pay::EXTRA_PAID_TWICE => return Some(pay::EXTRA_PAID_TWICE),
        pay::EXTRA_LATE => return Some(pay::EXTRA_LATE),
        _ => {}
    }
    let closed = sale_row(j, &row.sale).and_then(|s| s.closed);
    if closed.as_deref() == Some("paid") || pay::rows_of_sale(j, &row.sale).iter().any(|o| o.id != row.id && o.blocks() && o.extra.is_empty()) {
        Some(pay::EXTRA_PAID_TWICE)
    } else if closed.is_some() {
        Some(pay::EXTRA_LATE)
    } else {
        None
    }
}

/// How many times a phone's swap with no answer (a 5xx, or none) finds every input unspent and nothing
/// restored before it is refused, and the least time from the first of those checks to the last: the
/// payer still holds its ecash, and the sale is free again.
pub const PHONE_CHECKS: u8 = 3;
pub const PHONE_CHECK_SPAN: u64 = 60;

/// What the swap came to.
enum Sent {
    Signed(Vec<serde_json::Value>),
    /// the mint refused, and none of our outputs were signed: nothing was taken
    Refused {
        spent: bool,
    },
    /// no answer, a 5xx, or a refusal that ends nothing, and restoring gave nothing back: the mint's state
    /// decides (`after_no_answer`). The words, and how they read where a code came with them
    Silent(String, Option<MintSaid>),
}

fn silent(why: impl Into<String>) -> Sent {
    Sent::Silent(why.into(), None)
}

/// Our outputs asked back (NUT-09): the current set, then each set made before a re-plan, the latest
/// first. One had back is made the current set (the current kept among the earlier).
fn restore_any(client: &MintClient, row: &mut PayRow) -> Result<Option<Vec<serde_json::Value>>, MintError> {
    if let Some(s) = restore_sigs(client, &outs_of(row))? {
        return Ok(Some(s));
    }
    for k in (0..row.earlier.len()).rev() {
        let e = &row.earlier[k];
        let outs: Vec<SignedOutput> = e.own.iter().chain(e.change.iter()).map(|o| SignedOutput { id: e.keyset.clone(), amount: o.amount, b_: o.b_.clone() }).collect();
        if let Some(s) = restore_sigs(client, &outs)? {
            let was = row.earlier.remove(k);
            row.earlier.push(pay::EarlierOutputs { keyset: std::mem::take(&mut row.keyset), own: std::mem::take(&mut row.own_outputs), change: std::mem::take(&mut row.change_outputs) });
            row.keyset = was.keyset;
            row.own_outputs = was.own;
            row.change_outputs = was.change;
            return Ok(Some(s));
        }
    }
    Ok(None)
}

fn swap(client: &MintClient, row: &mut PayRow, first: bool) -> Sent {
    let outs = outs_of(row);
    // a copy sent before may have landed: its outputs asked back first
    if !first {
        if let Ok(Some(s)) = restore_any(client, row) {
            return Sent::Signed(s);
        }
    }
    match client.swap_plain(&row.inputs, &outs) {
        Ok(s) if s.len() == outs.len() => Sent::Signed(s),
        Ok(_) => silent("the mint's answer did not read"),
        Err(MintError::Refused { code, detail, .. }) => {
            let said = crate::mint::read_refusal(code, &detail);
            // a refusal of the first send that says spent is the mint's answer to it (409)
            if first && said == MintSaid::Spent {
                return Sent::Refused { spent: true };
            }
            let secrets: Vec<String> = row.inputs.iter().map(|p| p.secret.clone()).collect();
            // a definite refusal of the first send, its inputs unspent, ends it; but a keyset's: made again
            if first && said.definite() && !said.keyset() {
                return match pay::after_refusal(client, &secrets, &outs, code, &detail, true) {
                    pay::AfterRefusal::Ours(s) => Sent::Signed(s),
                    pay::AfterRefusal::Refused { spent } => Sent::Refused { spent },
                    pay::AfterRefusal::Wait => Sent::Silent(detail, Some(said)),
                };
            }
            Sent::Silent(detail, Some(said))
        }
        Err(e) => match restore_any(client, row) {
            Ok(Some(s)) => Sent::Signed(s),
            _ => match e {
                // a 5xx that carries a code is read too (CDK 0.8 answers every refusal with 500), never as definite
                MintError::Failed { code, detail, .. } if code != 0 => {
                    let said = crate::mint::read_refusal(code, &detail);
                    Sent::Silent(detail, Some(said))
                }
                MintError::Failed { detail, .. } => silent(detail),
                e => silent(e.to_string()),
            },
        },
    }
}

/// A phone's swap with no definite answer (no answer, a 5xx, a refusal that ends nothing, or a refusal of
/// its outputs' keyset), read by the mint's state, and ended only on what cannot be one wrong answer
/// (LEFTOVER.md "A phone's swap the mint did not answer"):
/// - any input pending, or not named, or the mint silent: it waits;
/// - every input unspent: the outputs' keyset no longer listed active, they are made again at the active
///   keyset and sent once more; our outputs restored, had; the mint's words saying spent, signed or pending
///   (they disagree with its state): it waits; else one check of kind `unspent`;
/// - every input spent: our outputs (and any set made before a re-plan) restored, had; the words saying
///   signed or pending, it waits; else one check of kind `spent`;
/// - `PHONE_CHECKS` checks of the same kind, the last at least `PHONE_CHECK_SPAN` seconds after the first
///   (never in the tap): refused (as spent, for kind `spent`), and the sale free again. Another kind, or a
///   clock put back, begins the count again.
fn after_no_answer(inner: &Inner, client: &MintClient, row: &mut PayRow, sent: Sent, now: u64, in_tap: bool) -> Sent {
    let (why, said) = match sent {
        Sent::Silent(w, s) => (w, s),
        other => return other,
    };
    let j = inner.journal.as_ref();
    let ys: Vec<String> = row.inputs.iter().filter_map(|p| cashu::dhke::hash_to_curve(p.secret.as_bytes()).ok()).map(|y| y.to_hex()).collect();
    let states = match client.check_state(&ys) {
        Ok(s) if s.len() == ys.len() && ys.len() == row.inputs.len() => s,
        _ => return Sent::Silent(why, said),
    };
    if states.iter().any(|s| s != "SPENT" && s != "UNSPENT") {
        return Sent::Silent(why, said);
    }
    let kind = if states.iter().all(|s| s == "UNSPENT") {
        // nothing of it landed: the outputs' keyset no longer listed active: made again at the active one
        let Ok(keysets) = client.keysets_for(&row.unit, |_| false) else { return Sent::Silent(why, said) };
        let listed = keysets.iter().any(|k| k.id == row.keyset && k.active);
        if !listed {
            if let Some(active) = keysets.into_iter().filter(|k| k.active && !k.keys.is_empty()).min_by_key(|k| k.input_fee_ppk) {
                if replan(row, &active).is_ok() && put_row(j, row).is_ok() {
                    return swap(client, row, true);
                }
            }
            return Sent::Silent(why, said);
        }
        match restore_any(client, row) {
            Ok(Some(s)) => return Sent::Signed(s),
            Ok(None) => {}
            Err(_) => return Sent::Silent(why, said),
        }
        if matches!(said, Some(MintSaid::Spent | MintSaid::OutputsSigned | MintSaid::Pending | MintSaid::OutputsPending)) {
            return Sent::Silent(why, said);
        }
        "unspent"
    } else if states.iter().all(|s| s == "SPENT") {
        match restore_any(client, row) {
            Ok(Some(s)) => return Sent::Signed(s),
            Ok(None) => {}
            Err(_) => return Sent::Silent(why, said),
        }
        if matches!(said, Some(MintSaid::OutputsSigned | MintSaid::Pending | MintSaid::OutputsPending)) {
            return Sent::Silent(why, said);
        }
        "spent"
    } else {
        return Sent::Silent(why, said);
    };
    // one more answer of this kind; another kind, or a clock put back, begins the count again
    if row.check_kind != kind || now < row.check_first || row.checks == 0 {
        row.check_kind = kind.into();
        row.checks = 1;
        row.check_first = now;
    } else {
        row.checks = row.checks.saturating_add(1);
    }
    row.why = why.clone();
    let (n, f, k, w) = (row.checks, row.check_first, row.check_kind.clone(), why.clone());
    update(j, &row.id, |x| {
        x.checks = n;
        x.check_first = f;
        x.check_kind = k;
        x.why = w;
    });
    if !in_tap && row.checks >= PHONE_CHECKS && now >= row.check_first.saturating_add(PHONE_CHECK_SPAN) {
        return Sent::Refused { spent: kind == "spent" };
    }
    Sent::Silent(why, said)
}

/// The outputs of a phone's swap made again at `active` (the receiver's own, then the payer's change,
/// the same amounts cut at its keys), before the swap is sent again; the set before kept among the
/// earlier (`PayRow::earlier`), asked back too.
fn replan(row: &mut PayRow, active: &Keyset) -> Result<(), String> {
    let top = active.max_amount();
    let own: u64 = row.own_outputs.iter().map(|o| o.amount).sum();
    let back: u64 = row.change_outputs.iter().map(|o| o.amount).sum();
    let new_own: Vec<OwnOutput> = binary(own, top).into_iter().map(plan::own_output).collect::<Result<_, _>>()?;
    let new_back: Vec<OwnOutput> = if back > 0 { binary(back, top).into_iter().map(|a| locked_output(a, &row.change_to)).collect::<Result<_, _>>()? } else { vec![] };
    row.earlier.push(pay::EarlierOutputs {
        keyset: std::mem::replace(&mut row.keyset, active.id.clone()),
        own: std::mem::replace(&mut row.own_outputs, new_own),
        change: std::mem::replace(&mut row.change_outputs, new_back),
    });
    row.checks = 0;
    row.check_kind.clear();
    Ok(())
}

/// The swap's answer written down: held (and 200) only with the receiver's pieces signed and proved. A
/// proof missing or not holding is asked once more by B_ (NUT-09) when `reask`, before the payment is
/// called unproved.
fn finish_with(inner: &Inner, mut row: PayRow, sent: Sent, reask: bool) -> Answer {
    let j = inner.journal.as_ref();
    let sigs = match sent {
        Sent::Signed(s) => s,
        Sent::Refused { spent } => {
            update(j, &row.id, |w| {
                w.step = Step::Failed;
                w.why = if spent { "spent".into() } else { "refused".into() };
            });
            return if spent { answer(409, said::SPENT) } else { no(said::REFUSED) };
        }
        // the journal knows; `settle` finishes it, and the cashier hands nothing over until it has
        Sent::Silent(..) => return answer(504, said::SILENT),
    };
    let client = inner.mint(&row.mint);
    let Ok(keyset) = pay::keyset_of(&client, &row) else { return answer(504, said::SILENT) };
    let n = row.own_outputs.len();
    let own: Result<Vec<PlainProof>, String> = row.own_outputs.iter().zip(&sigs[..n]).map(|(o, s)| own_piece(o, s, &keyset)).collect();
    // the payer's change is held to the same proof as the receiver's own pieces (NUT-12), present and holding
    let back: Result<Vec<PlainProof>, String> = row.change_outputs.iter().zip(&sigs[n..]).map(|(o, s)| own_piece(o, s, &keyset)).collect();
    if reask && (own.is_err() || back.is_err()) {
        if let Ok(Some(again)) = restore_sigs(&client, &outs_of(&row)) {
            return finish_with(inner, row, Sent::Signed(again), false);
        }
    }
    let (Ok(own), Ok(back)) = (own, back) else {
        /* A proof missing or not holding: never dropped. The signatures are journalled, the payment stays
         * taking with why `bad-signature`, `settle` asks the proofs again by B_ and holds it once every
         * one holds; it can be taken out by hand meanwhile (`export`). */
        let kept = pay::unblinded(&sigs[..n], &row.own_outputs, &keyset);
        update(j, &row.id, |w| {
            w.sigs = sigs.clone();
            w.own = kept;
            w.step = Step::Unproved;
            w.why = "bad-signature".into();
        });
        return answer(409, said::PROOF);
    };
    // the payer's change: its pieces with the mint's proof, as one token locked to its key
    let mut change = None;
    if !back.is_empty() {
        let mut proofs = Vec::new();
        for ((o, s), piece) in row.change_outputs.iter().zip(&sigs[n..]).zip(back) {
            let dleq = crate::mint::read_sig(s, &keyset.id, o.amount).and_then(|s| s.dleq).map(|d| serde_json::json!({ "e": d.e.to_secret_hex(), "s": d.s.to_secret_hex(), "r": o.r }));
            let p: Option<cashu::nuts::nut00::Proof> = serde_json::from_value(serde_json::json!({ "amount": o.amount, "id": keyset.id, "secret": o.secret, "C": piece.c, "dleq": dleq })).ok();
            let Some(p) = p else { return answer(504, said::SILENT) };
            proofs.push(p);
        }
        change = pay::token_of(&row.mint, &row.unit, proofs);
    }
    row.own = own;
    row.change = change.clone();
    row.step = Step::Held;
    // the sale closed while the swap went (V1): the payer's, held as an extra, never paid out; the sale read
    // again under the journal's lock with the write (round 6, L3), so a close racing it is never missed
    // the signed pieces are in the journal before 200 is answered
    if pay::put_row_held(j, &mut row).is_err() {
        return answer(504, said::SILENT);
    }
    Answer { status: 200, why: (row.kept > 0).then(|| said::KEPT.to_string()), change }
}

/// `settle`'s part: a take whose ecash the mint signed without a proof that holds, asked again by B_
/// (NUT-09); held, with the payer's change token made, once every proof holds.
pub(crate) fn reprove(inner: &Inner, row: &PayRow) {
    let Some(row) = get_row(inner.journal.as_ref(), &row.id).filter(|r| r.step == Step::Unproved) else { return };
    let client = inner.mint(&row.mint);
    let Ok(Some(sigs)) = restore_sigs(&client, &outs_of(&row)) else { return };
    let _ = finish_with(inner, row, Sent::Signed(sigs), false);
}

/// `settle`'s part: a take with no answer. Its outputs asked back first; then the mint's state of its
/// inputs (`after_no_answer`); with the checks not yet done, the same swap sent again, its answer read
/// without counting a second check in this settle, and never at the deciding check.
pub(crate) fn finish(inner: &Inner, row: &PayRow) {
    let Some(mut row) = get_row(inner.journal.as_ref(), &row.id).filter(|r| r.step == Step::Taking) else { return };
    let client = inner.mint(&row.mint);
    let now = inner.now();
    // the sale closed since (paid another way, or withdrawn): the payer was told 504 and may have paid otherwise
    let closed = late_extra(inner, &row);
    if let Ok(Some(s)) = restore_any(&client, &mut row) {
        // the first swap landed: the ecash is the payer's when the sale closed meanwhile, held and never paid out
        if let Some(extra) = closed {
            row.extra = extra.into();
        }
        let _ = finish_with(inner, row, Sent::Signed(s), true);
        return;
    }
    if let Some(extra) = closed {
        /* Never sent again (round 5, V1): the payer still holds its ecash, unspent, and was told to swap it back
         * to itself before paying another way. The mint's word on the inputs is counted as before; three answers
         * of one kind over a minute end it, the row marked with the sale's end. */
        let why = row.why.clone();
        if let Sent::Refused { spent } = after_no_answer(inner, &client, &mut row, silent(why), now, false) {
            update(inner.journal.as_ref(), &row.id, |w| {
                w.step = Step::Failed;
                w.why = if spent { format!("spent: {WHY_SALE_CLOSED}") } else { WHY_SALE_CLOSED.into() };
                w.extra = extra.into();
            });
        }
        return;
    }
    let before = (row.checks, row.check_kind.clone(), row.check_first);
    let why = row.why.clone();
    let sent = match after_no_answer(inner, &client, &mut row, silent(why), now, false) {
        Sent::Silent(..) if row.checks < PHONE_CHECKS => {
            let counted = (row.checks, row.check_kind.clone(), row.check_first);
            let again = swap(&client, &mut row, false);
            let s = after_no_answer(inner, &client, &mut row, again, now, true);
            if (row.checks, &row.check_kind) != (counted.0, &counted.1) && counted != before {
                (row.checks, row.check_kind, row.check_first) = counted.clone();
                let (n, k, f) = counted;
                update(inner.journal.as_ref(), &row.id, |w| {
                    w.checks = n;
                    w.check_kind = k;
                    w.check_first = f;
                });
            }
            s
        }
        s => s,
    };
    let _ = finish_with(inner, row, sent, true);
}
