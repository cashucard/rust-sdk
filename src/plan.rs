//! Which pieces pay, and the swap they are spent in.
//!
//! **The leftover rule.** A payment that the card's pieces cannot make exactly is made, in this order:
//! 1. exact pieces (no change at all);
//! 2. the card's own change (`SPEND_ALL_CHANGE`): no PIN, any reader writes it back, but only at a
//!    mint that proves its signatures and answers restores (NUT-12 and NUT-09), in a keyset whose keys
//!    the card was taught, with an opening free for each piece, at most 32 pieces and 16 outputs;
//! 3. as a last resort, the rest locked to the card in the same swap and written back with
//!    `LOAD_PROOF`, which the card takes only under the PIN given in that tap: the holder is asked
//!    for the PIN at the till, and may decline;
//! 4. otherwise the payment is refused before anything is taken. Nothing is ever overpaid silently.

use std::collections::HashMap;

use cashu::dhke::blind_message;
use cashu::nuts::nut01::SecretKey;

use crate::mint::input_fee;
use crate::parse::Slot;
use crate::secret::{DateKeys, SignedInput, SignedOutput};
use crate::util::{binary, hex, random_bytes};

/// A piece the card may pay with: its slot (read whole, its proof checked) and the mint's full keyset id.
#[derive(Debug, Clone)]
pub struct Usable {
    pub slot: Slot,
    pub id: String,
    pub ppk: u64,
}

/// The most outputs one swap is set out with, the card's change among them: a payment with the card's
/// own change and more is refused `6AA0`.
pub const OUTPUTS_MOST: usize = 16;
/// The most pieces one payment names: a payment with the card's own change and more is refused `6AA0`.
pub const PIECES_MOST: usize = 32;
/// The openings a card keeps for its own change, those still owed by earlier payments among them.
pub const CHANGE_OPENINGS: usize = 8;
/// The most `input_fee_ppk` a keyset may ask for its pieces to be paid with here: one unit an input. A
/// mint with a keyset in the paying unit that asks more is refused (`PayError::MintFeeTooHigh`); here, a
/// keyset over it is also left out, so that no sum of fees can overflow and a piece is never worth less
/// than its own fee.
pub const PPK_MOST: u64 = 1000;
/// The most sets `choose` looks at in one call, over every date: each date is given an even share of
/// what is left when its turn comes. The worst case at 128 places is a few tens of milliseconds
/// (tests/search_time.rs measures it).
pub const SEARCH_STEPS: u32 = 60_000;
/// A dated piece must be dated at least this far ahead of the reader's clock.
pub const ONLINE_MARGIN: u64 = 24 * 3600;

/// The pieces that may pay: of a keyset the mint lists in the paying unit (and, on a card with a
/// keyset table, one the table names as that unit), with no date or a date at least a day ahead.
/// `keysets`: (full id, ppk) of the unit. Answers the pieces, and what was left out as stale and as
/// of another keyset or unit.
pub fn usable(slots: &[Slot], keysets: &[(String, u64)], now: u64, table_units: Option<&HashMap<String, bool>>) -> (Vec<Usable>, u64, u64) {
    let (mut out, mut stale, mut foreign) = (Vec::new(), 0u64, 0u64);
    for s in slots.iter().filter(|s| s.unspent) {
        if let Some(t) = table_units {
            if t.get(&s.keyset) != Some(&true) {
                foreign += s.amount as u64;
                continue;
            }
        }
        let Some(id) = crate::parse::full_id(&s.keyset, keysets.iter().map(|k| k.0.as_str())) else {
            foreign += s.amount as u64;
            continue;
        };
        if s.date != 0 && (s.date as u64) < now + ONLINE_MARGIN {
            stale += s.amount as u64;
            continue;
        }
        let ppk = keysets.iter().find(|k| k.0 == id).map(|k| k.1).unwrap_or(0);
        if ppk > PPK_MOST {
            foreign += s.amount as u64;
            continue;
        }
        out.push(Usable { slot: s.clone(), id, ppk });
    }
    (out, stale, foreign)
}

pub fn fee_of(pieces: &[&Usable]) -> u64 {
    input_fee(pieces.iter().map(|p| p.ppk))
}

/// What a set comes to over `want`, after the swap's fee.
pub fn overpay(have: &[Usable], picked: &[usize], want: u64) -> u64 {
    let set: Vec<&Usable> = picked.iter().map(|&i| &have[i]).collect();
    let sum: u64 = set.iter().map(|u| u.slot.amount as u64).sum();
    sum.saturating_sub(fee_of(&set).saturating_add(want))
}

/// The best set of one date for `want` after the swap's own fee: exact if any, else the smallest
/// overpay, then the fewest pieces. At most `most` pieces.
pub fn pick(have: &[Usable], want: u64, most: usize) -> Option<Vec<usize>> {
    let mut dates: Vec<u32> = have.iter().map(|u| u.slot.date).collect();
    dates.sort();
    dates.dedup();
    let mut best: Option<(u64, usize, Vec<usize>)> = None;
    for d in dates {
        let mut idx: Vec<usize> = (0..have.len()).filter(|&i| have[i].slot.date == d).collect();
        idx.sort_by(|&a, &b| have[b].slot.amount.cmp(&have[a].slot.amount).then(have[a].ppk.cmp(&have[b].ppk)));
        if let Some(found) = search(have, &idx, want, most) {
            let better = match &best {
                None => true,
                Some((o, n, _)) => (found.0, found.1) < (*o, *n),
            };
            if better {
                best = Some(found);
            }
        }
    }
    best.map(|b| b.2)
}

/// Branch and bound over a group sorted largest first. Returns (overpay, count, picks).
fn search(have: &[Usable], idx: &[usize], want: u64, most: usize) -> Option<(u64, usize, Vec<usize>)> {
    let suffix: Vec<u64> = {
        let mut s = vec![0u64; idx.len() + 1];
        for k in (0..idx.len()).rev() {
            s[k] = s[k + 1].saturating_add(have[idx[k]].slot.amount as u64);
        }
        s
    };
    let mut best: Option<(u64, usize, Vec<usize>)> = None;
    let mut chosen: Vec<usize> = Vec::new();
    let mut budget: u32 = 200_000;
    #[allow(clippy::too_many_arguments)]
    fn go(
        k: usize,
        sum: u64,
        ppk: u64,
        have: &[Usable],
        idx: &[usize],
        suffix: &[u64],
        want: u64,
        most: usize,
        chosen: &mut Vec<usize>,
        best: &mut Option<(u64, usize, Vec<usize>)>,
        budget: &mut u32,
    ) {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let fee = ppk.div_ceil(1000);
        if !chosen.is_empty() && sum >= want.saturating_add(fee) {
            let over = sum - fee - want;
            let better = match best {
                None => true,
                Some((o, n, _)) => (over, chosen.len()) < (*o, *n),
            };
            if better {
                *best = Some((over, chosen.len(), chosen.clone()));
            }
            return; // more pieces only overpay more
        }
        if k >= idx.len() || chosen.len() >= most {
            return;
        }
        // cannot reach even with everything left (fees only grow): stop
        if sum.saturating_add(suffix[k]) < want {
            return;
        }
        if let Some((0, n, _)) = best {
            if chosen.len() + 1 > *n {
                return;
            }
        }
        let u = &have[idx[k]];
        chosen.push(idx[k]);
        go(k + 1, sum.saturating_add(u.slot.amount as u64), ppk.saturating_add(u.ppk), have, idx, suffix, want, most, chosen, best, budget);
        chosen.pop();
        // skip every piece of the same amount and fee (the same choice again)
        let mut j = k + 1;
        while j < idx.len() && have[idx[j]].slot.amount == u.slot.amount && have[idx[j]].ppk == u.ppk {
            j += 1;
        }
        go(j, sum, ppk, have, idx, suffix, want, most, chosen, best, budget);
    }
    go(0, 0, 0, have, idx, &suffix, want, most, &mut chosen, &mut best, &mut budget);
    best
}

/// How a payment is made: the leftover rule's step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Shape {
    /// exact pieces: no change
    Exact,
    /// the card makes all the change itself
    CardChange,
    /// the change is written back with LOAD_PROOF: the PIN in that tap
    Leftover,
    /// what is over is worth no more than the fee to spend it again: it stays with the payment, shown
    /// as `kept` in the confirmation (no PIN asked for it)
    Kept,
}

/// What a card may make as its own change in one payment: how many outputs (0: none).
pub fn change_room(openings_owed: usize, mint_proves_and_restores: bool, keys_taught: bool) -> usize {
    if !mint_proves_and_restores || !keys_taught {
        return 0;
    }
    CHANGE_OPENINGS.saturating_sub(openings_owed)
}

/// How the overpay `back` of a payment of `want` with `pieces` pieces is given back: what the card
/// makes itself (its largest parts, as many as `change_most` openings allow, none past 32 pieces or
/// 16 outputs) and the leftover, which only LOAD_PROOF under the PIN writes back.
pub fn split_back(back: u64, want: u64, top: u64, change_most: usize, pieces: usize) -> (u64, u64) {
    let hold = binary(want, top).len();
    let back_cut = binary(back, top);
    // with any change of the card's own, every output counts to 16: ours, the leftover's and the card's
    let room = if pieces > PIECES_MOST || hold + back_cut.len() > OUTPUTS_MOST { 0 } else { OUTPUTS_MOST - hold };
    let n = change_most.min(CHANGE_OPENINGS).min(back_cut.len()).min(room);
    let cc: u64 = back_cut[..n].iter().sum();
    (cc, back - cc)
}

/// The shape a payment of these pieces takes, before anything is asked of the card.
pub fn shape_of(have: &[Usable], picked: &[usize], want: u64, top: u64, change_most: usize) -> Shape {
    let back = overpay(have, picked, want);
    if back == 0 {
        return Shape::Exact;
    }
    match split_back(back, want, top, change_most, picked.len()) {
        (_, 0) => Shape::CardChange,
        _ => Shape::Leftover,
    }
}

/// What `choose` is told of the card and the mint.
#[derive(Debug, Clone, Copy)]
pub struct ChoiceOpts {
    /// the mint's largest amount in the paying keyset
    pub top: u64,
    /// how many outputs the card may make as its own change now (`change_room`, at most
    /// `CARD_CHANGE_MOST`; 0 where it cannot)
    pub change_room: usize,
    /// a leftover may be written back under the PIN: the card has a paid list, is not locked, and the
    /// integrator allows it (`leftover_by_pin`)
    pub leftover_ok: bool,
    /// the card's free places now (a leftover is written in the same tap: no more pieces than these)
    pub room: usize,
    /// the paying keyset's input_fee_ppk: the fee to spend a piece of change again
    pub ppk: u64,
}

/// The pieces a payment is made with, and how what is over goes back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// indexes into `have`
    pub picked: Vec<usize>,
    pub shape: Shape,
    pub sum: u64,
    pub fee: u64,
    /// the card's own change (no PIN)
    pub card_change: u64,
    /// written back under the PIN given at the till
    pub leftover: u64,
    /// worth no more than its fee: stays with the payment, told in the confirmation
    pub kept: u64,
}

/// Why `choose` found nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoChoice {
    /// no set of at most `most` pieces of one date covers the price and its fee
    NoCover,
    /// sets cover it, but each leaves change the card cannot make and that cannot go back under the PIN
    /// here (`leftover`: the least of them)
    NoWay { leftover: u64 },
}

/// Exact, then the card's own change with nothing kept, then anything else with no PIN (something
/// kept), then a leftover under the PIN.
fn rank(shape: Shape, kept: u64) -> u8 {
    match shape {
        Shape::Exact => 0,
        Shape::CardChange if kept == 0 => 1,
        Shape::CardChange | Shape::Kept => 2,
        Shape::Leftover => 3,
    }
}

/// How a set with overpay `over` of `n` pieces gives it back: (shape, the card's own change, the
/// leftover under the PIN, what is kept), or None where it cannot (a leftover that can go back neither
/// as the card's change nor under the PIN). The card makes the largest parts of the overpay itself, as
/// many as its free openings and the 16-output and 32-piece caps allow; what is left is kept with the
/// payment where it is worth no more than the fee to spend it again (no PIN), else written back under
/// the PIN where that is allowed and fits one tap and the card's free places.
pub fn shape_for(over: u64, n: usize, want: u64, o: &ChoiceOpts) -> Option<(Shape, u64, u64, u64)> {
    if over == 0 {
        return Some((Shape::Exact, 0, 0, 0));
    }
    let parts = binary(over, o.top);
    let worth_its_fee = |x: u64| x > (binary(x, o.top).len() as u64).saturating_mul(o.ppk).div_ceil(1000);
    // the card's own change: the largest parts, as many as fit
    // with any change of the card's own, every output counts to 16 (as `split_back` holds it)
    let k = if n <= PIECES_MOST && binary(want, o.top).len() + parts.len() <= OUTPUTS_MOST { o.change_room.min(CHANGE_OPENINGS).min(parts.len()) } else { 0 };
    let cc: u64 = parts[..k].iter().sum();
    let rest = over - cc;
    if rest == 0 {
        return Some((Shape::CardChange, cc, 0, 0));
    }
    if !worth_its_fee(rest) {
        // too small to be worth its fee: stays with the payment, told in the confirmation
        if k == 0 {
            return Some((Shape::Kept, 0, 0, rest));
        }
        if binary(want.saturating_add(rest), o.top).len() + k <= OUTPUTS_MOST {
            return Some((Shape::CardChange, cc, 0, rest));
        }
    }
    let left = binary(rest, o.top).len();
    if o.leftover_ok && left <= crate::change::PIECES_PER_TAP.min(o.room) {
        return Some((Shape::Leftover, cc, rest, 0));
    }
    None
}

/// The leftover rule as a choice of pieces: of every set of at most
/// `most` pieces of one date that covers `want` and its fee, the best by SHAPE first (exact pieces, then
/// the card's own change that fits the free openings and the 16-output and 32-piece caps, then change
/// too small to be worth its fee kept with the payment, then a leftover under the PIN), the least
/// overpay second, the fewest pieces third, the earliest date last. A set is searched past the first
/// that covers, since one more piece can turn change the card cannot make into change it can ({8, 1}
/// for 5 with one opening free: 4 back, one output; {8} alone leaves 3, two outputs).
///
/// Bounded: pieces of the same amount and fee are one choice with a count, and at most `SEARCH_STEPS`
/// sets are looked at in the whole call, shared among the dates (each date an even share of what the
/// dates before it left). Past the bound the best found so far stands: a choice that is worse than the
/// best, never a wrong one (every set it can answer covers the price, its fee and its shape).
pub fn choose(have: &[Usable], want: u64, most: usize, o: &ChoiceOpts) -> Result<Choice, NoChoice> {
    let mut dates: Vec<u32> = have.iter().map(|u| u.slot.date).collect();
    dates.sort();
    dates.dedup();
    let mut best: Option<Found> = None;
    let mut no_way: Option<u64> = None;
    let mut left = SEARCH_STEPS;
    let n_dates = dates.len() as u32;
    for (k, d) in dates.into_iter().enumerate() {
        let mut idx: Vec<usize> = (0..have.len()).filter(|&i| have[i].slot.date == d).collect();
        idx.sort_by(|&a, &b| have[b].slot.amount.cmp(&have[a].slot.amount).then(have[a].ppk.cmp(&have[b].ppk)));
        let mut groups: Vec<Vec<usize>> = Vec::new();
        for i in idx {
            match groups.last_mut() {
                Some(g) if have[g[0]].slot.amount == have[i].slot.amount && have[g[0]].ppk == have[i].ppk => g.push(i),
                _ => groups.push(vec![i]),
            }
        }
        let mut suffix = vec![0u64; groups.len() + 1];
        for g in (0..groups.len()).rev() {
            suffix[g] = suffix[g + 1].saturating_add(groups[g].iter().map(|&i| have[i].slot.amount as u64).sum::<u64>());
        }
        // this date's share of the steps left: the dates after it keep theirs
        let share = left / (n_dates - k as u32);
        let mut s = Search { have, groups: &groups, suffix: &suffix, want, most, o, steps: share, chosen: Vec::new(), best: None, no_way: None };
        s.visit(0, 0, 0);
        left -= share - s.steps;
        if let Some(l) = s.no_way {
            no_way = Some(no_way.map_or(l, |x: u64| x.min(l)));
        }
        if let Some(found) = s.best {
            if best.as_ref().map(|b| (found.0, found.1, found.2) < (b.0, b.1, b.2)).unwrap_or(true) {
                best = Some(found);
            }
        }
    }
    let Some((_, _, _, picked, (shape, card_change, leftover, kept))) = best else {
        return Err(no_way.map(|leftover| NoChoice::NoWay { leftover }).unwrap_or(NoChoice::NoCover));
    };
    let set: Vec<&Usable> = picked.iter().map(|&i| &have[i]).collect();
    let sum = set.iter().map(|u| u.slot.amount as u64).sum();
    let fee = fee_of(&set);
    Ok(Choice { picked, shape, sum, fee, card_change, leftover, kept })
}

/// A set found: (rank, overpay, pieces, the picks, (shape, card change, leftover, kept)).
type Found = (u8, u64, usize, Vec<usize>, (Shape, u64, u64, u64));

struct Search<'a> {
    have: &'a [Usable],
    groups: &'a [Vec<usize>],
    suffix: &'a [u64],
    want: u64,
    most: usize,
    o: &'a ChoiceOpts,
    steps: u32,
    chosen: Vec<usize>,
    best: Option<Found>,
    no_way: Option<u64>,
}

impl Search<'_> {
    /// The set `chosen`, then every set that adds pieces of groups `g..` to it. Each set is visited once.
    fn visit(&mut self, g: usize, sum: u64, ppk: u64) {
        if self.steps == 0 {
            return;
        }
        self.steps -= 1;
        let n = self.chosen.len();
        let fee = ppk.div_ceil(1000);
        if n > 0 && sum >= self.want.saturating_add(fee) {
            let over = sum - fee - self.want;
            match shape_for(over, n, self.want, self.o) {
                Some(shape) => {
                    let key = (rank(shape.0, shape.3), over, n);
                    if self.best.as_ref().map(|b| key < (b.0, b.1, b.2)).unwrap_or(true) {
                        self.best = Some((key.0, over, n, self.chosen.clone(), shape));
                    }
                }
                None => self.no_way = Some(self.no_way.map_or(over, |x| x.min(over))),
            }
            /* With every fee at most one unit a piece (PPK_MOST), a piece added never lowers the overpay: an
             * exact set is never bettered by more pieces, and once the best is exact or the card's own
             * change, a set over by as much or more is never bettered either. */
            if over == 0 {
                return;
            }
            if let Some(b) = &self.best {
                if b.0 <= 1 && over >= b.1 {
                    return;
                }
            }
        }
        if n >= self.most || g >= self.groups.len() || sum.saturating_add(self.suffix[g]) < self.want {
            return;
        }
        for k in g..self.groups.len() {
            let group = &self.groups[k];
            let mut s = sum;
            let mut p = ppk;
            let mut added = 0;
            for &i in group.iter() {
                if n + added >= self.most {
                    break;
                }
                self.chosen.push(i);
                added += 1;
                s = s.saturating_add(self.have[i].slot.amount as u64);
                p = p.saturating_add(self.have[i].ppk);
                self.visit(k + 1, s, p);
                if self.steps == 0 {
                    break;
                }
            }
            for _ in 0..added {
                self.chosen.pop();
            }
            if self.steps == 0 {
                return;
            }
        }
    }
}

/// One output of ours: amount, the plain secret (hex text), r, B_.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OwnOutput {
    pub amount: u64,
    pub secret: String,
    pub r: String,
    #[serde(rename = "B_")]
    pub b_: String,
    /// for an output locked to the card (`card_output`): the nonce and date of the piece it becomes
    #[serde(default)]
    pub nonce: String,
    #[serde(default)]
    pub date: u32,
}

pub fn own_output(amount: u64) -> Result<OwnOutput, String> {
    let secret = hex(&random_bytes::<32>());
    let r = SecretKey::generate();
    let (b, r) = blind_message(secret.as_bytes(), Some(r)).map_err(|e| e.to_string())?;
    Ok(OwnOutput { amount, secret, r: r.to_secret_hex(), b_: b.to_hex(), nonce: String::new(), date: 0 })
}

/// An output whose secret is the card's own for a piece of `amount`, locked to the payment's date
/// keys (`P + t·G`, and `R + u·G` for a dated payment): the card can pay it again, and its refund goes
/// to the holder.
pub fn card_output(amount: u64, keys: &DateKeys) -> Result<OwnOutput, String> {
    let nonce = hex(&random_bytes::<32>());
    let secret = keys.secret(&nonce)?;
    let (b, r) = blind_message(secret.as_bytes(), None).map_err(|e| e.to_string())?;
    Ok(OwnOutput { amount, secret, r: r.to_secret_hex(), b_: b.to_hex(), nonce, date: keys.date })
}

/// The card's own change output: its amount, the mint's key K, and B_ once the card answered.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CardChange {
    pub amount: u64,
    #[serde(rename = "K")]
    pub k: String,
    #[serde(rename = "B_")]
    pub b_: String,
}

/// The swap, set out before the card is asked to sign.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SwapPlan {
    pub keyset: String,
    pub inputs: Vec<SignedInput>,
    pub places: Vec<u8>,
    pub sum: u64,
    pub fee: u64,
    pub want: u64,
    /// what the outputs come to: sum − fee
    pub net: u64,
    /// the payment's date keys, as BEGIN gave them
    #[serde(default)]
    pub keys: DateKeys,
    /// the hold (`want`), in powers of two
    pub hold: Vec<OwnOutput>,
    /// the overpay the card does not make itself: outputs locked to the card in this very swap
    /// (`card_output`), written back with LOAD_PROOF under the PIN
    pub leftover: Vec<OwnOutput>,
    pub change: Vec<CardChange>,
}

impl SwapPlan {
    pub fn outputs(&self, with_change: bool) -> Vec<SignedOutput> {
        let mut v: Vec<SignedOutput> = self.hold.iter().chain(self.leftover.iter()).map(|o| SignedOutput { id: self.keyset.clone(), amount: o.amount, b_: o.b_.clone() }).collect();
        if with_change {
            v.extend(self.change.iter().filter(|c| !c.b_.is_empty()).map(|c| SignedOutput { id: self.keyset.clone(), amount: c.amount, b_: c.b_.clone() }));
        }
        v
    }
    pub fn message(&self) -> String {
        crate::secret::all_message(&self.inputs, &self.outputs(true))
    }
    pub fn shape(&self) -> Shape {
        if self.hold.iter().map(|o| o.amount).sum::<u64>() > self.want {
            Shape::Kept
        } else if !self.leftover.is_empty() {
            Shape::Leftover
        } else if !self.change.is_empty() {
            Shape::CardChange
        } else {
            Shape::Exact
        }
    }
}

/// How a payment's outputs are cut, in powers of two of at most `top` each, largest first: the hold
/// (`want` and what is `kept` with it, the receiver's), the card's own change (the largest parts of
/// what is over, as many as `change_most` openings and the 16-output and 32-piece caps allow) and the
/// leftover (the rest, locked to the card and written back under the PIN). `net`: what the pieces
/// come to after the swap's fee. The same cut every library makes (LEFTOVER-CUT-VECTORS.json).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cut {
    pub hold: Vec<u64>,
    pub change: Vec<u64>,
    pub leftover: Vec<u64>,
}

pub fn cut(net: u64, want: u64, kept: u64, top: u64, change_most: usize, pieces: usize) -> Result<Cut, String> {
    let back = net.checked_sub(want.saturating_add(kept)).ok_or("those pieces do not cover the payment and its fee")?;
    let hold = binary(want + kept, top);
    // the card makes the largest of the change, as many as fit (none past 32 pieces or 16 outputs: 6AA0)
    let (cc, _) = split_back(back, want + kept, top, change_most, pieces);
    let change: Vec<u64> = binary(back, top)
        .into_iter()
        .scan(0u64, |sum, a| {
            *sum += a;
            Some((a, *sum))
        })
        .take_while(|(_, sum)| *sum <= cc)
        .map(|(a, _)| a)
        .collect();
    let leftover = binary(back - change.iter().sum::<u64>(), top);
    if !change.is_empty() && hold.len() + leftover.len() + change.len() > OUTPUTS_MOST {
        return Err("more outputs than a payment with the card's own change may have".into());
    }
    Ok(Cut { hold, change, leftover })
}

/// Set out the swap: `pieces` in the order BEGIN names them, locked to `keys` (BEGIN's answer for
/// their date). `change_most`: how many outputs the card may make for itself (0: none).
pub fn swap_plan(pieces: &[&Usable], keys: &DateKeys, want: u64, kept: u64, keyset: &str, mint_keys: &std::collections::BTreeMap<u64, String>, change_most: usize) -> Result<SwapPlan, String> {
    let sum: u64 = pieces.iter().map(|p| p.slot.amount as u64).sum();
    let fee = fee_of(pieces);
    if sum < want.saturating_add(kept).saturating_add(fee) {
        return Err("those pieces do not cover the payment and its fee".into());
    }
    if pieces.is_empty() || pieces.len() > 128 {
        return Err("a payment names 1 to 128 pieces".into());
    }
    let net = sum - fee;
    let top = mint_keys.keys().copied().max().unwrap_or(0);
    let Cut { hold: hold_amounts, change: change_amounts, leftover: leftover_amounts } = cut(net, want, kept, top, change_most, pieces.len())?;
    let mut inputs = Vec::new();
    for p in pieces {
        if p.slot.date != keys.date {
            return Err("a payment is of one date".into());
        }
        inputs.push(SignedInput { id: p.id.clone(), amount: p.slot.amount as u64, secret: keys.secret(&p.slot.nonce)?, c: p.slot.c.clone() });
    }
    for a in hold_amounts.iter().chain(leftover_amounts.iter()).chain(change_amounts.iter()) {
        if *a == 0 || !mint_keys.contains_key(a) {
            return Err(format!("the mint has no key for {a}"));
        }
    }
    let change = change_amounts.iter().map(|a| CardChange { amount: *a, k: mint_keys[a].clone(), b_: String::new() }).collect();
    Ok(SwapPlan {
        keyset: keyset.to_string(),
        inputs,
        places: pieces.iter().map(|p| p.slot.place).collect(),
        sum,
        fee,
        want,
        net,
        keys: keys.clone(),
        hold: hold_amounts.into_iter().map(own_output).collect::<Result<_, _>>()?,
        leftover: leftover_amounts.into_iter().map(|a| card_output(a, keys)).collect::<Result<_, _>>()?,
        change,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn u(place: u8, amount: u32, date: u32, ppk: u64) -> Usable {
        Usable { slot: Slot { place, unspent: true, keyset: "00aa".into(), amount, nonce: String::new(), c: String::new(), date, bare: true }, id: "00aa".into(), ppk }
    }

    #[test]
    fn picks_exact_then_least_over() {
        let have = vec![u(0, 64, 0, 0), u(1, 32, 0, 0), u(2, 16, 0, 0), u(3, 8, 0, 0), u(4, 4, 0, 0)];
        let p = pick(&have, 40, 8).unwrap();
        let s: u32 = p.iter().map(|&i| have[i].slot.amount).sum();
        assert_eq!(s, 40);
        assert_eq!(shape_of(&have, &p, 40, 1 << 20, 8), Shape::Exact);
        let p = pick(&have, 41, 8).unwrap();
        let s: u32 = p.iter().map(|&i| have[i].slot.amount).sum();
        assert_eq!(s, 44);
        // 3 back: the card's own change where it may make it, else the leftover
        assert_eq!(shape_of(&have, &p, 41, 1 << 20, 8), Shape::CardChange);
        assert_eq!(shape_of(&have, &p, 41, 1 << 20, 0), Shape::Leftover);
        assert_eq!(shape_of(&have, &p, 41, 1 << 20, 1), Shape::Leftover);
        assert!(pick(&have, 200, 8).is_none());
        // with a fee of 1 a piece (1000 ppk): 40 needs pieces worth 40 + their count
        let fee: Vec<Usable> = have.iter().map(|x| Usable { ppk: 1000, ..x.clone() }).collect();
        let p = pick(&fee, 40, 8).unwrap();
        let s: u64 = p.iter().map(|&i| fee[i].slot.amount as u64).sum();
        assert!(s >= 40 + p.len() as u64);
    }

    #[test]
    fn one_date_per_signature() {
        let have = vec![u(0, 32, 0, 0), u(1, 16, 2_000_000_000, 0), u(2, 16, 0, 0)];
        let p = pick(&have, 48, 8).unwrap();
        assert!(p.iter().all(|&i| have[i].slot.date == 0) || p.iter().all(|&i| have[i].slot.date != 0));
        let s: u32 = p.iter().map(|&i| have[i].slot.amount).sum();
        assert_eq!(s, 48);
        assert!(pick(&have, 60, 8).is_none());
    }

    #[test]
    fn change_room_follows_the_mint_the_keys_and_the_openings() {
        assert_eq!(change_room(0, true, true), 8);
        assert_eq!(change_room(5, true, true), 3);
        assert_eq!(change_room(9, true, true), 0);
        assert_eq!(change_room(0, false, true), 0);
        assert_eq!(change_room(0, true, false), 0);
    }
}
