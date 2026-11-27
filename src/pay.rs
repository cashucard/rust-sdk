//! A sale, taken by the card (card software 3.x) or by a phone's ecash, and then paid out (API.md
//! sections 2, 5 and 8).
//!
//! The take happens in the tap: the payer's pieces are swapped at their mint, in one swap, into the
//! receiver's own fresh ecash for the price, and anything over is made in that same swap locked to the
//! payer. The journal is written before the swap is sent and after it is answered, and the receiver's
//! own pieces' DLEQ is checked before a payment is `held` and the payer told PAID. The payout happens
//! after, in `settle`, and only there.
//!
//! A card payment is two taps with a confirmation between them, with no melt. Every secret, proof and
//! step goes to the `Journal` before the next card command or network call.
//!
//! The card's pieces are counted and paid with only once the mint's proof kept with each (GET_DLEQ)
//! holds against the mint's keys and the piece's secret under its date's keys (SPEND_ALL_BEGIN's t):
//! a piece that fails, or has none, is left out, so it never burns good pieces with it in one signature.
//! The mint is also asked whether each piece is unspent (NUT-07) before the card signs.
//!
//! A payment the pieces cannot make exactly follows the leftover rule (`plan`): exact pieces, else the
//! card's own change, else the rest written back under the PIN asked at the till (the caller may
//! decline), else no payment.
//!
//! The holder sets the pace: the card's own "not yet" answers are the only wait, the library adds
//! none, and `Payment.wait_ms` and `work_ms` tell the card's waits apart from its work.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use cashu::dhke::unblind_message;
use cashu::nuts::nut00::BlindSignature;
use cashu::nuts::nut01::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::apdu::Refusal;
use crate::card::{Card, CardFault, CardRead, SignAnswer};
use crate::change::{self, GiveBackDone, GiveBackTap, OwedLot, PIECES_PER_TAP};
use crate::mint::{pubkey, read_sig, Keyset, MintClient, MintError, PlainProof};
use crate::parse::{Dleq, PinState, Slot, Unit};
use crate::payout::{norm, Accepts, Delivered, Delivery, Payout, Split};
use crate::plan::{self, OwnOutput, SwapPlan, Usable};
use crate::secret::{digest, verify_card_signature, DateKeys, SignedOutput};
use crate::traits::{Clock, HttpFetch, Journal, NfcError, NfcTransport, ReqwestFetch, SystemClock};
use crate::util::{hex, random_bytes, unhex};
use zeroize::Zeroizing;

// ---------------------------------------------------------------- what the app sees

/// Where a card payment is. The names go both ways (`stage_name`, `stage_from_name`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Stage {
    /// The reader sheet is open for the first tap: TAP BEHIND PHONE.
    TapToRead,
    /// Tap 1: READING (KEEP HOLDING).
    Reading,
    /// The confirmation between the taps.
    Confirming,
    /// The card's PIN is being asked for.
    Pin,
    /// The reader sheet is open for the second tap.
    TapToPay,
    /// Tap 2: the card signs.
    Signing,
    /// The card makes the holder wait (over its per-tap limit).
    Waiting,
    /// The card makes its own change.
    MakingChange,
    /// Signed, still held; the swap is sent: VERIFYING CARD.
    Verifying,
    /// The card's change is written back.
    WritingChange,
    /// The mint signed the receiver's ecash and its proof held: PAID.
    Paid,
}

const STAGES: [(Stage, &str); 11] = [
    (Stage::TapToRead, "TAP_TO_READ"),
    (Stage::Reading, "READING"),
    (Stage::Confirming, "CONFIRMING"),
    (Stage::Pin, "PIN"),
    (Stage::TapToPay, "TAP_TO_PAY"),
    (Stage::Signing, "SIGNING"),
    (Stage::Waiting, "WAITING"),
    (Stage::MakingChange, "MAKING_CHANGE"),
    (Stage::Verifying, "VERIFYING"),
    (Stage::WritingChange, "WRITING_CHANGE"),
    (Stage::Paid, "PAID"),
];

#[uniffi::export]
pub fn stage_name(stage: Stage) -> String {
    STAGES.iter().find(|s| s.0 == stage).map(|s| s.1).unwrap_or("").to_string()
}

#[uniffi::export]
pub fn stage_from_name(name: String) -> Option<Stage> {
    STAGES.iter().find(|s| s.1.eq_ignore_ascii_case(&name)).map(|s| s.0)
}

/// The screen title for a stage.
#[uniffi::export]
pub fn stage_title(stage: Stage) -> String {
    match stage {
        Stage::TapToRead | Stage::TapToPay => "TAP BEHIND PHONE",
        Stage::Reading | Stage::Signing | Stage::Waiting | Stage::MakingChange => "KEEP HOLDING",
        Stage::Confirming => "PAY WITH THIS CARD",
        Stage::Pin => "CARD PIN",
        Stage::Verifying | Stage::WritingChange => "VERIFYING CARD",
        Stage::Paid => "PAID",
    }
    .to_string()
}

/// What the confirmation shows. Amounts in the card's unit (sats, or cents).
#[derive(Debug, Clone, uniffi::Record)]
pub struct CardOffer {
    pub mint: String,
    pub unit: String,
    /// the price
    pub amount: u64,
    /// the mint's input fee on the card's own pieces, paid by the card
    pub fee: u64,
    /// THE CARD PAYS
    pub total: u64,
    pub balance: u64,
    /// the card holds less than `total`: the PAY button is greyed
    pub short: bool,
    /// the card will want its PIN for this payment
    pub needs_pin: bool,
    /// tries left on a card with an owner; None on a card with no owner (its PIN never blocks, a wrong
    /// try makes the next one wait)
    pub pin_tries: Option<u8>,
    pub card_version: String,
    /// pieces left out because the mint's proof kept with them failed, was missing, or the mint says
    /// they are spent: never counted in `balance`, never paid with
    pub left_out: u64,
    /// the change the card makes itself in this payment (no PIN, written back by any reader)
    pub card_change: u64,
    /// change the card cannot make itself, written back under the card's PIN at the till; when it is
    /// above 0 the PIN is asked for that, and the holder may decline (nothing is taken then)
    pub leftover: u64,
    /// what is over the price and the fee but worth no more than the fee to spend it again: it stays
    /// with the payment (the receiver's), never silently; it is part of `total`, so declining takes
    /// nothing
    pub kept: u64,
}

/// Why the PIN is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PinReason {
    /// the payment is over the card's no-PIN allowance (or the card has none)
    Allowance,
    /// only so that change the card cannot make itself is written back to it (declining takes nothing)
    Leftover,
    /// to finish an earlier payment the card signed under its PIN as it left
    Recover,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PinAsk {
    /// after a wrong PIN on a card with an owner: the tries left
    pub tries_left: Option<u8>,
    /// after a wrong PIN on a card with no owner: the wrong tries in a row (15 for fifteen or more);
    /// the next try waits on the card, so the holder keeps holding it
    pub wrong_in_a_row: Option<u8>,
    pub total: u64,
    pub unit: String,
    /// the PIN is asked only so that the card can take back change it cannot make itself (`leftover`):
    /// declining refuses the payment, with nothing taken
    pub for_leftover: bool,
    pub leftover: u64,
    pub reason: PinReason,
}

/// The app's side of a card payment: stages for its screen, the confirmation and the PIN.
#[uniffi::export(with_foreign)]
pub trait PayListener: Send + Sync {
    fn stage(&self, stage: Stage, line: String);
    /// The confirmation between the taps. Return true to go on (PAY), false to stop.
    fn confirm(&self, offer: CardOffer) -> bool;
    /// The card's PIN, or None to stop. Never store or log it.
    fn pin(&self, ask: PinAsk) -> Option<String>;
    /// The caller's stop, asked before every command to the card: true once the caller wants nothing
    /// more sent (its cancel, or its overall deadline passed). Before SIGN goes out nothing is taken; a
    /// payment whose SIGN went out is kept (`CardGone { signed: true }`) and finished at the card's next
    /// tap. The library adds no wait of its own either way.
    fn stop(&self) -> bool;
}

/// The most change pieces the card is asked to make itself.
pub const CARD_CHANGE_MOST: usize = 8;
/// The most pieces held payments may come to before they are delivered (the engine takes 300).
pub const PIECES_MOST: usize = 250;
/// A memo's most characters (the engine's limit).
pub const MEMO_MOST: usize = 140;
/// A price, or a split of one, is under 2^53: the largest whole number a double holds. A negative
/// amount from a language without unsigned numbers arrives as a number far past it.
pub const PRICE_MOST: u64 = 1 << 53;

/// A sale. `id` names it on this journal and never leaves the device. `sats` and `cents` are both
/// given when a card of either unit may pay; the request is in sats when `sats` is given, else in
/// cents. `invoice` is the wallet's own for the same sale. `splits` go to the engine untouched: a sale
/// that names them names one price only, and they add up to it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, uniffi::Record)]
pub struct Sale {
    pub id: String,
    pub sats: Option<u64>,
    pub cents: Option<u64>,
    pub memo: Option<String>,
    pub invoice: Option<String>,
    pub splits: Option<Vec<Split>>,
}

/// One `CashuCard` over a journal and a payout.
#[derive(uniffi::Record)]
pub struct Config {
    pub journal: Arc<dyn Journal>,
    pub payout: Arc<dyn Payout>,
    /// how mints are reached; the crate's own clearnet client when None (no onion mint then)
    pub http: Option<Arc<dyn HttpFetch>>,
    pub clock: Option<Arc<dyn Clock>>,
    /// the journal's generation kept outside it (round 5, V2): a journal restored from a backup or copied
    /// between devices is refused at `open`. None: not detected
    pub generation_store: Option<Arc<dyn crate::traits::GenerationStore>>,
}

/// What a `CashuCard` allows beyond the defaults (`open_with_options`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct Options {
    /// LEFTOVER.md's last resort: where neither exact pieces nor the card's own change can pay, ask the
    /// holder for the card's PIN so that what is left over is written back in the same tap. Default true;
    /// false refuses such a payment before anything is asked of the card (card-ts `leftoverByPin`).
    pub leftover_by_pin: bool,
    /// take a card whose mint is an .onion (over http): only when `Config.http` can reach one. Default false.
    pub allow_onion: bool,
    /// an extra payment (its sale paid another way, or withdrawn, before the card's signature was had
    /// again) is the holder's: `settle` makes it back into pieces for the card, written at its next tap
    /// with the PIN (LEFTOVER.md). Default true; false leaves it held for `export` by its payment id.
    pub return_extras: bool,
    /// open a journal whose generation is below the one kept outside it (`JournalRolledBack`) all the
    /// same, the kept one set to the journal's: only once the integrator knows why (V2)
    pub accept_rollback: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options { leftover_by_pin: true, allow_onion: false, return_extras: true, accept_rollback: false }
    }
}

/// A payment, as the integrator sees it. `state`: `taking`, `held`, `delivered`, `exported` or `gone`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Payment {
    pub id: String,
    pub sale: String,
    pub state: String,
    /// what it waits for (`under-least`, `received`, an engine's code), why it is gone, or `needs-card`
    pub why: Option<String>,
    /// "card" or "ecash"
    pub by: String,
    pub mint: String,
    pub unit: String,
    /// the price
    pub amount: u64,
    /// the mint's input fee the payer paid on its own pieces
    pub fee: u64,
    pub card_key: Option<String>,
    pub owed_to_card: u64,
    pub given_back: u64,
    /// what the receiver holds over the price: change too small to be worth its fee
    pub kept: u64,
    /// part of `owed_to_card`: change made for the card whose mint proof is missing or did not hold. It
    /// stays owed and is never written until the mint gives a proof that holds (asked again by its B_ at
    /// each `settle`); it is never dropped on the strength of a proof alone
    pub stuck: u64,
    /// part of `stuck`: change whose proof the mint never gave after `CHANGE_PROOF_ASKS` asks; no longer
    /// asked, still owed (for the card's own change, its opening stays owed, one of its eight)
    pub unproved: u64,
    /// the change token sent to a phone (locked to the key it gave), so one not handed over can be shown
    pub change: Option<String>,
    /// the payout's own name for it, once delivered
    pub delivery: Option<String>,
    pub at: u64,
    /// the card's own waits in its paying tap ("not yet" and "keep holding"), in milliseconds
    pub wait_ms: u64,
    /// the card's work in its paying tap, every other answer, in milliseconds
    pub work_ms: u64,
    /// `paid-twice`: the card's signature for this payment was had again after its sale was paid another
    /// way; `late`: after the sale was withdrawn. Either way it is the payer's to have back: `settle`
    /// does not pay it out, and `export` takes it out as a token to give back.
    pub extra: Option<String>,
    /// part of `given_back`: written to the card on its word alone (a 9000 or 6A94 to the write), not yet
    /// shown to be on it by a later tap or by the mint (LEFTOVER.md "What ends an obligation")
    pub unconfirmed: u64,
}

/// The answer to ecash a phone sent: 200 only when the mint has signed the receiver's ecash, its
/// proof held, and the journal holds it; 422 when nothing was taken; 409 when the mint says a piece
/// was spent; 504 when the mint did not answer. `change`: a token for the payer, locked to its key.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Answer {
    pub status: u16,
    pub why: Option<String>,
    pub change: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum PayError {
    #[error("NOT A CARD this reader can pay from")]
    NotACard,
    /// A card of an earlier major version (1.x, 2.x): it needs its card software updated to 3.0 before
    /// it pays. Nothing was sent to it past SELECT.
    #[error("this card's software ({version}) is older than 3.0: it needs an update")]
    OlderCard { version: String },
    #[error("NO CARD READER")]
    NoCardReader,
    /// The caller stopped (`PayListener::stop`, the NFC sheet cancelled). Kind `stopped`.
    #[error("cancelled")]
    Cancelled,
    /// The PIN given is not 4 to 8 digits; nothing was sent to the card. Kind `bad-pin`.
    #[error("a card PIN is 4 to 8 digits; nothing was taken")]
    BadPin,
    /// The holder said no at the confirmation. Nothing was taken. Kind `declined`.
    #[error("the payer did not accept; nothing was taken")]
    Declined,
    /// The card wants its PIN (its allowance) and the PIN was not given. Nothing was taken. Kind `pin-needed`.
    #[error("the card needs its PIN, which was not given; nothing was taken")]
    PinNeeded,
    /// One card flow at a time, one `settle` at a time.
    #[error("busy: one at a time")]
    Busy,
    #[error("this card's software ({version}) is not supported")]
    UnsupportedCard { version: String },
    #[error("this card has not been set up")]
    NotSetUp,
    #[error("CARD BLOCKED")]
    PinBlocked,
    /// A card with no PIN pays nothing until its holder gives it one.
    #[error("this card has no PIN yet, so it pays nothing")]
    NoPin,
    #[error("WRONG PIN: {tries_left} tries left, nothing was taken")]
    WrongPin { tries_left: u8 },
    /// A card with no owner never blocks; each wrong try makes the next one wait longer.
    #[error("WRONG PIN ({wrong_in_a_row} in a row), nothing was taken")]
    WrongPinNoOwner { wrong_in_a_row: u8 },
    #[error("the card's mint is onion-only and this app reaches no onion")]
    NeedsTor { mint: String },
    #[error("NOT PAID: could not reach {mint}, where this money is. Nothing was taken.")]
    MintUnreachable { mint: String, detail: String },
    #[error("the card's mint issues no {unit}")]
    MintLacksUnit { unit: String },
    /// A keyset of the mint in the paying unit asks an input fee above `plan::PPK_MOST` (1000 ppk, one
    /// unit an input): the mint is not taken. Nothing was asked of the card past its read.
    #[error("{mint} asks a fee of {ppk} ppk, over the 1000 this receiver takes")]
    MintFeeTooHigh { mint: String, ppk: u64 },
    #[error("this receiver does not take ecash of {mint}")]
    MintNotAccepted { mint: String },
    #[error("this sale names no price in {unit}")]
    UnitNotPriced { unit: String },
    #[error("this receiver holds as much as it may until it pays out; nothing was taken")]
    OverMost,
    #[error("the payout did not answer, so no card or ecash is taken for this sale")]
    PayoutSilent,
    #[error("the payout cannot place this sale: {why}")]
    PayoutCannotPlace { why: String },
    #[error("NOT ENOUGH ON THE CARD: it holds {balance}, this needs {need}")]
    NotEnough { balance: u64, need: u64 },
    /// `left_out`: pieces whose mint proof failed or was missing, or that the mint says are spent.
    #[error("the card holds no money it can pay with")]
    NoUsablePieces { stale: u64, foreign: u64, left_out: u64 },
    #[error("one payment can use only one date's pieces; at most {most} at once")]
    TwoDates { most: u64 },
    #[error("OVER THE CARD'S DAILY LIMIT")]
    OverDailyLimit,
    #[error("more pieces than one signature covers")]
    TooManyPieces,
    /// The pieces make the price only with change the card cannot make itself, and the holder did not
    /// give the PIN that writing it back needs. Nothing was taken.
    #[error("this payment needs the card's PIN to give back {leftover} in change; nothing was taken")]
    LeftoverDeclined { leftover: u64 },
    /// The pieces make the price only with change the card cannot make itself, and the card cannot take
    /// it back (locked, or it keeps no paid list). Nothing was taken.
    #[error("this card cannot pay that amount exactly or take {leftover} back in change; nothing was taken")]
    NoWayToGiveChange { leftover: u64 },
    /// The card's signature twice failed the card's own check (6F00): nothing was burned.
    #[error("the card could not sign; nothing was taken")]
    CardFaulty,
    /// The pieces the first tap checked are not on the card as they were at the second.
    #[error("the card's pieces changed between the taps; nothing was taken")]
    CardChanged,
    /// The pieces at the second tap would cost the card more in fees than the confirmation showed.
    #[error("the card's mint charges {fee} on these pieces, more than the {shown} shown")]
    FeeMore { fee: u64, shown: u64 },
    #[error("that is another card than the one read first")]
    NotTheSameCard,
    #[error("the card would have to be held longer than a tap lasts")]
    WaitTooLong,
    /// PLEASE TAP AGAIN (`signed` false: nothing signed) or NOT PAID YET (`signed` true: it may have
    /// signed; tap the same card again to finish).
    #[error("the card was taken away")]
    CardGone { signed: bool, payment_id: String },
    /// The card answered SIGN with a refusal or a signature that does not hold, and asked again by the
    /// payment's digest in the same tap it was not had: the card may have burned its pieces, so the
    /// payment is kept as a claim (`payment_id`) and asked again at the card's next tap. Kind `bad-signature`.
    #[error("the card did not give its signature for this payment; it is kept and asked again at the card's next tap")]
    BadSignature { payment_id: String },
    /// The card signed and the mint's own word leaves the payment unpaid for now (`why`
    /// `card-burned-unswappable`, state `lost`: the mint retired the keyset of the outputs the card signed
    /// for, a loss by the protocol while it lasts; or `spent-not-restored`, the state of that name: the
    /// mint says the pieces are spent and gives none of our outputs back). Listed by `losses()`, kept, and
    /// asked of the mint again at `settle` for as long as the journal lives. Never said on the card's word,
    /// nor on a refusal alone.
    #[error("PAYMENT LOST: {why}")]
    PaymentLost { payment_id: String, why: String },
    /// The card's swap is not answered with our signatures yet: its answer was lost, the mint refused it and
    /// still shows the pieces unspent, or the mint's keys could not be had (no answer, a rate limit, keys that
    /// are not their keyset's) after the card signed. NOT PAID YET: `settle` sends the same signed swap again.
    #[error("the payment is not finished yet; it will be finished from the journal")]
    SwapUnfinished { payment_id: String },
    /// The mint no longer lists the keyset this payment was planned at as active, asked just before
    /// BEGIN: nothing was taken. Start again.
    #[error("the mint {mint} changed its keyset; nothing was taken")]
    KeysetChanged { mint: String },
    /// More claims of this sale by this card stand than one tap may read (`CLAIMS_PER_TAP` sets of
    /// places): the sale is refused for this card, nothing taken. Another way of paying it is not.
    #[error("this card has {count} unfinished payments of this sale; nothing was taken")]
    TooManyClaims { count: u32 },
    /// The mint signed the receiver's ecash without a proof that holds: not PAID; told once, as `gone`.
    #[error("the mint's proof did not hold for this payment's ecash")]
    MintProofFailed { payment_id: String },
    /// An earlier payment by this card, signed as the card left, was finished first. Tap again.
    #[error("an earlier payment by this card was finished first; tap the card again")]
    Unfinished { payment_id: String },
    #[error("the card refused ({sw})")]
    CardRefused { sw: String },
    #[error("the journal would not take a write; nothing was asked of the card")]
    Store,
    /// `open` only: the generation store (`GenerationStore`) would not take the journal's new generation, so
    /// nothing is opened and the instance live now keeps the journal. Open again once the store answers. A
    /// store that fails after `open` stops nothing (round 6, M3). Kind `store-unavailable`.
    #[error("the generation store would not take the journal's generation; the journal is not opened")]
    StoreUnavailable,
    /// This sale is paid, closed, or has a payment still being finished; nothing was taken.
    #[error("this sale has been paid already")]
    SameSale { payment_id: String },
    /// This tap finished an earlier payment of this card for this sale (signed as the card left), but the
    /// sale was meanwhile paid another way (`extra` `paid-twice`) or withdrawn (`late`): that payment is held
    /// for the payer and goes back to the card (`payment_id`). Nothing more was taken. Kind `same-sale`.
    #[error("an earlier payment of this card was finished; this sale was already paid, so it goes back to the card")]
    SaleAlreadyPaid { payment_id: String, extra: String },
    /// The journal's generation is below the one kept outside it (`GenerationStore`): it was restored from
    /// a backup or copied from another device. Nothing was read or written. Kind `journal-rolled-back`.
    #[error("this journal was rolled back (generation {journal}, {stored} expected); it is not opened")]
    JournalRolledBack { journal: u64, stored: u64 },
    /// Another instance opened this journal since this one did: one live instance per journal. Nothing was
    /// taken. Kind `journal-in-use`.
    #[error("another instance opened this journal; this one takes nothing more")]
    JournalInUse,
    #[error("{why}")]
    BadSale { why: String },
    #[error("nothing to offer: no invoice, and no mint in reach")]
    NothingToOffer,
    #[error("no payment or sale {id}")]
    NotFound { id: String },
    /// A sale's id named where a payment's is wanted, and the sale has more than one: name the payment.
    #[error("sale {id} has more than one payment; name the payment")]
    Ambiguous { id: String },
    /// Its delivery was sent and has had no final answer: the payout may hold the same ecash.
    #[error("that payment's delivery has not been answered; it cannot be taken out now")]
    DeliveryUnanswered,
    #[error("that payment is {state}, not held")]
    NotHeld { state: String },
    /// A row of an earlier version (a melt, the pool, a 1.x/2.x card payment), asked for by id: it is
    /// left as it was and listed by `older_rows`; finish it with the version that wrote it, or take its
    /// text out by hand. `open` no longer refuses a journal that holds one.
    #[error("this journal holds {what}, which this version does not handle")]
    OldJournal { what: String },
    /// A row of this version that does not read (`RowKind::Damaged`, listed by `older_rows`): left as it
    /// is; its text holds whatever money it held.
    #[error("the journal's row {key} is damaged and is left as it is")]
    DamagedRow { key: String },
    /// The card reads differently at the second tap from when the payment was confirmed, so it would
    /// pay in another way than was shown (how the overpay goes back, what goes back, what is kept, or why
    /// the PIN is asked). Nothing was taken: start again to confirm it.
    #[error("the card would pay differently than was shown ({why}); nothing was taken")]
    PlanChanged { why: String },
    #[error("{detail}")]
    Internal { detail: String },
}

impl PayError {
    /// The shared kind name (the shared caller table, the same strings as card-ts's `CardError.kind`): a
    /// screen tells errors apart by it in either library.
    pub fn kind(&self) -> &'static str {
        use PayError::*;
        match self {
            NotACard => "not-a-card",
            OlderCard { .. } | UnsupportedCard { .. } => "old-card",
            NoCardReader => "no-reader",
            Cancelled => "stopped",
            Declined | LeftoverDeclined { .. } => "declined",
            PinNeeded => "pin-needed",
            BadPin => "bad-pin",
            Busy => "busy",
            NotSetUp => "not-set-up",
            PinBlocked => "blocked",
            NoPin => "pin-first",
            WrongPin { .. } | WrongPinNoOwner { .. } => "wrong-pin",
            NeedsTor { .. } => "onion",
            MintUnreachable { .. } => "mint",
            MintLacksUnit { .. } => "mint-lacks-unit",
            MintFeeTooHigh { .. } => "mint-fee",
            MintNotAccepted { .. } => "mint-not-accepted",
            UnitNotPriced { .. } => "unit-not-priced",
            OverMost => "over-most",
            PayoutSilent => "payout-silent",
            PayoutCannotPlace { .. } => "payout-cannot-place",
            NotEnough { .. } | NoUsablePieces { .. } | TwoDates { .. } => "not-enough",
            OverDailyLimit => "limit",
            TooManyPieces => "too-many",
            NoWayToGiveChange { .. } => "needs-exact",
            CardFaulty | WaitTooLong => "card-fault",
            CardChanged => "card-changed",
            FeeMore { .. } => "fee-changed",
            NotTheSameCard => "other-card",
            CardGone { signed: false, .. } => "gone",
            CardGone { signed: true, .. } => "interrupted",
            BadSignature { .. } | MintProofFailed { .. } => "bad-signature",
            PaymentLost { .. } => "payment-lost",
            SwapUnfinished { .. } => "swap-lost",
            KeysetChanged { .. } => "keyset-changed",
            TooManyClaims { .. } => "too-many-claims",
            Unfinished { .. } => "unfinished",
            CardRefused { sw } => sw_kind(sw),
            Store | OldJournal { .. } | DamagedRow { .. } => "journal",
            StoreUnavailable => "store-unavailable",
            SameSale { .. } | SaleAlreadyPaid { .. } => "same-sale",
            BadSale { .. } => "bad-sale",
            NothingToOffer => "nothing-to-offer",
            NotFound { .. } | NotHeld { .. } => "empty",
            Ambiguous { .. } => "ambiguous",
            DeliveryUnanswered => "delivery-unanswered",
            PlanChanged { .. } => "plan-changed",
            JournalRolledBack { .. } => "journal-rolled-back",
            JournalInUse => "journal-in-use",
            Internal { .. } => "internal",
        }
    }

    /// Whether the card may have signed (burned its pieces) when this happened: tap the same card again.
    pub fn signed(&self) -> bool {
        matches!(self, PayError::CardGone { signed: true, .. } | PayError::BadSignature { .. } | PayError::MintProofFailed { .. } | PayError::PaymentLost { .. } | PayError::SwapUnfinished { .. })
    }
}

/// A card's status word as a kind (card-ts's `cardRefused` table, the applet's words).
fn sw_kind(sw: &str) -> &'static str {
    match sw.to_ascii_lowercase().as_str() {
        "6983" => "blocked",
        "6984" => "no-pin",
        "6982" | "6a9e" | "6a94" => "pin-needed",
        "6a8f" => "limit",
        "6a84" => "full",
        "6986" => "locked",
        "6a8c" => "no-record",
        "6a96" | "6aa0" => "too-many",
        "6a97" => "pin-first",
        "6a98" => "keep-holding",
        "6a99" => "no-rate",
        "6a9a" => "two-units",
        "6a9b" => "unit",
        "6a9f" => "keys-not-taught",
        "6a82" => "old-card",
        "6985" => "begun-again",
        "6f00" => "card-fault",
        w if w.starts_with("63c") => "wrong-pin",
        _ => "refused",
    }
}

/// `PayError::kind` for a binding: the shared kind name of an error.
#[uniffi::export]
pub fn pay_error_kind(e: &PayError) -> String {
    e.kind().into()
}

// ---------------------------------------------------------------- the journal

pub const ROW_PREFIX: &str = "cashucard/card-pay/";
pub const SALE_PREFIX: &str = "cashucard/card-sale/";
pub const DELIVERY_PREFIX: &str = "cashucard/card-delivery/";
/// What earlier versions wrote and this one refuses to pass over.
/// The keys earlier versions wrote, listed by `older_rows` and never read, changed or written here. They are the
/// keys as those versions wrote them (`foxy/`): the 1.x and 2.x line's melts, pool, leftovers and stuck lots, and
/// every row of cashucard 0.5.0 and earlier (its payments, sales, deliveries, tap counts, generation and lease,
/// all under `foxy/card-`), which this version, writing under `cashucard/`, does not take over: such a journal is
/// finished with the version that wrote it (CHANGELOG, "Renamed").
pub const OLD_ROW_PREFIX: &str = "foxy/card-pay/";
const OLD_PREFIXES: [(&str, &str); 10] = [
    ("foxy/card-pool-credit/", "a collect pool's credit"),
    ("foxy/card-pool-melt/", "a collect pool's melt"),
    ("foxy/card-leftover/", "a leftover of a melt"),
    ("foxy/card-stuck/", "a stuck lot of an earlier version"),
    (OLD_ROW_PREFIX, "a card or ecash payment of an earlier version (1.x, 2.x, or cashucard 0.5.0 and before)"),
    ("foxy/card-sale/", "a sale of cashucard 0.5.0 or before"),
    ("foxy/card-delivery/", "a delivery of cashucard 0.5.0 or before"),
    ("foxy/card-tap/", "a card's tap count of cashucard 0.5.0 or before"),
    ("foxy/card-generation", "the journal's generation as cashucard 0.5.0 or before kept it"),
    ("foxy/card-lease", "the journal's lease as cashucard 0.5.0 or before kept it"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Step {
    /// card: the swap is set out, nothing asked of the card yet
    #[default]
    Planned,
    /// card: SIGN was sent; the card may have signed as it left
    SignAsked,
    /// card: signed, the swap not yet answered
    Signed,
    /// ecash: the swap is set out and sent, its answer not had
    Taking,
    Held,
    Delivered,
    Exported,
    Gone,
    /// nothing was taken
    Failed,
    /// card, the claim kept (LEFTOVER.md "After SIGN"): SIGN went out, the card answered a refusal it
    /// gives with nothing burned (`SIGN_NOTHING_BURNED`) and showed every piece of the payment unspent,
    /// or a later tap showed them unspent. The sale may be paid again; the payment's digest, outputs and
    /// blinding values are kept, and its signature is asked again (AGAIN P1 = 1) at every later tap of
    /// the card, for a relay could have forged both answers. Not a payment the integrator sees unless
    /// the signature comes back. Never dropped on the card's word: only the mint ends it (`settle`).
    Released,
    /// card: the card spent the pieces and answered, where its answer is final, that it has no
    /// signature for the payment's digest (6A88), and its last signature is another's: not recovered
    /// for now, never closed. State `unrecovered`, why `signature-not-recovered`; still asked at every
    /// later tap of the card; it never blocks a new payment, but a second payment of its sale from the
    /// same card. Rows an earlier version wrote as `Lost` read as this.
    #[serde(alias = "Lost")]
    Unrecovered,
    /// the mint signed the receiver's ecash but a proof (DLEQ) of it is missing or does not hold: the
    /// signatures are journalled, asked again by B_ at each `settle`, and the payment becomes held once
    /// every proof holds. State `taking`, why `bad-signature`. It can be taken out by hand (`export`).
    Unproved,
    /// card: the card signed, the mint shows the inputs unspent and no longer lists the keyset of the
    /// outputs the card signed for as active: the signed swap can never be made (SIG_ALL binds the
    /// outputs). A loss by the protocol: state `lost`, why `card-burned-unswappable`; the row and its
    /// signed swap are kept for support.
    Burned,
    /// card: the mint said every input is spent, a restore of our outputs gave nothing back, and no
    /// payment of this journal spent them or still signs over them. Under SIG_ALL the card's signature
    /// names our outputs, so this is a mint's fault or lie (or, for a claim let go, the card paid them
    /// elsewhere): never final. State `spent-not-restored`, reported by `losses()`; the mint asked again at
    /// `settle` with a growing wait for as long as the journal lives (`recheck_loss`): our outputs
    /// restored, held; every input unspent again, back to `prior`. Rows an earlier version wrote as
    /// `SpentElsewhere` read as this.
    #[serde(alias = "SpentElsewhere")]
    SpentNotRestored,
    /// an extra payment's own ecash being swapped into pieces locked to the payer's card: the outputs
    /// are journalled (`return_outputs`) before the swap goes; a lost answer is restored by them
    Returning,
    /// an extra payment made back into pieces for the payer's card: owed to it as a lot (`owed`), written
    /// at its next tap with the PIN
    Returned,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeSig {
    pub amount: u64,
    #[serde(rename = "B_")]
    pub b_: String,
    #[serde(rename = "C_")]
    pub c_: String,
    #[serde(rename = "K")]
    pub k: String,
    pub e: String,
    pub s: String,
    pub written: bool,
    /// the mint's signature for it does not read (`read_sig`): put apart, never written, counted in `stuck`
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bad: bool,
    /// the card no longer owes this opening (another reader wrote it, or the card was reset): nothing
    /// left to write
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub let_go: bool,
    /// how many times the mint was asked again (NUT-09) for a proof it left off
    #[serde(default, skip_serializing_if = "is_zero")]
    pub asked: u8,
    /// asked `CHANGE_PROOF_ASKS` times with no proof that holds: no longer asked; the card's opening
    /// stays owed and this change cannot be written by this library (`Payment.unproved`)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub given_up: bool,
    /// written on the card's word (LOAD_CHANGE's 9000 or 6A94) and since shown to be so: its piece read
    /// on the card at a later tap (its proof's r gives our B_), or the mint says it is spent
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub confirmed: bool,
    /// the piece's nonce and place as LOAD_CHANGE answered them (the card's word, checked later)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<u8>,
}

fn is_zero(n: &u8) -> bool {
    *n == 0
}

/// How many `settle`s ask the mint again for the proof of the card's own change it left off.
pub const CHANGE_PROOF_ASKS: u8 = 8;

/// One payment, card or ecash. `v` is 2: rows without it are an earlier version's.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PayRow {
    pub v: u8,
    pub id: String,
    pub sale: String,
    /// "card" or "ecash"
    pub by: String,
    pub mint: String,
    pub unit: String,
    pub price: u64,
    pub fee: u64,
    pub step: Step,
    #[serde(default)]
    pub why: String,
    pub at: u64,
    /// the receiver's own ecash, once the mint has signed and its proof held
    #[serde(default)]
    pub own: Vec<PlainProof>,
    /// ecash: what stays with the payment over the price
    #[serde(default)]
    pub kept: u64,
    /// the delivery it went in, and the payout's name for it
    #[serde(default)]
    pub delivery: Option<String>,
    #[serde(default)]
    pub reference: Option<String>,
    /// the keyset the receiver's outputs are at
    #[serde(default)]
    pub keyset: String,
    // card
    #[serde(default)]
    pub card_key: String,
    #[serde(default)]
    pub plan: Option<SwapPlan>,
    #[serde(default)]
    pub shown_total: u64,
    #[serde(default)]
    pub digest: String,
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub change_sigs: Vec<ChangeSig>,
    #[serde(default)]
    pub owed: Vec<OwedLot>,
    #[serde(default)]
    pub refund_key: String,
    #[serde(default)]
    pub format: u8,
    // ecash
    #[serde(default)]
    pub inputs: Vec<PlainProof>,
    #[serde(default)]
    pub own_outputs: Vec<OwnOutput>,
    #[serde(default)]
    pub change_outputs: Vec<OwnOutput>,
    #[serde(default)]
    pub change_to: String,
    #[serde(default)]
    pub change: Option<String>,
    /// the PIN was given in the paying tap (a lost signature is asked for again with it)
    #[serde(default)]
    pub pin_used: bool,
    #[serde(default)]
    pub wait_ms: u64,
    #[serde(default)]
    pub work_ms: u64,
    /// the swap's signatures as the mint answered them, journalled at once (an `Unproved` row's proofs
    /// are asked again from these outputs)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sigs: Vec<Value>,
    /// a claim (`claim`): the card's taps that answered, where the answer is final, that it has no
    /// signature for the digest (6A88, and its last signature another's)
    #[serde(default, skip_serializing_if = "is_zero")]
    pub claim_misses: u8,
    /// a claim: when it was last asked of the card (seconds), so that the longest unasked go first
    #[serde(default, skip_serializing_if = "is_zero64")]
    pub claim_asked: u64,
    /// `paid-twice` or `late` (`mark_extra`): a claim's signature had after its sale was paid another
    /// way or withdrawn; held for the payer, never paid out by `settle`
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub extra: String,
    /// a claim: how many times it was asked of the card with no signature had (aging)
    #[serde(default, skip_serializing_if = "is_zero32")]
    pub claim_asks: u32,
    /// a claim: the card's tap count (`card_taps`) from which a paying tap asks it again
    #[serde(default, skip_serializing_if = "is_zero64")]
    pub claim_next: u64,
    /// the card's signature for it was had again at a later tap (a recovered claim)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recovered: bool,
    /// card: the card keeps a paid list and is not locked, so pieces made for it can be written back
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub takes_pieces: bool,
    /// a signed swap the mint refused or did not answer: how many times it was sent, and not before when
    /// `settle` sends it again (seconds)
    #[serde(default, skip_serializing_if = "is_zero")]
    pub swap_tries: u8,
    #[serde(default, skip_serializing_if = "is_zero64")]
    pub swap_retry_at: u64,
    /// an extra payment being made back for the card (`Returning`): the outputs, locked to the card's
    /// date keys, and the swap's input fee
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub return_outputs: Vec<OwnOutput>,
    #[serde(default, skip_serializing_if = "is_zero64")]
    pub return_fee: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub return_keyset: String,
    /// `SpentNotRestored`: the step it was in, to go back to when the mint shows the inputs unspent again
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior: Option<Step>,
    /// a reported loss (`SpentNotRestored`, `Burned`): how many times the mint was asked again, and when last
    #[serde(default, skip_serializing_if = "is_zero32")]
    pub recheck_tries: u32,
    #[serde(default, skip_serializing_if = "is_zero64")]
    pub recheck_last: u64,
    /// a signed swap sent again (`swap_tries`): when it was last sent (seconds)
    #[serde(default, skip_serializing_if = "is_zero64")]
    pub swap_last: u64,
    /// an extra's return refused for good with its inputs unspent: how many times, and when last
    #[serde(default, skip_serializing_if = "is_zero")]
    pub return_tries: u8,
    #[serde(default, skip_serializing_if = "is_zero64")]
    pub return_last: u64,
    /// a phone's swap with no definite answer: how many times in a row the mint showed its inputs the same
    /// way (all unspent, or all spent) with nothing restored, and when first (`ecash::PHONE_CHECKS`)
    #[serde(default, skip_serializing_if = "is_zero")]
    pub checks: u8,
    #[serde(default, skip_serializing_if = "is_zero64")]
    pub check_first: u64,
    /// what those checks found: `unspent` or `spent` (another kind begins the count again)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub check_kind: String,
    /// a phone's swap: the sets of outputs made before a re-plan at another keyset, asked back too
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub earlier: Vec<EarlierOutputs>,
    /// a card's signed swap posted again under another keyset (the outputs' keyset retired between SIGN and
    /// the swap; NUT-11's SIG_ALL message names no keyset): the keysets posted under before, oldest first.
    /// `keyset` is the one posted under now; the opening the card made its change in is `plan.keyset`
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rekeyed: Vec<String>,
}

/// The most times one card swap is posted again under another keyset in one call (a tap, a settle's ask):
/// a later settle asks again when its loss is due (`PayRow::rekeyed` keeps every keyset posted under).
pub const REKEY_MOST: usize = 3;

thread_local! {
    /// reposts under another keyset in the call running on this thread
    static REKEYS_NOW: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Counts this thread's reposts for one outermost call, and lets the count go when it ends.
struct RekeyCall(bool);
impl RekeyCall {
    fn enter() -> RekeyCall {
        RekeyCall(REKEYS_NOW.with(|n| n.get()) == 0)
    }
}
impl Drop for RekeyCall {
    fn drop(&mut self) {
        if self.0 {
            REKEYS_NOW.with(|n| n.set(0));
        }
    }
}

/// A set of a phone's swap's outputs made before it was made again at another keyset (`PayRow::earlier`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EarlierOutputs {
    pub keyset: String,
    pub own: Vec<OwnOutput>,
    #[serde(default)]
    pub change: Vec<OwnOutput>,
}

fn is_zero32(n: &u32) -> bool {
    *n == 0
}

fn is_zero64(n: &u64) -> bool {
    *n == 0
}

impl PayRow {
    pub fn owed_to_card(&self) -> u64 {
        // the card's own change whose proof is still to be had is owed all the same (`Payment.stuck`)
        self.change_sigs.iter().filter(|c| !c.written && !c.let_go).map(|c| c.amount).sum::<u64>() + self.owed.iter().map(|l| l.owed()).sum::<u64>()
    }
    pub fn given_back(&self) -> u64 {
        self.change_sigs.iter().filter(|c| c.written).map(|c| c.amount).sum::<u64>() + self.owed.iter().map(|l| l.written()).sum::<u64>()
    }
    /// what went onto the card on its word alone and is not yet shown to be there (`Payment.unconfirmed`)
    pub fn unconfirmed(&self) -> u64 {
        self.change_sigs.iter().filter(|c| (c.written || c.let_go) && !c.confirmed).map(|c| c.amount).sum::<u64>() + self.owed.iter().map(|l| l.unconfirmed()).sum::<u64>()
    }
    /// the card's own change written on its word and not yet shown to be there
    pub(crate) fn change_unconfirmed(&self) -> bool {
        self.change_sigs.iter().any(|c| (c.written || c.let_go) && !c.confirmed)
    }
    pub fn own_value(&self) -> u64 {
        self.own.iter().map(|p| p.amount).sum()
    }
    pub fn state(&self) -> &'static str {
        match self.step {
            Step::Planned | Step::SignAsked | Step::Signed | Step::Taking | Step::Unproved => "taking",
            Step::Held => "held",
            Step::Delivered => "delivered",
            Step::Exported => "exported",
            Step::Gone => "gone",
            Step::Unrecovered => "unrecovered",
            Step::Burned => "lost",
            Step::SpentNotRestored => "spent-not-restored",
            Step::Returning => "returning",
            Step::Returned => "returned",
            Step::Failed | Step::Released => "failed",
        }
    }
    /// A payment the integrator sees: anything but a take that never happened, or one let go with its
    /// claim kept (`Released`).
    pub fn counts(&self) -> bool {
        !matches!(self.step, Step::Failed | Step::Planned | Step::Released)
    }
    /// Holds its sale: a new payment of the sale is refused while it stands. An `Unrecovered` payment
    /// does not (but for its own card: `run`).
    pub fn blocks(&self) -> bool {
        self.counts() && !matches!(self.step, Step::Unrecovered | Step::Burned | Step::SpentNotRestored | Step::Returning | Step::Returned)
    }
    /// The money of this journal from a completed swap: its pieces were spent by it (`spent_by_another`).
    pub fn completed(&self) -> bool {
        matches!(self.step, Step::Held | Step::Delivered | Step::Exported | Step::Gone | Step::Unproved | Step::Returning | Step::Returned)
    }
    /// A claim: SIGN went out, and the card's signature is still to be had (asked at its later taps).
    pub fn claim(&self) -> bool {
        matches!(self.step, Step::SignAsked | Step::Released | Step::Unrecovered)
    }
    /// Asked of its card at its taps: a claim, or a reported loss that came from one (no signature had).
    pub fn asks_card(&self) -> bool {
        self.claim() || (self.step == Step::SpentNotRestored && self.signature.is_empty() && self.plan.is_some())
    }
    /// A loss the mint's word left reported, asked again at `settle` (`recheck_loss`).
    pub fn reported_loss(&self) -> bool {
        matches!(self.step, Step::Burned | Step::SpentNotRestored)
    }
}

/// A sale as the journal keeps it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SaleRow {
    pub v: u8,
    pub sale: Sale,
    /// the sale's request id (one, the same in every offer of it)
    pub requests: Vec<String>,
    /// the request's unit, and the mints that answered when the sale was opened
    pub unit: String,
    pub mints: Vec<String>,
    /// the payout answered when the sale was opened: cards and ecash may pay it
    pub takes: bool,
    /// "paid" (by the wallet's own Lightning) or "withdrawn"
    pub closed: Option<String>,
    pub at: u64,
    /// when `CashuCard::archive` took its payments out (round 6, H2): it takes nothing more, as a closed sale
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived: Option<u64>,
}

/// A delivery as the journal keeps it: written before it is first sent, and sent the same every time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryRow {
    pub v: u8,
    pub delivery: Delivery,
    pub payments: Vec<String>,
    /// "sending" (sent, or about to be, no final answer), "delivered", "refused" (a definite no: held), "gone"
    pub state: String,
    pub why: String,
    pub reference: Option<String>,
    pub retry_at: u64,
    /// when it was last sent, and the wait asked then (at most `DELIVERY_WAIT_MOST`): due again past that
    /// wait, or at once when the clock reads earlier than the last send (it went back)
    #[serde(default, skip_serializing_if = "is_zero64")]
    pub sent_at: u64,
    #[serde(default, skip_serializing_if = "is_zero64")]
    pub wait: u64,
}

/// The longest an engine's `retry_after` is waited, as the clock reads now (round 5, V4).
pub const DELIVERY_WAIT_MOST: u64 = 3600;

/// A delivery's resend is due: the same clock-proof rule as a swap's (`due`): past the wait from the
/// last send, or at once when the clock reads earlier than that send. A row an earlier version wrote
/// (only `retry_at`): due once passed, or when more than the cap ahead.
fn delivery_due(d: &DeliveryRow, now: u64) -> bool {
    if d.sent_at == 0 {
        return d.retry_at <= now || d.retry_at > now.saturating_add(DELIVERY_WAIT_MOST);
    }
    now < d.sent_at || now >= d.sent_at.saturating_add(d.wait.min(DELIVERY_WAIT_MOST))
}

/// Every journal write goes through this, so a read-change-write never loses another's change.
static ROWS: Mutex<()> = Mutex::new(());

fn put<T: Serialize>(j: &dyn Journal, key: String, v: &T) -> Result<(), PayError> {
    let s = serde_json::to_string(v).map_err(|e| PayError::Internal { detail: e.to_string() })?;
    if j.put(key, s) {
        Ok(())
    } else {
        Err(PayError::Store)
    }
}

pub(crate) fn put_row(j: &dyn Journal, row: &PayRow) -> Result<(), PayError> {
    let _g = ROWS.lock().unwrap_or_else(|e| e.into_inner());
    put(j, format!("{ROW_PREFIX}{}", row.id), row)
}

/// A row of this version (`v` 2); a row of an earlier version is never read, changed or written here.
pub(crate) fn get_row(j: &dyn Journal, id: &str) -> Option<PayRow> {
    j.get(format!("{ROW_PREFIX}{id}")).and_then(|s| serde_json::from_str::<PayRow>(&s).ok()).filter(|r| r.v == 2)
}

/// Read a row, change it, write it, with nobody else's write in between.
pub(crate) fn update(j: &dyn Journal, id: &str, f: impl FnOnce(&mut PayRow)) -> Option<PayRow> {
    let _g = ROWS.lock().unwrap_or_else(|e| e.into_inner());
    let mut row = get_row(j, id)?;
    f(&mut row);
    put(j, format!("{ROW_PREFIX}{id}"), &row).ok()?;
    Some(row)
}

pub(crate) fn rows(j: &dyn Journal) -> Vec<PayRow> {
    // inside a settle on this thread: the quiet rows as read once at its start, the open ones read now
    let viewed = SETTLE_VIEW.with(|v| {
        v.borrow().as_ref().filter(|view| view.journal == j as *const dyn Journal as *const () as usize).map(|view| {
            let mut out = view.quiet.clone();
            out.extend(view.open.iter().filter_map(|id| get_row(j, id)));
            out
        })
    });
    if let Some(v) = viewed {
        return v;
    }
    all_rows(j)
}

fn all_rows(j: &dyn Journal) -> Vec<PayRow> {
    j.keys(ROW_PREFIX.into()).into_iter().filter_map(|k| j.get(k)).filter_map(|s| serde_json::from_str::<PayRow>(&s).ok()).filter(|r| r.v == 2).collect()
}

/// A settle's view of the journal (V7): the rows it reads once (quiet: nothing left for settle to do) and
/// the ids of the rest, read fresh at every pass. A settle no longer reads every row many times.
struct SettleView {
    journal: usize,
    quiet: Vec<PayRow>,
    open: Vec<String>,
}

thread_local! {
    static SETTLE_VIEW: std::cell::RefCell<Option<SettleView>> = const { std::cell::RefCell::new(None) };
}

/// A row settle has nothing left to do with: final, nothing owed, nothing on the card's word alone.
fn quiet(r: &PayRow) -> bool {
    matches!(r.step, Step::Delivered | Step::Exported | Step::Gone | Step::Failed)
        && r.owed_to_card() == 0
        && r.unconfirmed() == 0
        && r.change_sigs.iter().all(|c| c.written || c.let_go || c.given_up)
        && r.owed.iter().all(|l| !l.waiting())
}

/// The settle view on this thread for as long as the guard lives.
struct ViewGuard;
impl ViewGuard {
    fn take(j: &dyn Journal) -> ViewGuard {
        let all = all_rows(j);
        let (quiet, open): (Vec<PayRow>, Vec<PayRow>) = all.into_iter().partition(quiet);
        // the journal's address: only compared, never dereferenced
        let view = SettleView { journal: j as *const dyn Journal as *const () as usize, quiet, open: open.into_iter().map(|r| r.id).collect() };
        SETTLE_VIEW.with(|v| *v.borrow_mut() = Some(view));
        ViewGuard
    }
}
impl Drop for ViewGuard {
    fn drop(&mut self) {
        SETTLE_VIEW.with(|v| *v.borrow_mut() = None);
    }
}

/// The rows of one sale.
pub(crate) fn rows_of_sale(j: &dyn Journal, sale: &str) -> Vec<PayRow> {
    rows(j).into_iter().filter(|r| r.sale == sale).collect()
}

/// What a row this version does not read is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RowKind {
    /// written by an earlier version: finish it with that version, or take its text out by hand
    Older,
    /// says it is of this version (`v` 2) but does not read as one: damaged (a partial write, a store
    /// fault, an edit by hand). Its money is not lost: its text holds it; look into it by hand
    Damaged,
}

/// A row an earlier version wrote, or a damaged one, left as it was (`CashuCard::older_rows`).
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct OlderRow {
    /// its key in the journal
    pub key: String,
    /// what it is, in words
    pub what: String,
    pub kind: RowKind,
    /// its text as the journal holds it. It may hold bearer ecash: keep it as safe as the journal, and
    /// never log it (this type's `Debug` leaves it out)
    pub text: String,
}

impl std::fmt::Debug for OlderRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OlderRow").field("key", &self.key).field("what", &self.what).field("kind", &self.kind).field("text", &format_args!("<{} bytes, not shown>", self.text.len())).finish()
    }
}

/// The rows this version does not read: a melt's, the pool's, card payments of 1.x and 2.x (`Older`),
/// and rows of this version that do not read (`Damaged`). None is read, changed or written here.
pub(crate) fn older_rows(j: &dyn Journal) -> Vec<OlderRow> {
    let mut out = Vec::new();
    for (prefix, what) in OLD_PREFIXES {
        for k in j.keys(prefix.into()) {
            let text = j.get(k.clone()).unwrap_or_default();
            out.push(OlderRow { key: k, what: what.into(), kind: RowKind::Older, text });
        }
    }
    let says_current = |text: &str| serde_json::from_str::<Value>(text).ok().map(|v| v["v"] == 2).unwrap_or(false);
    for k in j.keys(ROW_PREFIX.into()) {
        let text = j.get(k.clone()).unwrap_or_default();
        if !serde_json::from_str::<PayRow>(&text).map(|r| r.v == 2).unwrap_or(false) {
            if says_current(&text) {
                out.push(OlderRow { key: k, what: "a card or ecash payment of this version that does not read".into(), kind: RowKind::Damaged, text });
            } else {
                out.push(OlderRow { key: k, what: "a card payment of an earlier version (a melt, or the pool)".into(), kind: RowKind::Older, text });
            }
        }
    }
    for (prefix, what) in [(SALE_PREFIX, "a sale of this version that does not read"), (DELIVERY_PREFIX, "a delivery of this version that does not read")] {
        for k in j.keys(prefix.into()) {
            let text = j.get(k.clone()).unwrap_or_default();
            let reads = if prefix == SALE_PREFIX { serde_json::from_str::<SaleRow>(&text).is_ok() } else { serde_json::from_str::<DeliveryRow>(&text).is_ok() };
            if !reads {
                out.push(OlderRow { key: k, what: what.into(), kind: RowKind::Damaged, text });
            }
        }
    }
    out
}

pub(crate) fn sale_row(j: &dyn Journal, id: &str) -> Option<SaleRow> {
    j.get(format!("{SALE_PREFIX}{id}")).and_then(|s| serde_json::from_str(&s).ok())
}

/// A new sale's row, written only where no row of that id is: the check and the write under one lock.
fn put_sale_new(j: &dyn Journal, s: &SaleRow) -> Result<(), PayError> {
    let _g = ROWS.lock().unwrap_or_else(|e| e.into_inner());
    if j.get(format!("{SALE_PREFIX}{}", s.sale.id)).is_some() {
        return Err(PayError::SameSale { payment_id: String::new() });
    }
    put(j, format!("{SALE_PREFIX}{}", s.sale.id), s)
}

/// A sale closed (`OpenSale::close`), read and written under the journal's lock; the first close wins.
fn close_sale(j: &dyn Journal, sale: &str, paid: bool) -> Result<(), PayError> {
    let _g = ROWS.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut s) = sale_row(j, sale) else { return Ok(()) };
    if s.closed.is_some() {
        return Ok(());
    }
    s.closed = Some(if paid { "paid".into() } else { "withdrawn".into() });
    put(j, format!("{SALE_PREFIX}{sale}"), &s)
}

/// A phone's payment written held (round 6, L3): its sale read again under the journal's lock, so a
/// `close()` either landed before (the payment is the payer's, held as an extra: `paid-twice` for a sale
/// closed paid, `late` for one withdrawn) or lands after (and its answer lists the payment). An extra the
/// stored row was already marked with (by `close()` while the swap went) is kept.
pub(crate) fn put_row_held(j: &dyn Journal, row: &mut PayRow) -> Result<(), PayError> {
    let _g = ROWS.lock().unwrap_or_else(|e| e.into_inner());
    if row.extra.is_empty() {
        if let Some(stored) = get_row(j, &row.id).filter(|w| !w.extra.is_empty()) {
            row.extra = stored.extra;
        } else if let Some(c) = sale_row(j, &row.sale).and_then(|s| s.closed) {
            row.extra = if c == "paid" { EXTRA_PAID_TWICE } else { EXTRA_LATE }.into();
        }
    }
    put(j, format!("{ROW_PREFIX}{}", row.id), row)
}

/// A sale marked archived (`CashuCard::archive`), read and written under the journal's lock.
fn mark_archived(j: &dyn Journal, sale: &str, now: u64) -> Result<(), PayError> {
    let _g = ROWS.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut s) = sale_row(j, sale) else { return Ok(()) };
    if s.archived.is_some() {
        return Ok(());
    }
    s.archived = Some(now);
    put(j, format!("{SALE_PREFIX}{sale}"), &s)
}

fn put_sale(j: &dyn Journal, s: &SaleRow) -> Result<(), PayError> {
    let _g = ROWS.lock().unwrap_or_else(|e| e.into_inner());
    put(j, format!("{SALE_PREFIX}{}", s.sale.id), s)
}

fn deliveries(j: &dyn Journal) -> Vec<DeliveryRow> {
    j.keys(DELIVERY_PREFIX.into()).into_iter().filter_map(|k| j.get(k)).filter_map(|s| serde_json::from_str(&s).ok()).collect()
}

fn put_delivery(j: &dyn Journal, d: &DeliveryRow) -> Result<(), PayError> {
    let _g = ROWS.lock().unwrap_or_else(|e| e.into_inner());
    put(j, format!("{DELIVERY_PREFIX}{}", d.delivery.id), d)
}

pub fn payment_of(r: &PayRow) -> Payment {
    Payment {
        id: r.id.clone(),
        sale: r.sale.clone(),
        state: r.state().into(),
        why: match r.step {
            Step::SignAsked => Some("needs-card".into()),
            Step::Unrecovered => Some("signature-not-recovered".into()),
            Step::Burned => Some(WHY_BURNED.into()),
            Step::SpentNotRestored => Some(WHY_SPENT_NOT_RESTORED.into()),
            _ => (!r.why.is_empty()).then(|| r.why.clone()),
        },
        by: r.by.clone(),
        mint: r.mint.clone(),
        unit: r.unit.clone(),
        amount: r.price,
        fee: r.fee,
        card_key: (!r.card_key.is_empty()).then(|| r.card_key.clone()),
        owed_to_card: r.owed_to_card(),
        given_back: r.given_back(),
        kept: r.kept,
        stuck: r.owed.iter().map(|l| l.stuck()).sum::<u64>() + r.change_sigs.iter().filter(|c| c.bad && !c.written && !c.let_go).map(|c| c.amount).sum::<u64>(),
        unproved: r.owed.iter().map(|l| l.given_up()).sum::<u64>() + r.change_sigs.iter().filter(|c| c.bad && c.given_up && !c.written && !c.let_go).map(|c| c.amount).sum::<u64>(),
        change: r.change.clone(),
        delivery: r.reference.clone(),
        at: r.at,
        wait_ms: r.wait_ms,
        work_ms: r.work_ms,
        extra: (!r.extra.is_empty()).then(|| r.extra.clone()),
        unconfirmed: r.unconfirmed(),
    }
}

/// `Payment.why` of a `lost` payment: the card signed for outputs at a keyset the mint retired.
pub const WHY_BURNED: &str = "card-burned-unswappable";
/// `Payment.why` of a `gone` extra whose own ecash the mint shows spent by nothing of this journal (ecash
/// no card signature binds).
pub const WHY_SPENT_ELSEWHERE: &str = "spent-elsewhere";
/// `Payment.why` (and state) of a payment the card signed whose inputs the mint said are spent with
/// nothing of ours restored: reported, asked again (`Step::SpentNotRestored`).
pub const WHY_SPENT_NOT_RESTORED: &str = "spent-not-restored";
/// `Payment.why` of a closed claim whose pieces another completed payment of this journal spent.
pub const WHY_SPENT_BY_ANOTHER: &str = "spent-by-another";

/// A random id: 16 bytes, hex.
pub(crate) fn new_id() -> String {
    hex(&random_bytes::<16>())
}

/// A delivery's id: `fx-` and 26 base32 letters, random (130 bits).
fn delivery_id() -> String {
    const A: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let b = random_bytes::<17>();
    let (mut acc, mut bits, mut out) = (0u32, 0u32, String::from("fx-"));
    for x in b {
        acc = (acc << 8) | x as u32;
        bits += 8;
        while bits >= 5 && out.len() < 29 {
            bits -= 5;
            out.push(A[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    out
}

// ---------------------------------------------------------------- open

pub(crate) struct Inner {
    pub journal: Arc<dyn Journal>,
    pub payout: Arc<dyn Payout>,
    pub fetch: Arc<dyn HttpFetch>,
    pub clock: Arc<dyn Clock>,
    /// the app gave its own HTTP client: onion mints are its to reach
    pub own_http: bool,
    pub options: Options,
    settling: AtomicBool,
    /// sales with a take running, and whether it is a card's
    taking: Mutex<HashMap<String, bool>>,
    /// V2: the journal as written here, its generation raised at every write while a store keeps it
    stamped: Arc<Stamped>,
    /// V3: this instance's name in the journal's lease
    instance: String,
    /// the mints' keys already held to their keysets, for this instance's life (`MintClient::keysets_for`)
    keys: crate::mint::KeyCache,
}

/// The journal as one `CashuCard` writes it (round 6, L1). With a `GenerationStore`, every write and every
/// removal (of anything but the generation and the lease) raises the journal's generation by one, the
/// journal first and then the store: a backup taken before any change (a close, a give-back, a delivery,
/// an offer's request) and restored after it reads lower than the store, and `open` refuses it. A store
/// whose `set` fails stops nothing (round 6, M3): the next write sets it again to the journal's number.
/// Without a store the generation is raised at `open`, at every new payment and at every settle only.
pub(crate) struct Stamped {
    inner: Arc<dyn Journal>,
    store: Option<Arc<dyn crate::traits::GenerationStore>>,
    lock: Mutex<()>,
}

impl Stamped {
    /// The generation one higher: false when the journal would not take it. The store is told after; its
    /// failure is answered as the second value, never as the first.
    fn raise(&self) -> (bool, bool) {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let next = generation_of(self.inner.as_ref()).saturating_add(1);
        if !self.inner.put(GENERATION_KEY.into(), next.to_string()) {
            return (false, false);
        }
        let stored = self.store.as_ref().map(|st| st.set(next)).unwrap_or(true);
        (true, stored)
    }
    fn stamps(&self, key: &str) -> bool {
        self.store.is_some() && key != GENERATION_KEY && key != LEASE_KEY
    }
}

impl Journal for Stamped {
    fn put(&self, key: String, value: String) -> bool {
        let stamp = self.stamps(&key);
        let ok = self.inner.put(key, value);
        if ok && stamp {
            let _ = self.raise();
        }
        ok
    }
    fn get(&self, key: String) -> Option<String> {
        self.inner.get(key)
    }
    fn remove(&self, key: String) {
        let stamp = self.stamps(&key);
        self.inner.remove(key);
        if stamp {
            let _ = self.raise();
        }
    }
    fn keys(&self, prefix: String) -> Vec<String> {
        self.inner.keys(prefix)
    }
}

/// The money calls of one journal.
#[derive(uniffi::Object)]
pub struct CashuCard {
    inner: Arc<Inner>,
}

/// One `CashuCard` over a journal and a payout, with the default `Options` (a leftover may be asked for
/// under the PIN; no .onion mint).
///
/// A journal that holds rows an earlier version wrote (a melt, the pool, a 1.x/2.x card payment) is
/// opened: those rows are left untouched, never read or written here, and listed by `older_rows`.
/// Before upgrading, drain them with the version that wrote them (settle until nothing is owed or
/// held), or take their text out by hand from `older_rows` and keep it.
#[uniffi::export]
pub fn open(config: Config) -> Result<Arc<CashuCard>, PayError> {
    open_with_options(config, Options::default())
}

/// `open`, with `Options`.
#[uniffi::export]
pub fn open_with_options(config: Config, options: Options) -> Result<Arc<CashuCard>, PayError> {
    let own_http = config.http.is_some();
    let stamped = Arc::new(Stamped { inner: config.journal.clone(), store: config.generation_store.clone(), lock: Mutex::new(()) });
    let j = config.journal.as_ref();
    // V2: the generation, the journal's against the one kept outside it
    let journal_gen = generation_of(j);
    if let Some(store) = &config.generation_store {
        if let Some(stored) = store.get() {
            if journal_gen < stored && !options.accept_rollback {
                return Err(PayError::JournalRolledBack { journal: journal_gen, stored });
            }
            // accepted: the kept number carries on (not the journal's), so a backup between the two is still told
            if journal_gen < stored && !j.put(GENERATION_KEY.into(), stored.to_string()) {
                return Err(PayError::Store);
            }
        }
    }
    // the generation raised, the journal and then the store, BEFORE the lease (round 6, M3): an open the
    // journal or the store refuses takes nothing from the instance that is live now
    match stamped.raise() {
        (true, true) => {}
        (true, false) => return Err(PayError::StoreUnavailable),
        _ => return Err(PayError::Store),
    }
    // V3: this instance takes the journal's lease; any instance opened before it takes nothing more
    let instance = new_id();
    if !j.put(LEASE_KEY.into(), instance.clone()) {
        return Err(PayError::Store);
    }
    let inner = Inner {
        journal: stamped.clone(),
        payout: config.payout.clone(),
        fetch: config.http.clone().unwrap_or_else(|| ReqwestFetch::new(20)),
        clock: config.clock.clone().unwrap_or_else(|| Arc::new(SystemClock)),
        own_http,
        options,
        settling: AtomicBool::new(false),
        taking: Mutex::new(HashMap::new()),
        stamped,
        instance,
        keys: Default::default(),
    };
    Ok(Arc::new(CashuCard { inner: Arc::new(inner) }))
}

/// The journal's key of its generation (V2) and of its lease (V3).
pub const GENERATION_KEY: &str = "cashucard/card-generation";
pub const LEASE_KEY: &str = "cashucard/card-lease";

fn generation_of(j: &dyn Journal) -> u64 {
    j.get(GENERATION_KEY.into()).and_then(|s| s.trim().parse().ok()).unwrap_or(0)
}

/// A sale held while a take runs on it: a card and a phone cannot both pay it at once.
pub(crate) struct SaleHold<'a> {
    inner: &'a Inner,
    id: String,
}

impl Drop for SaleHold<'_> {
    fn drop(&mut self) {
        self.inner.taking().remove(&self.id);
    }
}

impl Inner {
    /// A client of `mint` that keeps the keys it checks in this instance's cache.
    pub(crate) fn mint(&self, mint: &str) -> MintClient {
        MintClient::with_cache(mint, self.fetch.clone(), self.keys.clone())
    }

    /// The sales with a take running. A store that panicked while it was held leaves it as it was.
    fn taking(&self) -> MutexGuard<'_, HashMap<String, bool>> {
        self.taking.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// One `settle` or `export` at a time on this `CashuCard`, let go however the call ends.
    fn settling(&self) -> Result<Settling<'_>, PayError> {
        if self.settling.swap(true, Ordering::SeqCst) {
            Err(PayError::Busy)
        } else {
            Ok(Settling(&self.settling))
        }
    }

    pub fn now(&self) -> u64 {
        self.clock.now()
    }

    /// V3: this instance still holds the journal's lease (no instance opened it since). Exactly one live
    /// instance per journal: an earlier one takes and settles nothing more once another opened it.
    pub fn live(&self) -> Result<(), PayError> {
        match self.journal.get(LEASE_KEY.into()) {
            Some(i) if i == self.instance => Ok(()),
            _ => Err(PayError::JournalInUse),
        }
    }

    /// V2: the generation one higher, the journal first and then the store kept outside it (a crash
    /// between leaves the journal ahead, which opens). At every new payment and every settle (and, with a
    /// store, at every write: `Stamped`). The journal refusing it is `Store`; the store refusing it stops
    /// nothing (round 6, M3, as card-ts): it is set again at the next write.
    pub fn advance(&self) -> Result<(), PayError> {
        if self.stamped.raise().0 {
            Ok(())
        } else {
            Err(PayError::Store)
        }
    }

    /// Hold the sale for one take, refusing one that is paid, closed or being taken.
    pub fn hold(&self, sale: &str) -> Result<SaleHold<'_>, PayError> {
        let hold = self.hold_take(sale, false)?;
        self.sale_open(sale)?;
        Ok(hold)
    }

    /// Hold the sale against a second take running at once, and nothing more: a card's take asks the
    /// card's own claims first and refuses a paid or closed sale only after (`sale_open`).
    pub fn hold_take(&self, sale: &str, card: bool) -> Result<SaleHold<'_>, PayError> {
        self.live()?;
        let mut t = self.taking();
        if t.contains_key(sale) {
            return Err(PayError::SameSale { payment_id: String::new() });
        }
        t.insert(sale.to_string(), card);
        drop(t);
        Ok(SaleHold { inner: self, id: sale.to_string() })
    }

    /// The mint may be reached under the same rule as a card's (V5): https; an .onion only with the option
    /// and the integrator's own HTTP; loopback only with the test feature.
    pub fn reaches(&self, mint: &str) -> bool {
        match mint_reach(mint, self.options.allow_onion) {
            Ok(onion) => !onion || (self.options.allow_onion && self.own_http),
            Err(_) => false,
        }
    }

    /// A card's take is running on the sale now.
    pub fn card_taking(&self, sale: &str) -> bool {
        self.taking().get(sale).copied().unwrap_or(false)
    }

    /// The sale may take a payment now: no payment of it holds it, and it is not closed.
    pub fn sale_open(&self, sale: &str) -> Result<(), PayError> {
        if let Some(r) = rows(self.journal.as_ref()).into_iter().find(|r| r.sale == sale && r.blocks()) {
            return Err(PayError::SameSale { payment_id: r.id });
        }
        // closed, archived (its payments taken out: a sale id is used once), or its row gone
        if sale_row(self.journal.as_ref(), sale).map(|s| s.closed.is_some() || s.archived.is_some()).unwrap_or(true) {
            return Err(PayError::SameSale { payment_id: String::new() });
        }
        Ok(())
    }

    /// The payout's terms, or why there are none.
    pub fn accepts(&self) -> Result<Accepts, PayError> {
        let a = self.payout.accepts().map_err(|_| PayError::PayoutSilent)?;
        if let Some(why) = a.refuse.clone() {
            return Err(PayError::PayoutCannotPlace { why });
        }
        Ok(a)
    }

    /// Whether a payment of `price` (`pieces` new pieces) at `mint` in `unit`, one that would wait
    /// for the least, would pass what may wait. A payment at or over the least goes as it is.
    pub fn over_most(&self, a: &Accepts, mint: &str, unit: &str, price: u64, pieces: usize) -> bool {
        if price >= a.least.get(unit).copied().unwrap_or(0) {
            return false;
        }
        let waiting: Vec<PayRow> = rows(self.journal.as_ref()).into_iter().filter(|r| r.step == Step::Held && r.delivery.is_none() && r.mint == mint && r.unit == unit).collect();
        let value: u64 = waiting.iter().map(|r| r.own_value()).sum();
        let n: usize = waiting.iter().map(|r| r.own.len()).sum();
        let most = a.most.get(unit).copied().or_else(|| a.least.get(unit).map(|l| l.saturating_mul(2))).filter(|m| *m > 0);
        most.map(|m| value + price > m).unwrap_or(false) || n + pieces > PIECES_MOST
    }

    /// The payout takes `unit` at `mint`: its mints compared by parsed scheme, host and port exactly,
    /// then path (`same_mint`).
    pub fn takes(&self, a: &Accepts, mint: &str, unit: &str) -> bool {
        a.mints.iter().any(|x| same_mint(x, mint)) && a.units.iter().any(|(x, us)| same_mint(x, mint) && us.iter().any(|u| u == unit))
    }
}

/// The mint gives DLEQ proofs (NUT-12), which every piece taken here is checked by.
pub(crate) fn gives_dleq(client: &MintClient) -> Result<bool, MintError> {
    Ok(mint_nuts(client)?.0)
}

/// Whether the mint's info (NUT-06) lists NUT-12 (DLEQ proofs) and NUT-09 (restore) as supported.
/// The card's own change is asked for only at a mint that lists both.
pub(crate) fn mint_nuts(client: &MintClient) -> Result<(bool, bool), MintError> {
    let info = client.info()?;
    // an answer with no `nuts` at all is no answer (round 5: `mint`, never `mint-not-accepted`)
    if !info["nuts"].is_object() {
        return Err(MintError::Malformed("the mint's info names no nuts".into()));
    }
    let on = |n: &str| info["nuts"][n]["supported"].as_bool().unwrap_or(false);
    Ok((on("12"), on("9")))
}

fn check_sale(s: &Sale, payout_kind: &str) -> Result<(), PayError> {
    let bad = |why: &str| Err(PayError::BadSale { why: why.into() });
    if s.id.is_empty() || s.id.len() > 64 || !s.id.bytes().all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c)) {
        return bad("a sale's id is 1 to 64 of A-Z a-z 0-9 . _ : -");
    }
    // counted as the engine counts it: UTF-16 code units, so a character outside the basic plane is two
    if s.memo.as_ref().map(|m| crate::payout::text_len(m) > MEMO_MOST).unwrap_or(false) {
        return bad("a memo is at most 140 characters");
    }
    let prices = [s.sats, s.cents].iter().filter(|p| p.map(|x| x > 0).unwrap_or(false)).count();
    if prices == 0 {
        return bad("a sale names a price");
    }
    let too_big = |x: &u64| *x >= PRICE_MOST;
    if s.sats.iter().chain(s.cents.iter()).any(too_big) || s.splits.iter().flatten().map(|x| &x.amount).any(too_big) {
        return bad("a price is under 2^53 (a negative one arrives as a number past that)");
    }
    if let Some(splits) = &s.splits {
        if payout_kind != "engine" {
            return bad("splits are for an engine payout");
        }
        let price = s.sats.filter(|x| *x > 0).or(s.cents).unwrap_or(0);
        if prices != 1 || splits.is_empty() || splits.iter().any(|x| x.amount == 0) || splits.iter().map(|x| x.amount).sum::<u64>() != price {
            return bad("splits name one price and add up to it");
        }
        if let Some(why) = crate::payout::splits_problem(splits, None) {
            return bad(&why);
        }
    }
    if let Some(inv) = &s.invoice {
        crate::payload::read_invoice(inv).map_err(|e| PayError::BadSale { why: format!("the sale's invoice: {e}") })?;
    }
    Ok(())
}

#[uniffi::export]
impl CashuCard {
    /// Open a sale. With no answer from the payout the sale opens for Lightning only.
    pub fn receive(&self, sale: Sale) -> Result<Arc<OpenSale>, PayError> {
        let i = &self.inner;
        check_sale(&sale, &i.payout.kind())?;
        i.live()?;
        let j = i.journal.as_ref();
        // a sale id is used once (API.md section 5), paid or not; a damaged row of it is never written over
        if j.get(format!("{SALE_PREFIX}{}", sale.id)).is_some() {
            return Err(PayError::SameSale { payment_id: String::new() });
        }
        let unit = if sale.sats.unwrap_or(0) > 0 { "sat" } else { "usd" };
        let (takes, mints) = match i.accepts() {
            Ok(a) => {
                if let Some(why) = sale.splits.as_deref().and_then(|s| crate::payout::splits_problem(s, Some(&a))) {
                    return Err(PayError::BadSale { why });
                }
                let mut up = Vec::new();
                for m in a.mints.iter().filter(|m| i.takes(&a, m, unit) && i.reaches(m)) {
                    let client = i.mint(m);
                    if gives_dleq(&client).unwrap_or(false) && client.keysets_for(unit, |_| false).map(|k| k.iter().any(|k| k.active)).unwrap_or(false) {
                        up.push(norm(m));
                    }
                }
                (true, up)
            }
            Err(PayError::PayoutSilent) => (false, vec![]),
            Err(e) => return Err(e),
        };
        // the id used once, read again and written under the journal's lock (two opens of one id at once)
        put_sale_new(j, &SaleRow { v: 2, sale: sale.clone(), requests: vec![], unit: unit.into(), mints, takes, closed: None, at: i.now(), archived: None })?;
        Ok(Arc::new(OpenSale { inner: i.clone(), id: sale.id }))
    }

    /// The handle of a sale opened before (after a restart, say): to close it, show its offer again, or take
    /// a card for it. `NotFound` for an id never opened.
    pub fn sale(&self, id: String) -> Result<Arc<OpenSale>, PayError> {
        self.inner.live()?;
        sale_row(self.inner.journal.as_ref(), &id).ok_or(PayError::NotFound { id: id.clone() })?;
        Ok(Arc::new(OpenSale { inner: self.inner.clone(), id }))
    }

    /// Finish what a crash or a lost answer left, and deliver what is held. The only place a delivery
    /// is made. Answers the payments whose state or why changed, and every held payment (not an extra) that
    /// waits with a why (`under-least`, a delivery's failure), at every settle (the caller table, §2).
    pub fn settle(&self) -> Result<Vec<Payment>, PayError> {
        let i = &self.inner;
        let _settling = i.settling()?;
        i.live()?;
        i.advance()?;
        Ok(settle(i))
    }

    /// Every payment, with its state.
    pub fn payments(&self) -> Vec<Payment> {
        let mut v: Vec<Payment> = rows(self.inner.journal.as_ref()).iter().filter(|r| r.counts()).map(payment_of).collect();
        v.sort_by_key(|p| p.at);
        v
    }

    /// The rows an earlier version wrote, left untouched (`open`).
    pub fn older_rows(&self) -> Vec<OlderRow> {
        older_rows(self.inner.journal.as_ref())
    }

    /// What the journal still owes a card (its key, hex), in its unit.
    pub fn owed_to_card(&self, card_key: String) -> u64 {
        rows(self.inner.journal.as_ref()).iter().filter(|w| w.card_key == card_key).map(|w| w.owed_to_card()).sum()
    }

    /// What the journal owes a card (its key, hex), piece by piece (round 5, the shared table): the card's
    /// own change, a leftover's piece, or an extra payment made back for it (one entry of its whole value
    /// while `held` or `returning`); and what went on on its word alone, unconfirmed. Per payment:
    /// `owed_totals`.
    pub fn owed_list(&self, card_key: String) -> Vec<Owed> {
        let mut out = Vec::new();
        for w in rows(self.inner.journal.as_ref()).into_iter().filter(|w| w.card_key == card_key) {
            let mut add = |amount: u64, reason: &str, state: &str, why: Option<String>| {
                if amount > 0 {
                    out.push(Owed { payment_id: w.id.clone(), sale: w.sale.clone(), amount, reason: reason.into(), state: state.into(), why });
                }
            };
            // the card's own change signed in another keyset than its opening's: only the holder can move it
            let moved = w.plan.as_ref().filter(|p| p.keyset != w.keyset).map(|_| format!("{WHY_OTHER_KEYSET}: {}", w.keyset));
            for c in w.change_sigs.iter().filter(|c| !c.confirmed) {
                let state = if c.written || c.let_go {
                    "unconfirmed"
                } else if c.bad {
                    "unproved"
                } else {
                    "owed"
                };
                add(c.amount, OWED_CHANGE, state, if state == "owed" { moved.clone() } else { None });
            }
            for l in w.owed.iter().filter(|l| l.waiting() || l.unconfirmed() > 0) {
                let reason = if l.reason == change::REASON_EXTRA { change::REASON_EXTRA } else { OWED_LEFTOVER };
                for p in l.pieces.iter().filter(|p| !p.spent && !p.confirmed) {
                    let state = if p.written {
                        "unconfirmed"
                    } else if !l.waiting() {
                        continue;
                    } else if p.bad {
                        "unproved"
                    } else {
                        "owed"
                    };
                    add(p.amount, reason, state, None);
                }
            }
            let why = (!w.why.is_empty()).then(|| w.why.clone());
            if w.step == Step::Held && !w.extra.is_empty() {
                add(w.own_value(), change::REASON_EXTRA, "held", why.clone());
            }
            if w.step == Step::Returning {
                add(w.own_value(), change::REASON_EXTRA, "returning", why);
            }
        }
        out
    }

    /// `owed_list` summed by payment, reason and state (and why).
    pub fn owed_totals(&self, card_key: String) -> Vec<Owed> {
        let mut out: Vec<Owed> = Vec::new();
        for o in self.owed_list(card_key) {
            match out.iter_mut().find(|x| x.payment_id == o.payment_id && x.reason == o.reason && x.state == o.state && x.why == o.why) {
                Some(x) => x.amount += o.amount,
                None => out.push(o),
            }
        }
        out
    }

    /// Remove the rows in a final, fully delivered state older than `older_than_days` (V7), answering each
    /// as it was stored so the integrator can keep it elsewhere: `delivered` with nothing owed or on the
    /// card's word alone and no extra, `exported`, `gone`, and `failed` takes (nothing taken). Never a claim,
    /// anything owed, a reported loss, an unproved, held, taking or extra payment, nor a payment whose pieces
    /// (its inputs) share a secret with those of an open claim, a signed swap not answered yet, or a reported
    /// loss: a completed payment that spent their pieces is the evidence that closes them. Every other row of a card with a claim goes as
    /// any other card's. A sale's payments go together, only when every one of them is final and none is
    /// being taken now; its sale row stays, marked archived BEFORE any of them is removed (round 6, H2): a
    /// handle still held, or one taken again by `sale(id)`, takes nothing more, and its id is never opened
    /// again (a sale id is used once). The journal grows about 2 to 4.5 KB a payment.
    pub fn archive(&self, older_than_days: u32) -> Result<Vec<Archived>, PayError> {
        let i = &self.inner;
        let _settling = i.settling()?;
        i.live()?;
        let j = i.journal.as_ref();
        let now = i.now();
        let cutoff = now.saturating_sub(older_than_days as u64 * 86_400);
        let all = rows(j);
        /* What closes a claim or a reported loss, and what tells a signed swap the mint refused with its pieces spent
         * from a loss, is another payment of this journal that spent its pieces, its swap answered (`spent_by_another`,
         * read by `close_claims_spent_by_ours`, `states_say` and `recheck_loss`): such a payment is kept while that
         * row is open, so that it is still there to be read. That is any row whose inputs share a secret with the
         * inputs of a claim (`SignAsked`, `Released`, `Unrecovered`), a signed swap not answered yet (`Signed`) or a
         * reported loss (`Burned`, `SpentNotRestored`), of any card (as `overlapping` looks), as card-ts's archive.
         * Those rows are never final themselves, so never taken. Every other row of the card goes as any other card's. */
        let open: HashSet<&str> = all
            .iter()
            .filter(|r| r.claim() || r.asks_card() || r.step == Step::Signed || r.reported_loss())
            .flat_map(|r| r.plan.iter().flat_map(|p| p.inputs.iter().map(|x| x.secret.as_str())))
            .collect();
        let evidence = |r: &PayRow| r.plan.as_ref().map(|p| p.inputs.iter().any(|x| open.contains(x.secret.as_str()))).unwrap_or(false);
        let busy: HashSet<String> = i.taking().keys().cloned().collect();
        let done = |r: &PayRow| r.at < cutoff && quiet(r) && r.extra.is_empty() && !evidence(r);
        let mut by_sale: BTreeMap<&str, Vec<&PayRow>> = BTreeMap::new();
        for r in &all {
            by_sale.entry(r.sale.as_str()).or_default().push(r);
        }
        let mut going: Vec<&PayRow> = Vec::new();
        for (sale, list) in by_sale {
            if busy.contains(sale) || !list.iter().all(|r| done(r)) {
                continue;
            }
            if !sale.is_empty() {
                mark_archived(j, sale, now)?;
            }
            going.extend(list);
        }
        let mut out = Vec::new();
        for r in going {
            let key = format!("{ROW_PREFIX}{}", r.id);
            let Some(text) = j.get(key.clone()) else { continue };
            j.remove(key);
            out.push(Archived { id: r.id.clone(), sale: r.sale.clone(), state: r.state().into(), at: r.at, text });
        }
        // deliveries whose every payment is gone from the journal
        let gone: HashSet<String> = out.iter().map(|a| a.id.clone()).collect();
        for d in deliveries(j).into_iter().filter(|d| d.state != "sending" && !d.payments.is_empty() && d.payments.iter().all(|p| gone.contains(p))) {
            let key = format!("{DELIVERY_PREFIX}{}", d.delivery.id);
            if let Some(text) = j.get(key.clone()) {
                j.remove(key);
                out.push(Archived { id: d.delivery.id.clone(), sale: String::new(), state: format!("delivery-{}", d.state), at: 0, text });
            }
        }
        Ok(out)
    }

    /// Every claim still open: a card payment whose SIGN went out and whose signature is still to be had
    /// (LEFTOVER.md "After SIGN"). Only its signature or the mint ends it.
    pub fn open_claims(&self) -> Vec<Claim> {
        let mut v: Vec<Claim> = rows(self.inner.journal.as_ref())
            .into_iter()
            .filter(|w| w.claim())
            .map(|w| Claim {
                id: w.id.clone(),
                sale: w.sale.clone(),
                card_key: w.card_key.clone(),
                mint: w.mint.clone(),
                unit: w.unit.clone(),
                amount: w.plan.as_ref().map(|p| p.sum).unwrap_or(w.price),
                price: w.price,
                fee: w.fee,
                step: match w.step {
                    Step::SignAsked => "sign-asked",
                    Step::Released => "released",
                    _ => "unrecovered",
                }
                .into(),
                why: w.why.clone(),
                at: w.at,
                asks: w.claim_asks,
                misses: w.claim_misses,
            })
            .collect();
        v.sort_by_key(|c| c.at);
        v
    }

    /// The payments the mint's word leaves unpaid after the card signed, reported and asked again at
    /// `settle`: state `lost` (`card-burned-unswappable`) or `spent-not-restored`.
    pub fn losses(&self) -> Vec<Payment> {
        let mut v: Vec<Payment> = rows(self.inner.journal.as_ref()).iter().filter(|r| r.reported_loss()).map(payment_of).collect();
        v.sort_by_key(|p| p.at);
        v
    }

    /// Whether the card (its key, hex) should be tapped again (`give_back_to_card`) to finish an earlier
    /// payment or take what it is owed: it has a claim whose pieces may be burned (SIGN still out, not
    /// recovered, or kept for want of its PIN), a reported loss that came from a claim, or anything owed to
    /// it. A till can ask the holder "tap again to finish an earlier payment".
    pub fn needs_give_back(&self, card_key: String) -> bool {
        rows(self.inner.journal.as_ref())
            .iter()
            .filter(|w| w.card_key == card_key)
            .any(|w| matches!(w.step, Step::SignAsked | Step::Unrecovered) || (w.claim() && w.why == "pin-not-given") || (w.step == Step::SpentNotRestored && w.asks_card()) || w.owed_to_card() > 0)
    }

    /// At any tap of a card: everything the journal owes it, written in one tap.
    pub fn give_back_to_card(&self, nfc: Arc<dyn NfcTransport>, listener: Arc<dyn PayListener>) -> Result<GiveBack, PayError> {
        self.inner.live()?;
        give_back_to_card(&self.inner, nfc.as_ref(), listener.as_ref())
    }

    /// A held payment as a Cashu token, taken out by hand (`id`: the payment's, or its sale's when it
    /// has one held payment). Refused while its delivery is unanswered.
    pub fn export(&self, id: String) -> Result<String, PayError> {
        let i = &self.inner;
        let _settling = i.settling()?;
        i.live()?;
        export(i, &id)
    }
}

/// A row `CashuCard::archive` removed, as it was stored. It may hold bearer ecash (an exported payment's
/// pieces): keep it as safe as the journal, and never log `text`.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct Archived {
    pub id: String,
    pub sale: String,
    pub state: String,
    pub at: u64,
    pub text: String,
}

impl std::fmt::Debug for Archived {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Archived").field("id", &self.id).field("sale", &self.sale).field("state", &self.state).field("at", &self.at).finish()
    }
}

/// One thing a journal owes a card (`CashuCard::owed_list`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Owed {
    pub payment_id: String,
    pub sale: String,
    pub amount: u64,
    /// `change` (the card's own), `leftover` (written under the PIN), or `extra` (a payment made back)
    pub reason: String,
    /// `owed` (to be written), `unproved` (waits on the mint's proof), `unconfirmed` (written on the card's
    /// word alone), `held` (an extra payment not yet made back) or `returning` (being made back): `export`
    /// takes either of the last two out, and an extra's lot not yet tried, by its payment id
    pub state: String,
    /// what it waits for: an extra's why (`date-too-near`, ...), or `signed-in-another-keyset: <id>` for the
    /// card's change the mint signed in another keyset than its opening's (the holder moves the opening)
    pub why: Option<String>,
}

/// `Owed::why` of the card's own change signed in another keyset than its opening was made for.
pub const WHY_OTHER_KEYSET: &str = "signed-in-another-keyset";

/// `Owed::reason` of the card's own change.
pub const OWED_CHANGE: &str = "change";
/// `Owed::reason` of a leftover written under the PIN.
pub const OWED_LEFTOVER: &str = "leftover";

/// A claim still open (`CashuCard::open_claims`): SIGN went out and the card's signature is still to be had.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Claim {
    pub id: String,
    pub sale: String,
    pub card_key: String,
    pub mint: String,
    pub unit: String,
    /// the claim's pieces' total: what the card may have burned (round 5, the shared table)
    pub amount: u64,
    /// the sale's price
    pub price: u64,
    pub fee: u64,
    /// `sign-asked`, `released` or `unrecovered`
    pub step: String,
    pub why: String,
    /// when the payment was begun (seconds)
    pub at: u64,
    /// how many times the card was asked for it with no signature had
    pub asks: u32,
    /// how many of those answered, where final, that the card has no such signature
    pub misses: u8,
}

/// A sale being sold: its offer, and the two ways it is taken.
#[derive(uniffi::Object)]
pub struct OpenSale {
    inner: Arc<Inner>,
    id: String,
}

#[uniffi::export]
impl OpenSale {
    pub fn id(&self) -> String {
        self.id.clone()
    }

    /// The offer for `TapReceiver`: the wallet's invoice, and, when an accepted mint answered, a
    /// request for the same amount with a fresh id, no lock and `up` true.
    pub fn offer(&self) -> Result<String, PayError> {
        let j = self.inner.journal.as_ref();
        let mut s = sale_row(j, &self.id).ok_or(PayError::NotFound { id: self.id.clone() })?;
        let price = if s.unit == "sat" { s.sale.sats } else { s.sale.cents }.unwrap_or(0);
        // one request id for the sale, the same in every offer of it
        let request = if s.takes && !s.mints.is_empty() && s.closed.is_none() && s.archived.is_none() {
            let rid = match s.requests.first() {
                Some(r) => r.clone(),
                None => {
                    let r = hex(&random_bytes::<8>());
                    s.requests.push(r.clone());
                    put_sale(j, &s)?;
                    r
                }
            };
            let reached: Vec<String> = s.mints.iter().filter(|m| self.inner.reaches(m)).cloned().collect();
            (!reached.is_empty()).then(|| crate::payload::request_text(&rid, price, &s.unit, &reached))
        } else {
            None
        };
        let parts = |request: Option<String>| crate::payload::OfferParts { invoice: s.sale.invoice.clone(), up: request.as_ref().map(|_| true), request };
        match crate::payload::build_offer(&parts(request)) {
            Ok(t) => Ok(t),
            Err(crate::payload::OfferError::TooLong) => crate::payload::build_offer(&parts(None)).map_err(|_| PayError::NothingToOffer),
            Err(_) => Err(PayError::NothingToOffer),
        }
    }

    /// Take a Cashu Card for this sale. Answers at `held`; the payout comes at `settle`.
    pub fn card(&self, nfc: Arc<dyn NfcTransport>, listener: Arc<dyn PayListener>) -> Result<Payment, PayError> {
        sale_card(&self.inner, &self.id, nfc.as_ref(), listener.as_ref())
    }

    /// Take the ecash a phone sent down the tap (M5's text).
    pub fn ecash(&self, text: String) -> Answer {
        crate::ecash::take(&self.inner, &self.id, &text)
    }

    /// End the sale: `paid` true when the wallet's own Lightning saw it paid, false to withdraw it.
    /// Answers the sale's other payments: one there means it was paid twice. The first close wins (a sale
    /// closed paid and then withdrawn stays paid). `JournalInUse` from an instance another has opened the
    /// journal over since (nothing is written); `Store` when the journal would not take the close.
    pub fn close(&self, paid: bool) -> Result<Vec<Payment>, PayError> {
        self.inner.live()?;
        let j = self.inner.journal.as_ref();
        let _taking = self.inner.taking();
        // read and written under the journal's lock: a phone's held write reads the sale as this left it (L3)
        close_sale(j, &self.id, paid)?;
        // a phone's take still unanswered (V1): marked now, so the answer here shows it; never sent again
        let extra = if sale_row(j, &self.id).and_then(|s| s.closed).as_deref() == Some("paid") { EXTRA_PAID_TWICE } else { EXTRA_LATE };
        for r in rows(j).iter().filter(|r| r.sale == self.id && r.by == "ecash" && r.step == Step::Taking && r.extra.is_empty()) {
            update(j, &r.id, |w| {
                if w.step == Step::Taking && w.extra.is_empty() {
                    w.extra = extra.into();
                    w.why = crate::ecash::WHY_SALE_CLOSED.into();
                }
            });
        }
        Ok(rows(j).iter().filter(|r| r.sale == self.id && r.counts()).map(payment_of).collect())
    }
}

// ---------------------------------------------------------------- one card flow at a time

static BUSY: AtomicBool = AtomicBool::new(false);

struct Guard;
impl Guard {
    fn take() -> Result<Guard, PayError> {
        if BUSY.swap(true, Ordering::SeqCst) {
            Err(PayError::Busy)
        } else {
            Ok(Guard)
        }
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::SeqCst);
    }
}

struct Settling<'a>(&'a AtomicBool);
impl Drop for Settling<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------- helpers

fn fault(e: CardFault) -> PayError {
    match e {
        CardFault::Gone => PayError::CardGone { signed: false, payment_id: String::new() },
        CardFault::Cancelled => PayError::Cancelled,
        CardFault::NoReader => PayError::NoCardReader,
        CardFault::NotACard => PayError::NotACard,
        CardFault::OlderCard { major, minor } => PayError::OlderCard { version: format!("{major}.{minor}") },
        CardFault::Refused(r, sw) => match r {
            Refusal::WrongPin { count } => PayError::WrongPin { tries_left: count },
            Refusal::Blocked => PayError::PinBlocked,
            Refusal::NoPin | Refusal::NoPinYet => PayError::NoPin,
            Refusal::DailyLimit => PayError::OverDailyLimit,
            Refusal::TooMany => PayError::TooManyPieces,
            Refusal::NoRecord => PayError::NotSetUp,
            Refusal::SignatureFailed => PayError::CardFaulty,
            _ => PayError::CardRefused { sw: format!("{sw:04X}") },
        },
        CardFault::Malformed(m) => PayError::Internal { detail: format!("the card's answer: {m}") },
        CardFault::BadPin => PayError::BadPin,
        CardFault::Gated => PayError::Internal { detail: "a command the gate refuses".into() },
        CardFault::Stopped => PayError::Cancelled,
    }
}

/// A wrong PIN, as the card said it: tries left on a card with an owner, wrong tries in a row on one
/// with none.
fn wrong_pin(owner: bool, count: u8) -> PayError {
    if owner {
        PayError::WrongPin { tries_left: count }
    } else {
        PayError::WrongPinNoOwner { wrong_in_a_row: count }
    }
}

fn nfc_begin(nfc: &dyn NfcTransport, prompt: &str) -> Result<(), PayError> {
    nfc.begin(prompt.into()).map_err(|e| match e {
        NfcError::Cancelled => PayError::Cancelled,
        NfcError::NoReader => PayError::NoCardReader,
        _ => PayError::CardGone { signed: false, payment_id: String::new() },
    })
}

pub(crate) fn mint_err(mint: &str, e: MintError) -> PayError {
    match e {
        MintError::Unreachable(d) | MintError::Malformed(d) => PayError::MintUnreachable { mint: mint.into(), detail: d },
        MintError::Refused { detail, .. } | MintError::Failed { detail, .. } => PayError::MintUnreachable { mint: mint.into(), detail },
        /* keys that are not their keyset's: the mint refused by name, never taken for unreachable (TS `mismatched`).
         * Only before the card signs: after, the payment is held (`finish_signed` answers `SwapUnfinished`) */
        MintError::KeysetMismatch(_) => PayError::MintNotAccepted { mint: mint.into() },
    }
}

/// A mint's address, parsed: no user, password, query or fragment.
fn mint_url(m: &str) -> Option<url::Url> {
    let u = url::Url::parse(m.trim()).ok()?;
    if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() || u.host_str().is_none() {
        return None;
    }
    Some(u)
}

/// Whether two mint addresses name the same mint: both parse, with the same scheme, the same host and
/// port exactly, and the same path (a trailing / aside); neither carries a user, a query or a fragment.
/// (`https://m.test` and `https://m.test.evil`, `https://m.test@evil` or `http://m.test` are not.)
pub fn same_mint(a: &str, b: &str) -> bool {
    match (mint_url(a), mint_url(b)) {
        (Some(x), Some(y)) => {
            x.scheme() == y.scheme() && x.host_str() == y.host_str() && x.port_or_known_default() == y.port_or_known_default() && x.path().trim_end_matches('/') == y.path().trim_end_matches('/')
        }
        _ => false,
    }
}

/// How a card's mint may be reached: `Ok(onion)`. https; an .onion over http only with `allow_onion`;
/// http to the loopback (127.0.0.1, localhost, [::1]) only in a build with the `test-loopback` feature.
/// The engine is held to the same rule with `allow_onion` false (`EnginePayout::new`).
pub(crate) fn mint_reach(m: &str, allow_onion: bool) -> Result<bool, PayError> {
    let u = mint_url(m).ok_or(PayError::NotSetUp)?;
    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
    let onion = host.ends_with(".onion");
    match u.scheme() {
        "https" => Ok(onion),
        "http" if onion => {
            if allow_onion {
                Ok(true)
            } else {
                Err(PayError::NeedsTor { mint: m.into() })
            }
        }
        "http" if cfg!(feature = "test-loopback") && matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]") => Ok(false),
        _ => Err(PayError::NotSetUp),
    }
}

/// Whether the card's keyset table names each keyset as the paying unit (None: a card with no table).
fn table_units(read: &CardRead, unit: Unit) -> Option<HashMap<String, bool>> {
    if !read.info.table_kept {
        return None;
    }
    Some(read.table.iter().map(|e| (e.keyset.clone(), e.unit == unit)).collect())
}

pub(crate) fn unblind_hex(sig: &BlindSignature, r_hex: &str, k_hex: &str) -> Result<String, String> {
    let r = SecretKey::from_hex(r_hex).map_err(|e| e.to_string())?;
    let k = pubkey(k_hex)?;
    let c = unblind_message(&sig.c, &r, &k).map_err(|e| e.to_string())?;
    Ok(c.to_hex())
}

/// One of the receiver's own outputs, signed: unblinded, and its DLEQ proof (NUT-12) present and
/// holding. The library's ecash waits for its payout, so a mint's bad signature must be seen now, not
/// days later at the engine.
pub(crate) fn own_piece(o: &OwnOutput, sig: &Value, keyset: &Keyset) -> Result<PlainProof, String> {
    let k = keyset.key_for(o.amount).ok_or("the mint signed with a key it does not list")?;
    let sig = read_sig(sig, &keyset.id, o.amount).ok_or("bad-signature")?;
    let held = sig.dleq.is_some() && PublicKey::from_hex(k).ok().zip(PublicKey::from_hex(&o.b_).ok()).map(|(kp, bp)| sig.verify_dleq(kp, bp).is_ok()).unwrap_or(false);
    if !held {
        return Err("bad-signature".into());
    }
    Ok(PlainProof { id: keyset.id.clone(), amount: o.amount, secret: o.secret.clone(), c: unblind_hex(&sig, &o.r, k).map_err(|_| "bad-signature")? })
}

/// What a swap the mint refused came to.
pub(crate) enum AfterRefusal {
    /// our outputs were signed: the swap landed (an earlier copy of it)
    Ours(Vec<Value>),
    /// nothing of ours landed and nothing will: the refusal stands (`spent`: the inputs went elsewhere)
    Refused { spent: bool },
    /// it may have landed, or may yet: the row stays waiting and `settle` asks again
    Wait,
}

/// A refused swap, read so that a take is written refused only when nothing of ours can have landed.
/// `first`: no copy of this swap was ever sent before, so a definite refusal (`MintSaid::definite`, read
/// in either numbering of the NUT codes) is the mint's answer to it. Otherwise (and whatever the try when
/// the mint says pending, already signed, or something neither numbering gives) the inputs are asked of
/// the mint (NUT-07) first: all unspent, the refusal stands; pending or not asked, wait; spent, our
/// outputs are asked back (NUT-09) after it, since a mint signs the outputs as it spends the inputs:
/// had back, the swap landed; answered without them, the inputs went elsewhere; not asked, wait.
pub(crate) fn after_refusal(client: &MintClient, secrets: &[String], outs: &[SignedOutput], code: i64, detail: &str, first: bool) -> AfterRefusal {
    let said = crate::mint::read_refusal(code, detail);
    let maybe_landed = !said.definite();
    if first && !maybe_landed {
        return AfterRefusal::Refused { spent: said == crate::mint::MintSaid::Spent };
    }
    let ys: Vec<String> = secrets.iter().filter_map(|s| cashu::dhke::hash_to_curve(s.as_bytes()).ok()).map(|y| y.to_hex()).collect();
    let Ok(states) = client.check_state(&ys) else { return AfterRefusal::Wait };
    if ys.len() != secrets.len() || states.len() != ys.len() || states.iter().any(|s| s != "SPENT" && s != "UNSPENT") {
        return AfterRefusal::Wait;
    }
    if states.iter().all(|s| s == "UNSPENT") {
        return if maybe_landed { AfterRefusal::Wait } else { AfterRefusal::Refused { spent: false } };
    }
    match restore_sigs(client, outs) {
        Ok(Some(s)) => AfterRefusal::Ours(s),
        Ok(None) if !maybe_landed => AfterRefusal::Refused { spent: true },
        _ => AfterRefusal::Wait,
    }
}

/// The signatures for `outs` the mint signed before (NUT-09), in their order; None unless every one.
pub(crate) fn restore_sigs(client: &MintClient, outs: &[SignedOutput]) -> Result<Option<Vec<Value>>, MintError> {
    let got = client.restore(outs)?;
    let by: HashMap<String, Value> = got.into_iter().collect();
    Ok(outs.iter().map(|o| by.get(&o.b_.to_ascii_lowercase()).cloned()).collect())
}

struct Ctx<'a> {
    inner: &'a Inner,
    nfc: &'a dyn NfcTransport,
    listener: &'a dyn PayListener,
}

impl Ctx<'_> {
    fn stage(&self, s: Stage, line: &str) {
        self.listener.stage(s, line.to_string());
    }
    fn j(&self) -> &dyn Journal {
        self.inner.journal.as_ref()
    }
    fn now(&self) -> u64 {
        self.inner.now()
    }
}

// ---------------------------------------------------------------- the card take

fn sale_card(inner: &Inner, sale_id: &str, nfc: &dyn NfcTransport, listener: &dyn PayListener) -> Result<Payment, PayError> {
    let _g = Guard::take()?;
    let sale = sale_row(inner.journal.as_ref(), sale_id).ok_or(PayError::NotFound { id: sale_id.into() })?;
    if !sale.takes {
        return Err(PayError::PayoutSilent);
    }
    let cx = Ctx { inner, nfc, listener };
    // only a take running on this sale now is refused before the card is read: the card's claims come first
    let hold = inner.hold_take(sale_id, true)?;
    match run(&cx, &sale.sale, &hold) {
        // a payment of this sale, signed as the card left before, was finished: it is the payment
        Err(PayError::Unfinished { payment_id }) if get_row(cx.j(), &payment_id).map(|r| r.sale == sale_id).unwrap_or(false) => {
            let row = get_row(cx.j(), &payment_id).ok_or(PayError::Store)?;
            // the sale was paid another way (or withdrawn) meanwhile: that payment goes back to the card, not "held" as if paid now
            if !row.extra.is_empty() {
                return Err(PayError::SaleAlreadyPaid { payment_id, extra: row.extra });
            }
            Ok(payment_of(&row))
        }
        r => r,
    }
}

/// What a tap learnt of the card's pieces, to check them against the mint's keys once the card is away:
/// the unspent places whole, the mint's proof kept with each, and the keys of each date among them.
#[derive(Debug, Clone, Default)]
struct Seen {
    whole: BTreeMap<u8, Slot>,
    dleq: HashMap<u8, Option<Dleq>>,
    keys: HashMap<u32, DateKeys>,
    /// openings of the card's own change still owed (by any payment)
    owed: usize,
}

/// Reads whole, with their proofs, the unspent places of the card's unit, and the keys of each of their
/// dates: SPEND_ALL_BEGIN with one place of the date, which the card answers before any PIN, burning
/// nothing (the payment it begins is given up by the next command). A date the card will not answer
/// for stays unknown, and its pieces are not counted.
fn see(card: &mut Card, r: &CardRead) -> Result<Seen, PayError> {
    let units = r.record.unit.and_then(|u| table_units(r, u));
    let listed: Vec<&Slot> = r.slots.iter().filter(|s| s.unspent && units.as_ref().map(|t| t.get(&s.keyset) == Some(&true)).unwrap_or(true)).collect();
    let places: Vec<u8> = listed.iter().map(|s| s.place).collect();
    let mut seen = Seen::default();
    /* Each place read whole is held to what the listing said of it (unspent, the same keyset, amount and date),
     * as card-ts's `fill` holds it: a listing replayed from before (a relay's) whose places now read empty or
     * other is `card-changed`, never a balance too small (round 7). */
    for (l, got) in listed.iter().zip(card.named(&places).map_err(fault)?) {
        match got {
            Some(s) if s.unspent && s.keyset == l.keyset && s.amount == l.amount && s.date == l.date => {
                seen.whole.insert(s.place, s);
            }
            _ => return Err(PayError::CardChanged),
        }
    }
    let have: Vec<u8> = seen.whole.keys().copied().collect();
    for (p, d) in have.iter().zip(card.dleqs(&have).map_err(fault)?) {
        seen.dleq.insert(*p, d);
    }
    /* Each date's places in turn until the card answers for one (as card-ts's `learnDates`): a place of
     * another unit (6A9A), an empty one (6A88) or one spent meanwhile (6985) passes to the next; any other
     * refusal is the card's refusal, told as it is (round 6, L7: a 6A80 is `refused`, never not-enough). */
    for date in seen.whole.values().map(|s| s.date).collect::<BTreeSet<u32>>() {
        for place in seen.whole.values().filter(|s| s.date == date).map(|s| s.place).collect::<Vec<u8>>() {
            match card.begin(&[place]) {
                Ok(b) => {
                    if let Ok(k) = DateKeys::of(&r.key, date, &b) {
                        seen.keys.insert(date, k);
                    }
                    break;
                }
                Err(CardFault::Refused(_, 0x6A9A | 0x6A88 | 0x6985)) | Err(CardFault::Malformed(_)) => continue,
                Err(e) => return Err(fault(e)),
            }
        }
    }
    seen.owed = card.openings().map_err(fault)?.len();
    Ok(seen)
}

/// The pieces whose mint proof holds against the mint's keys, their secret built with their date's
/// keys; and what was left out: pieces of the mint's keysets whose proof failed, was missing, or whose
/// date's keys the card did not give.
fn checked(seen: &Seen, keysets: &[Keyset]) -> (Vec<Slot>, u64) {
    let ids: Vec<&str> = keysets.iter().map(|k| k.id.as_str()).collect();
    let (mut good, mut left) = (Vec::new(), 0u64);
    for s in seen.whole.values() {
        let Some(id) = crate::parse::full_id(&s.keyset, ids.iter().copied()) else {
            // not a keyset of this mint's unit: `plan::usable` counts it apart
            good.push(s.clone());
            continue;
        };
        let holds = (|| {
            let k = keysets.iter().find(|k| k.id == id)?.key_for(s.amount as u64)?;
            let secret = seen.keys.get(&s.date)?.secret(&s.nonce).ok()?;
            let d = seen.dleq.get(&s.place)?.as_ref()?;
            Some(crate::keys::piece_proof_holds(&secret, &s.c, s.amount as u64, &id, k, d))
        })();
        if holds == Some(true) {
            good.push(s.clone());
        } else {
            left += s.amount as u64;
        }
    }
    (good, left)
}

/// The pieces the mint says are unspent (NUT-07), and what it says otherwise of the rest: a piece paid
/// elsewhere, or pending, is never named, so that it never takes good pieces down with it.
fn unspent_at_mint(client: &MintClient, slots: Vec<Slot>, keys: &HashMap<u32, DateKeys>) -> Result<(Vec<Slot>, u64), MintError> {
    let ys: Vec<String> =
        slots.iter().map(|s| keys.get(&s.date).and_then(|k| k.secret(&s.nonce).ok()).and_then(|t| cashu::dhke::hash_to_curve(t.as_bytes()).ok()).map(|y| y.to_hex()).unwrap_or_default()).collect();
    let asked: Vec<String> = ys.iter().filter(|y| !y.is_empty()).cloned().collect();
    let states = if asked.is_empty() { Vec::new() } else { client.check_state(&asked)? };
    let by: HashMap<&String, &String> = asked.iter().zip(states.iter()).collect();
    let (mut out, mut left) = (Vec::new(), 0u64);
    for (s, y) in slots.into_iter().zip(ys.iter()) {
        // a piece with no Y here is of another keyset (counted apart later) or of an unknown date
        if y.is_empty() || by.get(y).map(|st| st.as_str() == "UNSPENT").unwrap_or(false) {
            out.push(s);
        } else {
            left += s.amount as u64;
        }
    }
    Ok((out, left))
}

/// Whether the card was taught the keys of the mint's active keyset of the unit: it makes its own
/// change only in such a keyset (a reader with no PIN cannot teach it).
fn keys_taught(r: &CardRead, active: &str, unit: Unit) -> bool {
    let short = crate::parse::short_id(active);
    r.table.iter().any(|e| e.keyset == short && e.keys_known && e.unit == unit)
}

fn keyset8(id: &str) -> Option<[u8; 8]> {
    unhex(&crate::parse::short_id(id))?.try_into().ok()
}

/// The refusals of SPEND_ALL_SIGN after which the applet has burned nothing (`processSpendAllSign`,
/// card software 3.0): 6A97 (no PIN set, at `process`), 6985 (no payment begun, or a
/// time in the field that claimed an owner or read a history), 6A99 (no rate, `inCardUnit`), 6AA0 (a
/// shape that leaves no record, `dropPayment`), 6A94 and 6A9E (`requireAllowanceOrPin`), 6A8F
/// (`requireUnderLimits`, `roomToLoad`), 6F00 (the signature failed its own check, before the
/// transaction) and 6A96 (the commit's transaction refused, aborted). The same nine as card-ts. Even
/// then the payment is let go only once the card, in the same tap, shows its pieces unspent as they
/// were, and with its claim kept (`Step::Released`): a relay could have turned a signature into any of
/// these words and replayed the card's earlier read. Anything else keeps the payment `SignAsked`.
pub const SIGN_NOTHING_BURNED: [u16; 9] = [0x6A97, 0x6985, 0x6A99, 0x6AA0, 0x6A94, 0x6A9E, 0x6A8F, 0x6F00, 0x6A96];

/// What the holder was shown and confirmed between the taps: the second tap is held to it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shown {
    shape: plan::Shape,
    card_change: u64,
    leftover: u64,
    kept: u64,
    reason: Option<PinReason>,
}

impl Shown {
    fn of(r: &CardRead, c: &plan::Choice) -> Shown {
        Shown { shape: c.shape, card_change: c.card_change, leftover: c.leftover, kept: c.kept, reason: pin_reason(r, c) }
    }
}

/// Why the PIN is wanted for a choice: the leftover first, then the card's allowance.
fn pin_reason(r: &CardRead, c: &plan::Choice) -> Option<PinReason> {
    if c.leftover > 0 {
        Some(PinReason::Leftover)
    } else if r.info.needs_pin(c.sum) {
        Some(PinReason::Allowance)
    } else {
        None
    }
}

fn choice_opts(cx: &Ctx, r: &CardRead, owed: usize, restores: bool, active: &Keyset, unit: Unit, no_change: bool) -> plan::ChoiceOpts {
    let change_room = if no_change { 0 } else { plan::change_room(owed, restores, keys_taught(r, &active.id, unit)).min(CARD_CHANGE_MOST) };
    plan::ChoiceOpts {
        top: active.max_amount(),
        change_room,
        leftover_ok: cx.inner.options.leftover_by_pin && r.info.paid_list() && !r.info.locked,
        room: r.info.empty as usize,
        ppk: active.input_fee_ppk,
    }
}

fn ask_pin(cx: &Ctx, total: u64, unit: &str, reason: PinReason, leftover: u64, tries_left: Option<u8>, wrong_in_a_row: Option<u8>) -> Option<Zeroizing<String>> {
    cx.stage(Stage::Pin, "");
    cx.listener.pin(PinAsk { tries_left, wrong_in_a_row, total, unit: unit.into(), for_leftover: reason == PinReason::Leftover, leftover, reason }).map(Zeroizing::new)
}

/// The PIN asked at most once in a tap that finishes earlier payments, and whether the card took it.
#[derive(Default)]
struct PinOnce {
    asked: bool,
    given: bool,
}

/// What became of a claim asked at a later tap (`recover`).
enum Recovered {
    /// its signature, held to its digest and date key: the row is `Signed`
    Signed(Box<PayRow>),
    /// not had in this tap: the claim stays (`SignAsked`, `Released` or `Unrecovered`) with this why,
    /// asked again at the card's next tap
    Kept(String),
    /// the card spent the pieces and has, finally, no signature for them: `Unrecovered` from this tap
    Unrecovered,
}

fn run(cx: &Ctx, sale: &Sale, _hold: &SaleHold) -> Result<Payment, PayError> {
    let stop = || cx.listener.stop();
    // ---- tap 1: read, and learn what checks the pieces
    cx.stage(Stage::TapToRead, "Tap behind the phone.");
    nfc_begin(cx.nfc, "Tap behind the phone.")?;
    cx.stage(Stage::Reading, "Reading the card");
    cx.nfc.say("Reading the card".into());
    let (first, seen) = {
        let mut card = Card::with_stop(cx.nfc, &stop);
        let r = match card.read(cx.inner.clock.as_ref()) {
            Ok(r) => r,
            Err(e) => {
                cx.nfc.end("Please tap again.".into(), false);
                return Err(fault(e));
            }
        };
        /* The card's claims: payments whose SIGN went out and whose signature is still to be had (one
         * that may have been signed as the card left, one let go with its claim kept, one not recovered).
         * Each is asked by its own digest; one had is finished first (tap again for this one). One not had
         * never blocks this payment: it stays for the card's next tap (`recover`). */
        let mut pin = PinOnce::default();
        close_claims_spent_by_ours(cx.j(), Some(&r.key_hex()));
        let tap = card_tap(cx.j(), &r.key_hex());
        for row in claims_of(cx.j(), &r.key_hex(), &r.slots, Some(tap)) {
            let id = row.id.clone();
            match recover(cx, &mut card, &r, row, &mut pin, false, tap) {
                Ok(Recovered::Signed(row)) => {
                    // PAID only for this sale's own payment: an earlier sale's, finished first, is not this one
                    let paid = row.sale == sale.id;
                    let out = finish_signed(cx, &mut card, &r.slots, *row, paid);
                    cx.nfc.end("Done.".into(), out.is_ok());
                    return out.and(Err(PayError::Unfinished { payment_id: id }));
                }
                Ok(_) => continue,
                Err(e) => {
                    cx.nfc.end("Please tap again.".into(), false);
                    return Err(e);
                }
            }
        }
        /* Then the sale's own refusals: paid (by a phone, or another card), closed, or a payment of it a card
         * may have signed (only that card can say, and the sale waits for it). */
        if let Err(e) = cx.inner.sale_open(&sale.id) {
            cx.nfc.end("Done.".into(), false);
            return Err(e);
        }
        // a claim of this sale by this card whose pieces are gone from it: it may have paid the sale already
        if let Err(e) = open_claim_of_sale(cx, &mut card, &sale.id, &r) {
            cx.nfc.end(if matches!(e, PayError::SameSale { .. } | PayError::TooManyClaims { .. }) { "Done." } else { "Please tap again." }.into(), false);
            return Err(e);
        }
        let seen = match see(&mut card, &r) {
            Ok(s) => s,
            Err(e) => {
                cx.nfc.end("Please tap again.".into(), false);
                return Err(e);
            }
        };
        (r, seen)
    };
    cx.nfc.end("Done.".into(), true);
    let (unit, mint) = card_usable(cx, &first)?;
    let price = if unit == Unit::Usd { sale.cents } else { sale.sats }.filter(|p| *p > 0).ok_or(PayError::UnitNotPriced { unit: unit.as_str().into() })?;
    let acc = cx.inner.accepts()?;
    if !cx.inner.takes(&acc, &mint, unit.as_str()) {
        return Err(PayError::MintNotAccepted { mint });
    }
    let client = cx.inner.mint(&mint);
    let (proves, restores) = mint_nuts(&client).map_err(|e| mint_err(&mint, e))?;
    if !proves {
        return Err(PayError::MintNotAccepted { mint });
    }
    /* The active keysets and those the card's pieces name (by their short id, as `checked` reads them): what this
     * payment is checked, planned and charged with. Their failure ends the take. The keysets of change still owed to
     * the card are asked apart, best effort, for the change writers only (`owed_change_keysets`, below). */
    let keysets = client.keysets_for(unit.as_str(), |id| seen.whole.values().any(|s| crate::parse::short_id(id) == s.keyset.to_ascii_lowercase())).map_err(|e| mint_err(&mint, e))?;
    // a fee above one unit an input: the mint is refused, by name, not worked around
    if let Some(k) = keysets.iter().find(|k| k.input_fee_ppk > plan::PPK_MOST) {
        return Err(PayError::MintFeeTooHigh { mint, ppk: k.input_fee_ppk });
    }
    let active = keysets.iter().filter(|k| k.active && !k.keys.is_empty()).max_by_key(|k| k.keys.len()).cloned().ok_or(PayError::MintLacksUnit { unit: unit.as_str().into() })?;
    if cx.inner.over_most(&acc, &mint, unit.as_str(), price, crate::util::binary(price, active.max_amount()).len()) {
        return Err(PayError::OverMost);
    }
    /* The mint's proof of every piece, then the mint's word that it is unspent (NUT-07, asked here,
     * between the taps): only then is it counted, and a piece found spent or pending is left out, so it
     * is never signed for in a group with good ones. */
    let (good, mut left_out) = checked(&seen, &keysets);
    let (good, spent) = unspent_at_mint(&client, good, &seen.keys).map_err(|e| mint_err(&mint, e))?;
    left_out += spent;
    let ids: Vec<(String, u64)> = keysets.iter().map(|k| (k.id.clone(), k.input_fee_ppk)).collect();
    let (have, stale, foreign) = plan::usable(&good, &ids, cx.now(), table_units(&first, unit).as_ref());
    if have.is_empty() {
        return Err(PayError::NoUsablePieces { stale, foreign, left_out });
    }
    let balance: u64 = have.iter().map(|u| u.slot.amount as u64).sum();
    // what can be done is known before the holder is asked: refused here, before the confirmation
    let opts = choice_opts(cx, &first, seen.owed, proves && restores, &active, unit, false);
    let choice = match plan::choose(&have, price, plan::PIECES_MOST, &opts) {
        Ok(c) => c,
        Err(plan::NoChoice::NoWay { leftover }) => return Err(PayError::NoWayToGiveChange { leftover }),
        Err(plan::NoChoice::NoCover) => {
            let most_once = most_at_once(&have, plan::PIECES_MOST);
            let dates = have.iter().map(|u| u.slot.date).collect::<HashSet<_>>().len();
            return Err(if balance <= price || most_once <= price {
                if dates > 1 && balance > price {
                    PayError::TwoDates { most: most_once }
                } else {
                    PayError::NotEnough { balance, need: price }
                }
            } else {
                PayError::TooManyPieces
            });
        }
    };
    let shown = Shown::of(&first, &choice);
    let total = price.saturating_add(choice.fee).saturating_add(choice.kept);
    let offer = CardOffer {
        mint: mint.clone(),
        unit: unit.as_str().into(),
        amount: price,
        fee: choice.fee,
        total,
        balance,
        short: balance < total,
        needs_pin: shown.reason.is_some(),
        pin_tries: first.info.owner.then_some(first.info.tries),
        card_version: first.info.version(),
        left_out,
        card_change: choice.card_change,
        leftover: choice.leftover,
        kept: choice.kept,
    };
    cx.stage(Stage::Confirming, "");
    if !cx.listener.confirm(offer.clone()) {
        return Err(PayError::Declined);
    }

    // ---- the PIN, before tap 2, only when the card will want it (or the leftover does)
    let mut pin: Option<Zeroizing<String>> = None;
    if let Some(reason) = shown.reason {
        pin = ask_pin(cx, total, unit.as_str(), reason, choice.leftover, None, None);
        if pin.is_none() {
            return Err(if reason == PinReason::Leftover { PayError::LeftoverDeclined { leftover: choice.leftover } } else { PayError::PinNeeded });
        }
    }

    // ---- tap 2, again on a wrong PIN, a PIN the card wants after all, or change it cannot make
    let want = Want { sale: &sale.id, mint: &mint, unit, price, card_fee: choice.fee, total, shown };
    let earlier_claims: HashSet<String> = rows(cx.j()).into_iter().filter(|x| x.sale == sale.id && x.card_key == first.key_hex() && x.asks_card()).map(|x| x.id).collect();
    // what the paying tap writes change with: this payment's keysets, and those of change owed to the card (best effort)
    let mut change_keysets = keysets.clone();
    change_keysets.extend(owed_change_keysets(cx, &client, &first, unit, &keysets));
    let t2 = Tap2Ctx { first: &first, seen: &seen, have: &have, client: &client, active: &active, keysets: &change_keysets, w: &want, restores: proves && restores, earlier_claims };
    let mut no_change = false;
    // the card refused the shape of its own change (6AA0): a retry that cannot pay as shown is `TooManyPieces`
    let mut shape = false;
    let mut faults = 0;
    // a round refused before SIGN went out leaves its row `Failed`: the next round reuses it
    let mut unsigned: Option<String> = None;
    for _round in 0..8 {
        if cx.listener.stop() {
            return Err(PayError::Cancelled);
        }
        cx.stage(Stage::TapToPay, "Tap behind the phone.");
        nfc_begin(cx.nfc, "Hold the card to pay.")?;
        match tap_two(cx, &t2, pin.as_ref().map(|p| p.as_str()), no_change.then_some(shape), &mut unsigned) {
            Ok(row) => return Ok(payment_of(&row)),
            Err(Tap2::Again(next_pin)) => pin = next_pin,
            Err(Tap2::NoChange(by_shape)) => {
                shape = by_shape;
                cx.nfc.end("Please tap again.".into(), false);
                no_change = true;
            }
            Err(Tap2::Faulted) => {
                faults += 1;
                if faults >= 2 {
                    return Err(PayError::CardFaulty);
                }
            }
            Err(Tap2::Stop(e)) => return Err(e),
        }
    }
    Err(PayError::Cancelled)
}

/// What the second tap is for.
struct Want<'a> {
    sale: &'a str,
    mint: &'a str,
    unit: Unit,
    price: u64,
    card_fee: u64,
    total: u64,
    shown: Shown,
}

/// What the second tap is given from the first.
struct Tap2Ctx<'a> {
    first: &'a CardRead,
    seen: &'a Seen,
    /// the pieces the first tap checked, and the mint said were unspent
    have: &'a [Usable],
    client: &'a MintClient,
    active: &'a Keyset,
    keysets: &'a [Keyset],
    w: &'a Want<'a>,
    /// the mint proves its signatures and answers restores: the card may make its own change
    restores: bool,
    /// the claims of this sale by this card that stood before this payment's tap 2 (earlier taps'): while one stands,
    /// no new payment of the sale is begun
    earlier_claims: HashSet<String>,
}

/// The keysets of change still owed to the card `first` (its rows' `keyset`, change not yet confirmed) that the
/// payment's own keysets (`have`) do not hold: a keyset retired since, with no piece of the card there. Asked between
/// the taps, after the confirmation, and only when such change is owed (no request otherwise). Best effort, as card-ts's
/// `giveBackOthers` (`mint.keys(..).catch(() => null)`): their keys are held to their ids (`keysets_for`), and any
/// failure (no answer, a rate limit, a 500, keys not their own) leaves that change owed for a later tap, never failing
/// the payment. Used only to write change (`write_owed`, `write_change`, `give_back_others`), never for the fee check
/// or the plan.
fn owed_change_keysets(cx: &Ctx, client: &MintClient, first: &CardRead, unit: Unit, have: &[Keyset]) -> Vec<Keyset> {
    let key = first.key_hex();
    let owing: HashSet<String> =
        rows(cx.j()).into_iter().filter(|w| w.card_key == key && w.change_sigs.iter().any(|c| !c.bad && !c.confirmed)).map(|w| w.keyset).filter(|id| !have.iter().any(|k| &k.id == id)).collect();
    if owing.is_empty() {
        return Vec::new();
    }
    client.keysets_for(unit.as_str(), |id| owing.contains(id)).map(|l| l.into_iter().filter(|k| owing.contains(&k.id)).collect()).unwrap_or_default()
}

fn most_at_once(have: &[Usable], most: usize) -> u64 {
    let mut by: HashMap<u32, Vec<u64>> = HashMap::new();
    for u in have {
        by.entry(u.slot.date).or_default().push(u.slot.amount as u64);
    }
    by.values_mut()
        .map(|v| {
            v.sort_by(|a, b| b.cmp(a));
            v.iter().take(most).sum::<u64>()
        })
        .max()
        .unwrap_or(0)
}

/// Refusals from the read itself.
fn card_usable(cx: &Ctx, r: &CardRead) -> Result<(Unit, String), PayError> {
    if !r.info.has_record || !r.record.set || r.record.factory_blank() {
        return Err(PayError::NotSetUp);
    }
    let unit = r.record.unit.ok_or(PayError::UnsupportedCard { version: r.info.version() })?;
    match r.info.pin {
        PinState::None => return Err(PayError::NoPin),
        PinState::Blocked => return Err(PayError::PinBlocked),
        PinState::Set => {}
    }
    let mint = norm(&r.record.mint);
    let onion = mint_reach(&mint, cx.inner.options.allow_onion)?;
    if onion && !(cx.inner.options.allow_onion && cx.inner.own_http) {
        return Err(PayError::NeedsTor { mint });
    }
    Ok((unit, mint))
}

enum Tap2 {
    /// tap again, with this PIN
    Again(Option<Zeroizing<String>>),
    /// the card cannot make its own change in this payment (no opening, keys not taught, the day's
    /// loads): again with exact pieces only, at no higher fee (the one change of plan allowed)
    NoChange(bool),
    /// the card's signature failed its own check (6F00): nothing burned; once more
    Faulted,
    Stop(PayError),
}

/// The payment's signature asked again in the same tap, by its digest (SPEND_ALL_AGAIN P1 = 1), and,
/// where the card has no receipt for it (6A88) and may give its last signature (the PIN was given in
/// this tap, or the payment was made with none), by P1 = 0; either held to the digest and date key.
fn again_in_tap(card: &mut Card, row: &PayRow, pin_given: bool) -> Option<Vec<u8>> {
    let d: [u8; 32] = unhex(&row.digest)?.try_into().ok()?;
    let key = row.plan.as_ref().and_then(|p| unhex(&p.keys.key))?;
    match card.again(&d) {
        Ok(s) => return verify_card_signature(&key, &d, &s).then_some(s),
        Err(CardFault::Refused(Refusal::EmptyPlace, _)) if pin_given || !row.pin_used => {}
        Err(_) => return None,
    }
    card.again_last().ok().filter(|s| verify_card_signature(&key, &d, s))
}

/// A payment whose SIGN went out and whose signature was not had: kept at `SignAsked` with `why`, for
/// the card's next tap (here, or `give_back_to_card`). Never let go: the card may have burned its pieces.
fn keep_asked(cx: &Ctx, row: &PayRow, why: &str) -> Tap2 {
    update(cx.j(), &row.id, |w| w.why = why.into());
    cx.nfc.end("Not paid yet. Tap the card again.".into(), false);
    // the card there and answering, but not with this payment's signature: `bad-signature`; the card gone: `interrupted`
    if matches!(why, "card-gone" | "cancelled" | "stopped" | "interrupted" | "wait-too-long") {
        Tap2::Stop(PayError::CardGone { signed: true, payment_id: row.id.clone() })
    } else {
        Tap2::Stop(PayError::BadSignature { payment_id: row.id.clone() })
    }
}

fn tap_two(cx: &Ctx, t2: &Tap2Ctx, pin: Option<&str>, retry: Option<bool>, unsigned: &mut Option<String>) -> Result<PayRow, Tap2> {
    let no_change = retry.is_some();
    let w = t2.w;
    let active = t2.active;
    let stop = |e: PayError| {
        cx.nfc.end("Please tap again.".into(), false);
        Tap2::Stop(e)
    };
    /* A word wanting the PIN (6982, 6A94, 6A9E) before SIGN, with no PIN given in this tap: the PIN is asked and the
     * tap made again, as card-ts does (round 7: a relay's word otherwise ended the payment `pin-needed` with no PIN
     * ever asked). Nothing was signed, so nothing is lost by asking. */
    let refused = |e: CardFault| -> Tap2 {
        if pin.is_none() && matches!(e, CardFault::Refused(Refusal::PinNeeded | Refusal::PinNeededAtSign | Refusal::OverAllowance, _)) {
            cx.nfc.end("Enter the card's PIN".into(), false);
            return match ask_pin(cx, w.total, w.unit.as_str(), w.shown.reason.unwrap_or(PinReason::Allowance), 0, None, None) {
                Some(p) => Tap2::Again(Some(p)),
                None => Tap2::Stop(PayError::PinNeeded),
            };
        }
        stop(fault(e))
    };
    let halt = || cx.listener.stop();
    let mut card = Card::with_stop(cx.nfc, &halt);
    cx.stage(Stage::Signing, "Reading the card");
    let r = card.read(cx.inner.clock.as_ref()).map_err(refused)?;
    if r.key != t2.first.key {
        return Err(stop(PayError::NotTheSameCard));
    }
    // change owed to this card from earlier payments goes on first (no PIN): it frees openings
    let mut writing = Writing::new(&r.slots);
    write_owed(cx, &mut card, &r.key_hex(), t2.keysets, &mut writing);
    let owed = card.openings().map_err(refused)?.len();
    // the pieces the first tap checked (and the mint said were unspent), still listed as they were
    let listed: HashSet<(u8, String, u32, u32)> = r.slots.iter().filter(|s| s.unspent).map(|s| (s.place, s.keyset.clone(), s.amount, s.date)).collect();
    // the date margin again, by the clock now (X3): a piece whose date came within a day since tap 1 is not paid with
    let now = cx.now();
    let have: Vec<Usable> = t2
        .have
        .iter()
        .filter(|u| listed.contains(&(u.slot.place, u.slot.keyset.clone(), u.slot.amount, u.slot.date)))
        .filter(|u| u.slot.date == 0 || u.slot.date as u64 >= now.saturating_add(plan::ONLINE_MARGIN))
        .cloned()
        .collect();
    let opts = choice_opts(cx, &r, owed, t2.restores, active, w.unit, no_change);
    let choice = match plan::choose(&have, w.price, plan::PIECES_MOST, &opts) {
        Ok(c) => c,
        Err(plan::NoChoice::NoCover) => {
            let balance = have.iter().map(|u| u.slot.amount as u64).sum();
            return Err(stop(PayError::NotEnough { balance, need: w.total }));
        }
        Err(plan::NoChoice::NoWay { leftover }) => return Err(stop(PayError::PlanChanged { why: format!("{leftover} would be left over with no way back to the card") })),
    };
    if choice.fee > w.card_fee {
        return Err(stop(PayError::FeeMore { fee: choice.fee, shown: w.card_fee }));
    }
    // held to what the holder confirmed; the one exception: the card could not make its change at
    // CHANGE, and exact pieces pay at no higher fee, with nothing going back and nothing kept
    let now = Shown::of(&r, &choice);
    if no_change {
        if choice.shape != plan::Shape::Exact {
            if retry == Some(true) {
                return Err(stop(PayError::TooManyPieces));
            }
            return Err(stop(PayError::PlanChanged { why: "the card could not make its change, and holds no pieces that pay this exactly".into() }));
        }
    } else if (now.shape, now.card_change, now.leftover, now.kept) != (w.shown.shape, w.shown.card_change, w.shown.leftover, w.shown.kept) {
        // (the PIN's reason for a leftover goes with the leftover; one wanted now for the card's allowance
        // where none was shown is asked below, before BEGIN, the holder's own say)
        let why = format!(
            "shown {:?} with {} back by the card, {} under the PIN, {} kept; now {:?} with {}, {}, {}",
            w.shown.shape, w.shown.card_change, w.shown.leftover, w.shown.kept, now.shape, now.card_change, now.leftover, now.kept
        );
        return Err(stop(PayError::PlanChanged { why }));
    }
    if choice.leftover > 0 && pin.is_none() {
        return Err(stop(PayError::LeftoverDeclined { leftover: choice.leftover }));
    }
    /* The card wants its PIN now for its allowance where the confirmation showed none (its window moved
     * on between the taps; the amount and the shape are as shown): asked before BEGIN, nothing sent past
     * the read, and the holder may decline (nothing is taken). */
    if pin.is_none() && now.reason == Some(PinReason::Allowance) {
        cx.nfc.end("Enter the card's PIN".into(), false);
        return match ask_pin(cx, w.total, w.unit.as_str(), PinReason::Allowance, 0, None, None) {
            Some(p) => Err(Tap2::Again(Some(p))),
            None => Err(Tap2::Stop(PayError::PinNeeded)),
        };
    }
    let mut picked = choice.picked.clone();
    picked.sort_by_key(|&i| have[i].slot.place);
    let set: Vec<Usable> = picked.iter().map(|&i| have[i].clone()).collect();
    let refs: Vec<&Usable> = set.iter().collect();
    let fee = plan::fee_of(&refs);
    // the same pieces, byte for byte, as the first tap checked
    let places: Vec<u8> = set.iter().map(|u| u.slot.place).collect();
    let whole = card.named(&places).map_err(refused)?;
    if whole.iter().zip(&set).any(|(got, u)| got.as_ref() != Some(&u.slot)) {
        return Err(stop(PayError::CardChanged));
    }
    // a claim of this sale by this card whose pieces do not read unspent: this card may have paid it already
    open_claim_of_sale(cx, &mut card, w.sale, &r).map_err(stop)?;
    /* Round 8 (as card-ts): no new payment of this sale is begun while a claim of it by this card from an earlier tap
     * stands (SIGN went out, the signature not had), whatever this tap's reads say: a relay can replay reads from before
     * the card signed. Rows this payment's own tries made are not earlier taps' and do not count. */
    if let Some(c) = rows(cx.j()).into_iter().find(|x| t2.earlier_claims.contains(&x.id) && x.asks_card()) {
        return Err(stop(PayError::SameSale { payment_id: c.id }));
    }
    let date = set[0].slot.date;
    let Some(keys) = t2.seen.keys.get(&date).cloned() else {
        return Err(stop(PayError::Internal { detail: "the card did not give the keys of its pieces' date".into() }));
    };
    // the mint asked again (NUT-07) just before BEGIN: a piece spent or pending since the first tap is not paid with
    let slots: Vec<Slot> = set.iter().map(|u| u.slot.clone()).collect();
    let n_set = slots.len();
    let keys_of: HashMap<u32, DateKeys> = [(date, keys.clone())].into();
    match unspent_at_mint(t2.client, slots, &keys_of) {
        Ok((still, _)) if still.len() == n_set => {}
        Ok(_) => return Err(stop(PayError::CardChanged)),
        Err(e) => return Err(stop(mint_err(w.mint, e))),
    }
    /* and whether the keyset the outputs are at is still active: the card's signature binds them (SIG_ALL),
     * so outputs at a keyset the mint retires between here and the swap could never be signed */
    match t2.client.keysets() {
        Ok(ks) if ks.iter().any(|k| k.id.to_string() == active.id && k.active) => {}
        Ok(_) => return Err(stop(PayError::KeysetChanged { mint: w.mint.into() })),
        Err(e) => return Err(stop(mint_err(w.mint, e))),
    }
    // the card makes exactly the change it was shown to make (its largest parts)
    let change_most = crate::util::binary(choice.card_change, active.max_amount()).len();
    let plan = plan::swap_plan(&refs, &keys, w.price, choice.kept, &active.id, &active.keys, change_most).map_err(|e| stop(PayError::Internal { detail: e }))?;
    let Some(ks8) = keyset8(&active.id) else {
        return Err(stop(PayError::Internal { detail: "the mint's keyset does not fit a card".into() }));
    };
    let mut row = PayRow {
        v: 2,
        id: unsigned.take().filter(|id| get_row(cx.j(), id).map(|r| r.step == Step::Failed).unwrap_or(false)).unwrap_or_else(new_id),
        sale: w.sale.into(),
        by: "card".into(),
        mint: w.mint.into(),
        unit: w.unit.as_str().into(),
        price: w.price,
        fee,
        step: Step::Planned,
        why: String::new(),
        at: cx.now(),
        own: vec![],
        kept: choice.kept,
        delivery: None,
        reference: None,
        keyset: active.id.clone(),
        card_key: r.key_hex(),
        plan: Some(plan),
        shown_total: w.total,
        digest: String::new(),
        signature: String::new(),
        change_sigs: vec![],
        owed: vec![],
        refund_key: r.record.refund_key.clone(),
        format: r.info.format,
        inputs: vec![],
        own_outputs: vec![],
        change_outputs: vec![],
        change_to: String::new(),
        change: None,
        pin_used: pin.is_some(),
        wait_ms: 0,
        work_ms: 0,
        sigs: vec![],
        claim_misses: 0,
        claim_asked: 0,
        extra: String::new(),
        takes_pieces: r.info.paid_list() && !r.info.locked,
        ..Default::default()
    };
    cx.inner.advance().map_err(stop)?;
    put_row(cx.j(), &row).map_err(stop)?;
    let mut drop_row = |row: &PayRow| {
        update(cx.j(), &row.id, |x| {
            x.step = Step::Failed;
            x.why = "nothing was signed".into();
        });
        *unsigned = Some(row.id.clone());
    };
    // after SIGN went out: let go with its claim kept (`Step::Released`), never forgotten
    let release_row = |row: &PayRow, why: &str| {
        update(cx.j(), &row.id, |x| {
            x.step = Step::Released;
            x.why = why.into();
        });
    };
    let reason = w.shown.reason.unwrap_or(PinReason::Allowance);

    // the PIN, in this tap, before BEGIN
    if let Some(p) = pin {
        cx.nfc.say("Checking the PIN".into());
        let mut holding = |_n: u32| {
            cx.stage(Stage::Waiting, "Keep holding");
            cx.nfc.say("Keep holding".into());
        };
        if let Err(e) = card.verify_pin(&r.key, p, r.info.owner, &mut holding) {
            drop_row(&row);
            return match e {
                CardFault::Refused(Refusal::WrongPin { count }, _) => {
                    let owner = r.info.owner;
                    cx.nfc.end(if owner { format!("Wrong PIN. {count} tries left.") } else { "Wrong PIN.".to_string() }, false);
                    match ask_pin(cx, w.total, w.unit.as_str(), reason, choice.leftover, owner.then_some(count), (!owner).then_some(count)) {
                        Some(again) => Err(Tap2::Again(Some(again))),
                        None => Err(Tap2::Stop(wrong_pin(owner, count))),
                    }
                }
                e => Err(stop(fault(e))),
            };
        }
    }

    // BEGIN, OUTPUTS, CHANGE, SIGN: nothing else between them
    cx.nfc.say("Signing".into());
    let (places, plan_sum, plan_keys) = {
        let p = row.plan.as_ref().unwrap();
        (p.places.clone(), p.sum, p.keys.clone())
    };
    let begun = match card.begin(&places) {
        Ok(b) => b,
        Err(e) => {
            drop_row(&row);
            return Err(refused(e));
        }
    };
    if begun.sum as u64 != plan_sum {
        drop_row(&row);
        return Err(stop(PayError::Internal { detail: "the card does not hold what it said it holds".into() }));
    }
    if DateKeys::of(&r.key, date, &begun).ok() != Some(plan_keys) {
        drop_row(&row);
        return Err(stop(PayError::CardChanged));
    }
    let own: Vec<(u32, [u8; 33])> = row.plan.as_ref().unwrap().outputs(false).iter().map(|o| (o.amount as u32, unhex(&o.b_).unwrap().try_into().unwrap())).collect();
    if let Err(e) = card.outputs(&ks8, &own) {
        drop_row(&row);
        return Err(refused(e));
    }
    let n = row.plan.as_ref().unwrap().change.len();
    for k in 0..n {
        let line = format!("Making change {} of {}.", k + 1, n);
        cx.stage(Stage::MakingChange, &line);
        cx.nfc.say(line);
        let (amount, key) = {
            let c = &row.plan.as_ref().unwrap().change[k];
            (c.amount as u32, unhex(&c.k).unwrap())
        };
        let key: [u8; 33] = key.try_into().unwrap();
        match card.change(amount, &key, &ks8) {
            Ok(b) => {
                row.plan.as_mut().unwrap().change[k].b_ = hex(&b);
                put_row(cx.j(), &row).map_err(stop)?;
            }
            Err(CardFault::Refused(Refusal::Full | Refusal::KeysNotShown | Refusal::OtherUnit | Refusal::DailyLimit, _)) => {
                drop_row(&row);
                return Err(Tap2::NoChange(false));
            }
            Err(CardFault::Refused(Refusal::SignatureFailed, _)) => {
                drop_row(&row);
                cx.nfc.end("Please tap again.".into(), false);
                return Err(Tap2::Faulted);
            }
            Err(e) => {
                drop_row(&row);
                return Err(refused(e));
            }
        }
    }
    row.digest = hex(&digest(&row.plan.as_ref().unwrap().message()));
    row.step = Step::SignAsked;
    put_row(cx.j(), &row).map_err(stop)?;

    /* From here the card may have signed and burned its pieces. Only a refusal the applet gives with
     * nothing burned (`SIGN_NOTHING_BURNED`), with the pieces seen unspent on the card in this same tap,
     * lets the payment go; a damaged or wrong signature, a malformed answer, any other refusal, a wait
     * past the card's bound, the card leaving, the sheet closed or the caller's stop: the signature is
     * asked again by digest where the card is still there, else the payment stays `SignAsked`. */
    let d: [u8; 32] = unhex(&row.digest).unwrap().try_into().unwrap();
    let date_key = unhex(&row.plan.as_ref().unwrap().keys.key).unwrap_or_default();
    let pin_given = pin.is_some();
    // the holder sets the pace: each "not yet" is asked again at once, for as long as the card asks
    let sig = loop {
        match card.sign() {
            Ok(SignAnswer::Signature(s)) if verify_card_signature(&date_key, &d, &s) => break s,
            Ok(SignAnswer::Signature(_)) | Err(CardFault::Malformed(_)) => match again_in_tap(&mut card, &row, pin_given) {
                Some(s) => break s,
                None => return Err(keep_asked(cx, &row, "bad-card-signature")),
            },
            Ok(SignAnswer::NotYet) => {
                if card.sign_waits > crate::card::SIGN_WAITS_MOST {
                    // past the card's own bound: not a refusal of the applet's, so the card is asked whether it signed
                    if never_signed(&mut card, &row) == Ok(true) {
                        release_row(&row, "wait-too-long");
                        return Err(stop(PayError::WaitTooLong));
                    }
                    match again_in_tap(&mut card, &row, pin_given) {
                        Some(s) => break s,
                        None => return Err(keep_asked(cx, &row, "wait-too-long")),
                    }
                }
                let line = format!("Keep holding: the card waits ({} so far)", card.sign_waits);
                cx.stage(Stage::Waiting, &line);
                cx.nfc.say(line);
            }
            Err(CardFault::Refused(refusal, sw)) => {
                if !(SIGN_NOTHING_BURNED.contains(&sw) && never_signed(&mut card, &row) == Ok(true)) {
                    match again_in_tap(&mut card, &row, pin_given) {
                        Some(s) => break s,
                        None => return Err(keep_asked(cx, &row, &format!("{sw:04x}"))),
                    }
                }
                release_row(&row, &format!("{sw:04x}"));
                return match refusal {
                    Refusal::PinNeededAtSign | Refusal::PinNeeded | Refusal::OverAllowance if !pin_given => {
                        cx.nfc.end("Enter the card's PIN".into(), false);
                        match ask_pin(cx, w.total, w.unit.as_str(), PinReason::Allowance, 0, None, None) {
                            Some(p) => Err(Tap2::Again(Some(p))),
                            None => Err(Tap2::Stop(PayError::PinNeeded)),
                        }
                    }
                    Refusal::NoRecordShape if !no_change => Err(Tap2::NoChange(true)),
                    Refusal::SignatureFailed => {
                        cx.nfc.end("Please tap again.".into(), false);
                        Err(Tap2::Faulted)
                    }
                    r => Err(stop(fault(CardFault::Refused(r, sw)))),
                };
            }
            Err(CardFault::Gone) => return Err(keep_asked(cx, &row, "card-gone")),
            Err(CardFault::Cancelled) => return Err(keep_asked(cx, &row, "cancelled")),
            Err(CardFault::Stopped) => return Err(keep_asked(cx, &row, "stopped")),
            Err(_) => return Err(keep_asked(cx, &row, "interrupted")),
        }
    };
    row.signature = hex(&sig);
    row.step = Step::Signed;
    row.why.clear();
    row.wait_ms = card.waited.as_millis() as u64;
    row.work_ms = card.worked.as_millis() as u64;
    put_row(cx.j(), &row).map_err(Tap2::Stop)?;

    // the swap, while the card is still held for its change
    cx.stage(Stage::Verifying, if n > 0 { "Hold for change." } else { "Verifying" });
    cx.nfc.say(if n > 0 { "Hold for change.".into() } else { "Verifying".into() });
    if let Err(e) = card_swap(cx.j(), t2.client, active, &mut row, cx.now(), true) {
        cx.nfc.end("Done.".into(), false);
        return Err(Tap2::Stop(e));
    }
    // the openings again: this payment made its own since
    let mut writing = Writing::new(&r.slots);
    write_change(cx, &mut card, &mut row, t2.keysets, &mut writing);
    /* The leftover came out locked to the card's keys for the payment's date in the same swap: it goes
     * back in this tap under the PIN given in it (room for the pieces); otherwise it is owed, for a
     * later tap with the PIN; and earlier payments' change for this card too. */
    let own_on = row.change_sigs.iter().filter(|c| c.written).count();
    let mut room = (r.info.empty as usize).saturating_sub(own_on);
    let mut budget = PIECES_PER_TAP;
    let given = give_back_row(cx, &mut card, &r, t2.client, &mut row, pin_given, &Asked::new(), &mut room, &mut budget);
    if !given.gone {
        give_back_others(cx, &mut card, &r, t2.client, t2.keysets, &row.id.clone(), pin_given, &Asked::new(), &mut room, &mut budget);
    }
    let (wait_ms, work_ms) = (card.waited.as_millis() as u64, card.worked.as_millis() as u64);
    update(cx.j(), &row.id, |x| {
        x.wait_ms = wait_ms;
        x.work_ms = work_ms;
    });
    cx.nfc.end("Done.".into(), true);
    cx.stage(Stage::Paid, "");
    Ok(get_row(cx.j(), &row.id).unwrap_or(row))
}

/// One row's lots, in this tap, journalled at every step. `asked`: the lots `confirm_lots` already asked all of
/// in this tap (their pieces written on the card's word), so they are not asked again; any other lot is.
#[allow(clippy::too_many_arguments)]
fn give_back_row(cx: &Ctx, card: &mut Card, r: &CardRead, client: &MintClient, row: &mut PayRow, pin_given: bool, asked: &Asked, room: &mut usize, budget: &mut usize) -> GiveBackDone {
    let id = row.id.clone();
    let checked = |k: usize| asked.contains(&(id.clone(), k));
    if !row.owed.iter().enumerate().any(|(k, l)| l.waiting() || (!checked(k) && l.unconfirmed() > 0)) {
        return GiveBackDone::default();
    }
    let step = |i: usize, n: usize| {
        let line = format!("Writing {i} of {n}");
        cx.stage(Stage::WritingChange, &line);
        cx.nfc.say(line);
    };
    let mut lots = std::mem::take(&mut row.owed);
    let mut tap = GiveBackTap { card, read: r, client, pin_given, room: *room, budget: *budget, on_step: &step, checked: &checked };
    let mut save = |l: &[OwedLot]| update(cx.j(), &id, |w| w.owed = l.to_vec()).is_some();
    /* LOAD_PROOF names the pieces' unit (P2 = 03, its code first), as TS's loadPiece always does: a card whose record
     * was switched to the other unit since the payment still takes them as what they are (H10), never refused 6A9B
     * nor entered under the card's unit */
    let unit = match row.unit.as_str() {
        "sat" => Some(0u8),
        "usd" => Some(1u8),
        _ => None,
    };
    let done = change::give_back(&mut lots, unit, &mut tap, &mut save);
    *room = tap.room;
    *budget = tap.budget;
    row.owed = lots;
    let owed = row.owed.clone();
    update(cx.j(), &row.id, |w| w.owed = owed);
    done
}

/// The lots `confirm_lots` asked all of in a tap: (row id, lot index).
type Asked = HashSet<(String, usize)>;

/// A row still open at a give-back tap: owed to the card, its own change unconfirmed, or a lot written on
/// the card's word and unconfirmed that `confirm_lots` did not ask all of in this tap (its budget spent on
/// earlier rows' held leftovers), so that the lot is asked by `give_back` instead.
fn open_at_tap(w: &PayRow, asked: &Asked) -> bool {
    w.owed_to_card() > 0 || w.change_unconfirmed() || w.owed.iter().enumerate().any(|(k, l)| l.unconfirmed() > 0 && !asked.contains(&(w.id.clone(), k)))
}

/// The card's lots written on its word and not yet confirmed, looked for in this tap (no PIN needed):
/// `change::confirm_lot` for each, at most `PIECES_PER_TAP` pieces in all. Each row's pieces are asked of
/// the mint its payment was made at (`row.mint`, over the till's own connection), never of the mint the
/// card's record names: a device that claims the card's key names any mint it likes. A lot is asked only when
/// all its unsure pieces fit what is left of the budget; one that does not is left whole to `give_back`, so no
/// piece is asked twice in a tap. Answers the lots asked. A read of the card that fails ends the sweep with
/// its fault: what was asked before it is kept, and nothing of the rest is owed again or confirmed.
fn confirm_lots(cx: &Ctx, card: &mut Card, r: &CardRead) -> Result<Asked, CardFault> {
    let key = r.key_hex();
    let mut asked = Asked::new();
    let mut budget = PIECES_PER_TAP;
    let step = |_: usize, _: usize| {};
    for row in rows(cx.j()).into_iter().filter(|w| w.card_key == key && w.owed.iter().any(|l| l.unconfirmed() > 0)) {
        if budget == 0 {
            break;
        }
        let mut lots = row.owed.clone();
        let client = cx.inner.mint(&row.mint);
        let mut tap = GiveBackTap { card, read: r, client: &client, pin_given: false, room: 0, budget, on_step: &step, checked: &|_| false };
        let mut changed = false;
        let mut failed = None;
        for (k, l) in lots.iter_mut().enumerate().filter(|(_, l)| l.unconfirmed() > 0) {
            let unsure = l.pieces.iter().filter(|p| p.written && !p.confirmed && !p.spent && !p.bad).count();
            // a lot the budget would cut is left whole to give_back, which asks all of it
            if unsure == 0 || unsure > tap.budget {
                continue;
            }
            match change::confirm_lot(l, &mut tap) {
                Ok(c) => changed |= c,
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
            tap.budget -= unsure;
            asked.insert((row.id.clone(), k));
        }
        budget = tap.budget;
        if changed {
            update(cx.j(), &row.id, |w| w.owed = lots);
        }
        if let Some(e) = failed {
            return Err(e);
        }
    }
    Ok(asked)
}

/// Earlier payments here that owe this card: their card change and their lots, in this tap. `asked`: the lots
/// whose pieces written on the card's word were all asked of their mint in this tap already (`confirm_lots`).
#[allow(clippy::too_many_arguments)]
fn give_back_others(
    cx: &Ctx,
    card: &mut Card,
    r: &CardRead,
    client: &MintClient,
    keysets: &[Keyset],
    skip: &str,
    pin_given: bool,
    asked: &Asked,
    room: &mut usize,
    budget: &mut usize,
) -> Vec<GiveBackDone> {
    let mut out = Vec::new();
    let key = r.key_hex();
    let mint = norm(&r.record.mint);
    let mut writing = Writing::new(&r.slots);
    for mut row in rows(cx.j()).into_iter().filter(|w| w.card_key == key && w.id != skip && w.mint == mint && open_at_tap(w, asked)) {
        let before = row.change_sigs.iter().filter(|c| c.written).count();
        write_change(cx, card, &mut row, keysets, &mut writing);
        // what this tap wrote of it: an unconfirmed write whose opening the card lists again is owed again, so
        // fewer may be written now than before (never below none)
        *room = room.saturating_sub(row.change_sigs.iter().filter(|c| c.written).count().saturating_sub(before));
        if *budget == 0 {
            break;
        }
        let d = give_back_row(cx, card, r, client, &mut row, pin_given, asked, room, budget);
        let gone = d.gone;
        out.push(d);
        if gone {
            break;
        }
    }
    out
}

/// The card's swap, in the signed order, re-hashed against the stored digest before it goes. Its
/// answer: the receiver's own ecash (its proof checked), the leftover locked to the card, and the
/// card's own change. Any other answer is read by the mint's word alone (`mint_says`): our outputs
/// restored, the payment is had; the inputs spent by nothing of ours, `SpentElsewhere`; unspent at a
/// keyset of outputs the mint retired, `Burned`; anything else leaves it `Signed`, sent again by `settle`
/// (not before `swap_retry_at`). No refusal ends it by itself.
pub(crate) fn card_swap(j: &dyn Journal, client: &MintClient, active: &Keyset, row: &mut PayRow, now: u64, first: bool) -> Result<(), PayError> {
    let _call = RekeyCall::enter();
    let plan = row.plan.clone().ok_or(PayError::Internal { detail: "a card payment with no plan".into() })?;
    let outs = swap_outs(row, &plan, true);
    let body = MintClient::swap_body(&plan.inputs, &outs, &row.signature);
    let msg = crate::mint::swap_body_message(&body).map_err(|e| PayError::Internal { detail: e })?;
    if hex(&digest(&msg)) != row.digest {
        return Err(PayError::Internal { detail: "the swap could not be set out as the card signed for it, so it was not sent".into() });
    }
    // a copy sent before may have landed: its outputs asked back first
    let again = if first { None } else { restore_sigs(client, &outs).ok().flatten() };
    let mut sent = match again {
        Some(s) => Ok(s),
        None => client.swap_raw(body.clone()),
    };
    /* In the tap, a rate limit, a 5xx or no answer is tried once more at once: our outputs asked back
     * first (the first send may have landed), then the same body. Then it is `settle`'s. */
    let busy = |r: &Result<Vec<Value>, MintError>| matches!(r, Err(MintError::Refused { status: 429, .. }) | Err(MintError::Failed { .. }) | Err(MintError::Unreachable(_)));
    if first && busy(&sent) {
        sent = match restore_sigs(client, &outs).ok().flatten() {
            Some(s) => Ok(s),
            None => client.swap_raw(body),
        };
    }
    let sigs = match sent {
        Ok(s) if s.len() == outs.len() => s,
        other => {
            let said = match &other {
                Err(MintError::Refused { detail, .. }) | Err(MintError::Failed { detail, .. }) => detail.clone(),
                Err(e) => e.to_string(),
                Ok(_) => "the mint's answer did not read".into(),
            };
            match mint_says(j, client, row, &outs) {
                MintSays::Ours(s) => s,
                // the outputs' keyset retired since SIGN: the same signed swap, posted under the active one
                MintSays::Rekey(to) => {
                    REKEYS_NOW.with(|n| n.set(n.get() + 1));
                    rekey(j, row, &to)?;
                    return card_swap(j, client, &to, row, now, false);
                }
                MintSays::Wait(why) => {
                    row.swap_tries = row.swap_tries.saturating_add(1);
                    row.swap_last = now;
                    row.swap_retry_at = 0;
                    row.why = if why.is_empty() { said } else { why };
                    put_row(j, row)?;
                    return Err(PayError::SwapUnfinished { payment_id: row.id.clone() });
                }
                end => return Err(end_payment(j, row, end, now)),
            }
        }
    };
    // the keyset the mint signed under (a restore answers with the one it signed in, which may be an earlier)
    let signed_in = sigs.first().and_then(|s| s.get("id")).and_then(Value::as_str).unwrap_or("").to_string();
    if !signed_in.is_empty() && signed_in != active.id && (row.rekeyed.contains(&signed_in) || plan.keyset == signed_in) {
        if let Some(k) = client.keysets_for(&row.unit, |id| id == signed_in).ok().and_then(|l| l.into_iter().find(|k| k.id == signed_in)) {
            row.keyset = k.id.clone();
            return take_sigs(j, client, &k, row, &plan, sigs, now);
        }
    }
    take_sigs(j, client, active, row, &plan, sigs, now)
}

/// How long `settle` waits before it sends a refused or unanswered signed swap again, after `tries`
/// sends: the next `settle` after the first, then a minute, doubled each time, at most an hour.
pub fn swap_backoff(tries: u8) -> u64 {
    retry_wait(tries as u32, 60, SWAP_WAIT_MOST)
}

/// The most a signed swap, or an extra's return, waits between tries (counted from the last try as the
/// clock reads now).
pub const SWAP_WAIT_MOST: u64 = 3600;
/// The most a reported loss (`spent-not-restored`, `card-burned-unswappable`) waits between asks.
pub const RECHECK_WAIT_MOST: u64 = 86_400;

/// The wait after `tries` tries: none after the first, then `step` doubling each time, at most `most`.
pub fn retry_wait(tries: u32, step: u64, most: u64) -> u64 {
    if tries <= 1 {
        0
    } else {
        step.saturating_mul(1u64 << (tries - 2).min(24)).min(most)
    }
}

/// Whether a retry tried `tries` times, last at `last`, is due `now`: past its wait, or at once when the
/// clock reads earlier than the last try (it went back). The wait is never more than `most` from the
/// last try as the clock reads now, so a clock that was fast when it was set holds nothing up.
pub fn due(now: u64, last: u64, tries: u32, step: u64, most: u64) -> bool {
    last == 0 || now < last || now >= last.saturating_add(retry_wait(tries, step, most))
}

/// A signed swap's resend is due: by `swap_last`, or, for a row an earlier version wrote, by its
/// `swap_retry_at` (due once passed, or when more than the cap ahead: the clock went back).
fn swap_due(row: &PayRow, now: u64) -> bool {
    if row.swap_last == 0 && row.swap_retry_at > 0 {
        return row.swap_retry_at <= now || row.swap_retry_at > now.saturating_add(SWAP_WAIT_MOST);
    }
    due(now, row.swap_last, row.swap_tries as u32, 60, SWAP_WAIT_MOST)
}

/// What the mint says of a card payment's swap that was not answered with our signatures.
pub(crate) enum MintSays {
    /// every input spent and our outputs restore: the swap landed
    Ours(Vec<Value>),
    /// every input spent by a completed payment of this journal: closed silently
    SpentByOurs,
    /// every input spent, our outputs do not restore, and nothing of this journal spent them: reported,
    /// asked again (SIG_ALL binds our outputs: a mint's fault, or a lie)
    SpentNotRestored,
    /// the inputs unspent, the outputs' keyset no longer active, and no active keyset of the unit has a key
    /// for every output amount: not swappable now (a swap posted again `REKEY_MOST` times in this call is a
    /// `Wait`, never this)
    Burned,
    /// the inputs unspent and the outputs' keyset no longer active, but this active keyset of the unit has a
    /// key for every output amount: the same signed swap is posted again under it (`rekey`)
    Rekey(Keyset),
    /// anything else (unspent, pending, a mix, the mint silent, another payment still signing over them):
    /// as it is, sent again later. The why, or "" for the mint's own words
    Wait(String),
}

/// The mint's word (NUT-07 on the inputs, NUT-09 on our outputs) on a card payment whose swap was not
/// answered with our signatures. Never the card's.
pub(crate) fn mint_says(j: &dyn Journal, client: &MintClient, row: &PayRow, outs: &[SignedOutput]) -> MintSays {
    let Some(plan) = &row.plan else { return MintSays::Wait("a card payment with no plan".into()) };
    let ys: Vec<String> = plan.inputs.iter().filter_map(|p| cashu::dhke::hash_to_curve(p.secret.as_bytes()).ok()).map(|y| y.to_hex()).collect();
    let Ok(states) = client.check_state(&ys) else { return MintSays::Wait("the mint did not answer".into()) };
    if ys.len() != plan.inputs.len() || states.len() != ys.len() {
        return MintSays::Wait("the mint did not answer".into());
    }
    states_say(j, client, row, outs, &states)
}

/// `mint_says`, from the inputs' states already asked.
fn states_say(j: &dyn Journal, client: &MintClient, row: &PayRow, outs: &[SignedOutput], states: &[String]) -> MintSays {
    if !states.is_empty() && states.iter().all(|s| s == "SPENT") {
        return match restore_sigs(client, outs) {
            Ok(Some(s)) => MintSays::Ours(s),
            Ok(None) if spent_by_another(j, row) => MintSays::SpentByOurs,
            Ok(None) if signing_another(j, row) => MintSays::Wait("another payment of this journal signed over the same pieces".into()),
            Ok(None) => MintSays::SpentNotRestored,
            Err(_) => MintSays::Wait("the mint did not answer".into()),
        };
    }
    if !states.is_empty() && states.iter().all(|s| s == "UNSPENT") {
        if let Ok(ks) = client.keysets() {
            if !ks.iter().any(|k| k.id.to_string() == row.keyset && k.active) {
                return match client.keysets_for(&row.unit, |_| false) {
                    // posted again REKEY_MOST times in this call (a mint retiring its keyset at every post):
                    // not a loss, a wait (round 6, M2); the next settle posts it again
                    Ok(_) if rekeys_spent() => MintSays::Wait(WHY_REKEY_MOST.into()),
                    Ok(list) => match rekey_to(row, outs, &list) {
                        Some(k) => MintSays::Rekey(k),
                        None => MintSays::Burned,
                    },
                    Err(_) => MintSays::Wait("the mint did not answer".into()),
                };
            }
        }
        return MintSays::Wait(String::new());
    }
    MintSays::Wait("the mint says a piece is pending".into())
}

/// `PayRow::why` of a card's signed swap left for the next settle once it was posted again `REKEY_MOST`
/// times in one call (a mint that retired its keyset at every post): a wait, never a loss.
pub const WHY_REKEY_MOST: &str = "rekeyed-too-often";

/// The swap was posted again under another keyset `REKEY_MOST` times in this call already.
fn rekeys_spent() -> bool {
    REKEYS_NOW.with(|n| n.get()) >= REKEY_MOST
}

/// The active keyset of the unit a card's signed swap may be posted again under: one with a key for every
/// output amount (the fee is the inputs' keysets', NUT-02, so the swap balances as signed). None: not
/// swappable now (`Burned`). The caller asks first whether this call's reposts are spent (`rekeys_spent`):
/// at most REKEY_MOST in one call (a mint rotating at every post), never a cap for the row's life.
fn rekey_to(row: &PayRow, outs: &[SignedOutput], keysets: &[Keyset]) -> Option<Keyset> {
    if row.signature.is_empty() {
        return None;
    }
    keysets.iter().filter(|k| k.active && k.id != row.keyset && outs.iter().all(|o| k.key_for(o.amount).is_some())).min_by_key(|k| k.input_fee_ppk).cloned()
}

/// A card's signed swap moved to post under `to`: the keyset it was posted under kept (`rekeyed`), the row
/// journalled before anything is sent.
fn rekey(j: &dyn Journal, row: &mut PayRow, to: &Keyset) -> Result<(), PayError> {
    let was = std::mem::replace(&mut row.keyset, to.id.clone());
    row.rekeyed.push(was);
    row.why = "rekeyed".into();
    if row.step == Step::Burned {
        row.step = Step::Signed;
    }
    put_row(j, row)
}

/// The outputs of a card's swap as posted now: the plan's amounts and B_ (what the card signed) under the
/// keyset `row.keyset` names.
pub(crate) fn swap_outs(row: &PayRow, plan: &SwapPlan, with_change: bool) -> Vec<SignedOutput> {
    plan.outputs(with_change).into_iter().map(|o| SignedOutput { id: row.keyset.clone(), ..o }).collect()
}

/// A card payment the mint's word leaves unpaid, written down, and the error the caller is told: closed
/// silently where this journal's own completed payment spent its pieces; otherwise a reported loss
/// (`SpentNotRestored`, `Burned`), the step it was in kept, asked again at `settle` (`recheck_loss`).
pub(crate) fn end_payment(j: &dyn Journal, row: &mut PayRow, end: MintSays, now: u64) -> PayError {
    let (step, why) = match end {
        MintSays::SpentByOurs => (Step::Failed, WHY_SPENT_BY_ANOTHER),
        MintSays::SpentNotRestored => (Step::SpentNotRestored, WHY_SPENT_NOT_RESTORED),
        MintSays::Burned => (Step::Burned, WHY_BURNED),
        MintSays::Ours(_) | MintSays::Wait(_) | MintSays::Rekey(_) => return PayError::SwapUnfinished { payment_id: row.id.clone() },
    };
    if step == Step::SpentNotRestored && row.step != Step::SpentNotRestored {
        row.prior = Some(if row.step == Step::Burned { Step::Signed } else { row.step });
    }
    if step != Step::Failed && row.step != step {
        // a new reported loss: asked again from the next `settle`
        row.recheck_tries = 1;
        row.recheck_last = now;
    }
    row.step = step;
    row.why = why.into();
    let _ = put_row(j, row);
    if step == Step::Failed {
        PayError::Internal { detail: "another payment of this journal spent this payment's pieces".into() }
    } else {
        PayError::PaymentLost { payment_id: row.id.clone(), why: why.into() }
    }
}

/// The mint's signatures for a card payment's outputs, made into what they are: the receiver's own
/// ecash (its proof checked; a proof missing or not holding is asked once more by B_ before the payment
/// is called unproved), the leftover locked to the card, and the card's own change.
fn take_sigs(j: &dyn Journal, client: &MintClient, active: &Keyset, row: &mut PayRow, plan: &SwapPlan, sigs: Vec<Value>, now: u64) -> Result<(), PayError> {
    let outs = swap_outs(row, plan, true);
    // the mint's answer, journalled before anything is made of it: never dropped
    row.sigs = sigs.clone();
    put_row(j, row)?;
    let (nh, nl) = (plan.hold.len(), plan.leftover.len());
    let mut own: Result<Vec<PlainProof>, String> = plan.hold.iter().zip(&sigs).map(|(o, s)| own_piece(o, s, active)).collect();
    let mut hold_sigs: Vec<Value> = sigs[..nh].to_vec();
    if own.is_err() {
        // once more, by B_ (NUT-09): a mint that left a proof off its answer may give it now
        if let Ok(Some(again)) = restore_sigs(client, &outs[..nh]) {
            let retry: Result<Vec<PlainProof>, String> = plan.hold.iter().zip(&again).map(|(o, s)| own_piece(o, s, active)).collect();
            if retry.is_ok() {
                own = retry;
                hold_sigs = again;
            }
        }
    }
    let mut left = Vec::new();
    row.change_sigs.clear();
    for (k, s) in sigs.iter().enumerate().skip(nh) {
        if k < nh + nl {
            // the leftover: locked to the card in this swap, its pieces with the mint's proof checked
            left.push(change::piece_of(&plan.leftover[k - nh], s, active));
        } else {
            /* The card's own change: a signature that does not read, or has no DLEQ for the card to
             * check, is put apart (a mint that proves its signatures was asked; a missing proof is asked
             * again by restore at `settle` before anything calls it lost: `retry_change_proofs`). */
            let ch = &plan.change[k - nh - nl];
            let read = read_sig(s, &active.id, ch.amount).and_then(|s| s.dleq.clone().map(|d| (s.c.to_hex(), d.e.to_secret_hex(), d.s.to_secret_hex())));
            let bad = read.is_none();
            let (c_, e, sv) = read.unwrap_or_default();
            // signed in another keyset than the opening's: the mint's key there, to which the opening is moved
            let k = if active.id == plan.keyset { ch.k.clone() } else { active.key_for(ch.amount).cloned().unwrap_or_else(|| ch.k.clone()) };
            row.change_sigs.push(ChangeSig {
                amount: ch.amount,
                b_: ch.b_.clone(),
                c_,
                k,
                e,
                s: sv,
                written: false,
                bad,
                let_go: false,
                asked: 0,
                given_up: false,
                confirmed: false,
                nonce: String::new(),
                place: None,
            });
        }
    }
    row.owed = change::locked_lot(left, &plan.keys, now).into_iter().collect();
    row.why.clear();
    match own {
        Ok(own) => {
            row.own = own;
            row.step = Step::Held;
            put_row(j, row)
        }
        Err(_) => {
            /* The mint signed the receiver's ecash with a proof missing or not holding, asked twice: not
             * PAID, and never dropped. The ecash is kept (unblinded as far as it reads), the payment stays
             * taking with why `bad-signature`, `settle` asks the proofs again by B_ (NUT-09) and holds it
             * once every one holds; it can be taken out by hand meanwhile (`export`). */
            row.own = unblinded(&hold_sigs, &plan.hold, active);
            row.step = Step::Unproved;
            row.why = "bad-signature".into();
            put_row(j, row)?;
            Err(PayError::MintProofFailed { payment_id: row.id.clone() })
        }
    }
}

/// The receiver's own outputs unblinded where the mint's signature reads, proof or no proof.
pub(crate) fn unblinded(sigs: &[Value], outs: &[OwnOutput], active: &Keyset) -> Vec<PlainProof> {
    sigs.iter()
        .zip(outs)
        .filter_map(|(s, o)| {
            active.key_for(o.amount).zip(read_sig(s, &active.id, o.amount)).and_then(|(k, s)| unblind_hex(&s, &o.r, k).ok()).map(|c| PlainProof {
                id: active.id.clone(),
                amount: o.amount,
                secret: o.secret.clone(),
                c,
            })
        })
        .collect()
}

/// `settle`'s part for a card payment whose ecash came with a proof missing or not holding: the proofs
/// asked again by B_ (NUT-09); held once every one of the receiver's pieces holds.
fn reprove_card(i: &Inner, row: &PayRow) {
    let j = i.journal.as_ref();
    let Some(plan) = row.plan.clone() else { return };
    let client = i.mint(&row.mint);
    let Ok(active) = keyset_of(&client, row) else { return };
    let outs: Vec<SignedOutput> = swap_outs(row, &plan, true)[..plan.hold.len()].to_vec();
    let Ok(Some(sigs)) = restore_sigs(&client, &outs) else { return };
    let own: Result<Vec<PlainProof>, String> = plan.hold.iter().zip(&sigs).map(|(o, s)| own_piece(o, s, &active)).collect();
    if let Ok(own) = own {
        update(j, &row.id, |w| {
            if w.step == Step::Unproved {
                w.own = own;
                w.step = Step::Held;
                w.why.clear();
            }
        });
    }
}

fn uncompressed(hex_key: &str) -> Option<[u8; 65]> {
    Some(pubkey(hex_key).ok()?.to_uncompressed_bytes())
}

/// GET_CHANGE (once a tap: `openings`), then for each opening of this payment still owed its key shown
/// (KEYSET_KEYS P1 = 3, with the path in the keyset's tree) and LOAD_CHANGE, while the card is held. No
/// PIN. Nothing the card says lets the change go: an opening not listed, or LOAD_CHANGE's 6A88, leaves it
/// owed; a 9000 (or 6A94) makes it written, unconfirmed (`ChangeSig::confirmed`); and an unconfirmed
/// write whose opening the card lists again is owed again.
fn write_change(cx: &Ctx, card: &mut Card, row: &mut PayRow, keysets: &[Keyset], writing: &mut Writing) {
    if !row.change_sigs.iter().any(|c| !c.bad && !c.confirmed) {
        return;
    }
    if writing.openings.is_none() {
        let Ok(o) = card.openings() else { return };
        writing.openings = Some(o);
    }
    let listed = writing.openings.clone().unwrap_or_default();
    let save = |row: &PayRow| {
        let sigs = row.change_sigs.clone();
        update(cx.j(), &row.id, |w| w.change_sigs = sigs);
    };
    // written on the card's word, and the card asks for it again: owed again
    let mut again = false;
    for c in row.change_sigs.iter_mut().filter(|c| (c.written || c.let_go) && !c.confirmed && listed.iter().any(|o| o.b_ == c.b_)) {
        c.written = false;
        c.let_go = false;
        again = true;
    }
    if again {
        save(row);
    }
    let todo: Vec<usize> = (0..row.change_sigs.len()).filter(|&k| !row.change_sigs[k].written && !row.change_sigs[k].bad && !row.change_sigs[k].let_go).collect();
    if todo.is_empty() {
        return;
    }
    let keys = keysets.iter().find(|k| k.id == row.keyset).map(|k| &k.keys);
    let n = todo.len();
    for (i, &k) in todo.iter().enumerate() {
        let cs = row.change_sigs[k].clone();
        /* Not listed: written by another reader (or before a crash lost our note of it), the card reset, or
         * a device that is not the card. Owed still, unless its piece is found on the card: a piece whose
         * proof's r makes our B_ from its nonce (no device but the card that blinded it can show one). */
        let Some(op) = listed.iter().find(|o| o.b_ == cs.b_) else {
            if let Some((place, nonce)) = row.plan.as_ref().and_then(|p| find_on_card(card, writing, &p.keys, &row.keyset, &cs)) {
                let w = &mut row.change_sigs[k];
                (w.written, w.confirmed, w.nonce, w.place) = (true, true, nonce, Some(place));
                save(row);
            }
            continue;
        };
        let line = format!("Writing {} of {}", i + 1, n);
        cx.stage(Stage::WritingChange, &line);
        cx.nfc.say(line);
        // a row kept before signatures were read one at a time may hold one that does not read: put apart, the rest goes on.
        let (Some(c), Some(kk), false) = (uncompressed(&cs.c_), uncompressed(&cs.k), cs.e.is_empty()) else {
            row.change_sigs[k].bad = true;
            save(row);
            continue;
        };
        // the mint's keys of the keyset are needed to show the key; without them it stays owed
        let Some((index, path)) = keys.and_then(|ks| crate::keys::path(ks, cs.amount, &cs.k)) else { continue };
        /* Signed in another keyset than the opening was made for (the swap posted again under the active
         * keyset): only the holder can move the opening to that keyset's key (KEYSET_KEYS P1 = 3 with the key
         * and keyset wants the PIN, the holder's say and a tap that paid nothing, which no reader gives). Until
         * the card lists the opening at the new key it stays owed (`Owed::why`), then is written as any other. */
        if !op.k.eq_ignore_ascii_case(&cs.k) {
            continue;
        }
        match card.show_key(op.number, index, &path) {
            Ok(()) => {}
            Err(CardFault::Gone) => break,
            Err(_) => continue,
        }
        let e: [u8; 32] = unhex(&cs.e).and_then(|v| v.try_into().ok()).unwrap_or([0; 32]);
        let s: [u8; 32] = unhex(&cs.s).and_then(|v| v.try_into().ok()).unwrap_or([0; 32]);
        match card.load_change(op.number, &c, &kk, &e, &s) {
            Ok((place, piece)) => {
                let w = &mut row.change_sigs[k];
                w.written = true;
                w.nonce = piece.nonce;
                w.place = Some(place);
                save(row);
            }
            // 6A94: its piece is on the card already, says the card: written, unconfirmed
            Err(CardFault::Refused(Refusal::PinNeededAtSign, _)) => {
                row.change_sigs[k].written = true;
                save(row);
            }
            Err(CardFault::Gone) => break,
            // 6A88 (the opening not owed, says the card) or anything else: owed still
            Err(_) => continue,
        }
    }
}

/// What one tap's writes of the card's own change share: the openings (GET_CHANGE, read once), the tap's
/// short listing, and how many places it may still read to look for a piece written elsewhere.
pub(crate) struct Writing<'a> {
    openings: Option<Vec<crate::parse::Opening>>,
    slots: &'a [Slot],
    looks: usize,
}

impl<'a> Writing<'a> {
    fn new(slots: &'a [Slot]) -> Self {
        Writing { openings: None, slots, looks: PIECES_PER_TAP }
    }
}

/// A piece of the card's own change (`cs`) found on the card although its opening is no longer listed:
/// among the tap's unspent places of its amount, keyset and date, one whose nonce and proof (r) make our
/// B_. At most `writing.looks` places read a tap.
fn find_on_card(card: &mut Card, writing: &mut Writing, keys: &DateKeys, keyset: &str, cs: &ChangeSig) -> Option<(u8, String)> {
    let short = crate::parse::short_id(keyset);
    let places: Vec<u8> = writing.slots.iter().filter(|s| s.unspent && s.amount as u64 == cs.amount && s.date == keys.date && s.keyset == short).map(|s| s.place).take(writing.looks).collect();
    if places.is_empty() {
        return None;
    }
    writing.looks -= places.len();
    let whole = card.named(&places).ok()?;
    let dleqs = card.dleqs(&places).ok()?;
    for ((place, slot), d) in places.iter().zip(whole).zip(dleqs) {
        let (Some(slot), Some(d)) = (slot, d) else { continue };
        let Ok(secret) = keys.secret(&slot.nonce) else { continue };
        let Ok(rk) = SecretKey::from_slice(&d[64..96]) else { continue };
        if cashu::dhke::blind_message(secret.as_bytes(), Some(rk)).map(|(b, _)| b.to_hex().eq_ignore_ascii_case(&cs.b_)).unwrap_or(false) {
            return Some((*place, slot.nonce));
        }
    }
    None
}

/// The card's own change of this card written on its word: confirmed where its piece reads on the card
/// at the place LOAD_CHANGE named, with the nonce it named, and the piece's proof (GET_DLEQ's r) makes our
/// B_ (Y + r·G: no device but the card that blinded it can answer so). At most `budget` pieces a tap.
fn confirm_change_on_card(cx: &Ctx, card: &mut Card, r: &CardRead, budget: usize) {
    let mut left = budget;
    let key = r.key_hex();
    for row in rows(cx.j()).into_iter().filter(|w| w.card_key == key && w.change_sigs.iter().any(|c| c.written && !c.confirmed && c.place.is_some() && !c.nonce.is_empty())) {
        let Some(keys) = row.plan.as_ref().map(|p| p.keys.clone()) else { continue };
        let mut sigs = row.change_sigs.clone();
        let mut changed = false;
        for c in sigs.iter_mut().filter(|c| c.written && !c.confirmed && !c.nonce.is_empty()) {
            if left == 0 {
                break;
            }
            let Some(place) = c.place else { continue };
            if !r.slots.iter().any(|s| s.place == place && s.unspent && s.amount as u64 == c.amount) {
                continue;
            }
            left -= 1;
            let Ok(got) = card.named(&[place]) else { return };
            let Some(Some(slot)) = got.first() else { continue };
            if !slot.nonce.eq_ignore_ascii_case(&c.nonce) {
                continue;
            }
            let Ok(d) = card.dleqs(&[place]) else { return };
            let Some(Some(dleq)) = d.first() else { continue };
            let Ok(secret) = keys.secret(&c.nonce) else { continue };
            let Ok(rk) = SecretKey::from_slice(&dleq[64..96]) else { continue };
            if let Ok((b, _)) = cashu::dhke::blind_message(secret.as_bytes(), Some(rk)) {
                if b.to_hex().eq_ignore_ascii_case(&c.b_) {
                    c.confirmed = true;
                    changed = true;
                }
            }
        }
        if changed {
            update(cx.j(), &row.id, |w| w.change_sigs = sigs);
        }
        if left == 0 {
            break;
        }
    }
}

/// Change owed to this card from an earlier payment, written in this tap (no PIN); and unconfirmed
/// writes the card lists as owed again.
fn write_owed(cx: &Ctx, card: &mut Card, key: &str, keysets: &[Keyset], writing: &mut Writing) {
    for mut row in rows(cx.j()).into_iter().filter(|r| r.card_key == key && r.change_sigs.iter().any(|c| !c.bad && !c.confirmed)) {
        write_change(cx, card, &mut row, keysets, writing);
    }
}

/// Whether a row's pieces are all still unspent on the card, as they were: then it never signed. (A
/// spent place reads as empty to a reader without the PIN.)
fn never_signed(card: &mut Card, row: &PayRow) -> Result<bool, CardFault> {
    let Some(plan) = &row.plan else { return Ok(true) };
    let now = card.named(&plan.places)?;
    Ok(now.iter().zip(plan.inputs.iter()).all(|(s, i)| matches!(s, Some(s) if s.unspent && s.c == i.c)))
}

pub(crate) fn keyset_of(client: &MintClient, row: &PayRow) -> Result<Keyset, PayError> {
    client.keysets_for(&row.unit, |id| id == row.keyset).map_err(|e| mint_err(&row.mint, e))?.into_iter().find(|k| k.id == row.keyset).ok_or(PayError::MintLacksUnit { unit: row.unit.clone() })
}

/// The most claims one tap asks the card about (the longest unasked first), and the most sets of places
/// one tap reads to see whether this card may pay a sale it has an open claim of: a tap stays a tap.
pub const CLAIMS_PER_TAP: usize = 8;
/// A paying tap asks a claim asked N times with no signature again only every 2^min(N, this)-th tap of
/// its card (`claim_next`): stale claims cost nearly nothing.
pub const CLAIM_AGING_MOST: u32 = 6;
/// Each card key's tap count, kept in the journal (`card_tap`): one more at every tap 1 and give-back.
pub const TAP_PREFIX: &str = "cashucard/card-tap/";

/// One more tap of the card `key`: its count, journalled.
fn card_tap(j: &dyn Journal, key: &str) -> u64 {
    let _g = ROWS.lock().unwrap_or_else(|e| e.into_inner());
    let n = j.get(format!("{TAP_PREFIX}{key}")).and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0).saturating_add(1);
    let _ = j.put(format!("{TAP_PREFIX}{key}"), n.to_string());
    n
}

/// The claims of a card (`PayRow::asks_card`) one tap asks about: those of SIGN still out (`SignAsked`)
/// first, then those whose pieces this tap's listing shows gone from the card, then the longest unasked.
/// With `aging` (a paying tap, at the card's tap count) a claim asked with no signature whose pieces the
/// card still lists unspent waits for its `claim_next`. `SignAsked` claims never wait, nor do claims whose
/// pieces read spent: the card burned them, so it holds their signature or its sixteen-receipt ring rolled
/// past it, and the library cannot read the ring's count, so it never assumes it rolled.
fn claims_of(j: &dyn Journal, key: &str, slots: &[Slot], aging: Option<u64>) -> Vec<PayRow> {
    let listed: HashSet<(u8, String, u32, u32)> = slots.iter().filter(|s| s.unspent).map(|s| (s.place, s.keyset.clone(), s.amount, s.date)).collect();
    let gone =
        |w: &PayRow| w.plan.as_ref().map(|p| !p.places.iter().zip(&p.inputs).all(|(pl, i)| listed.contains(&(*pl, crate::parse::short_id(&i.id), i.amount as u32, p.keys.date)))).unwrap_or(false);
    let mut v: Vec<(bool, PayRow)> = rows(j)
        .into_iter()
        .filter(|w| w.card_key == key && w.asks_card())
        .map(|w| (gone(&w), w))
        .filter(|(g, w)| w.step == Step::SignAsked || *g || aging.map(|t| w.claim_next <= t).unwrap_or(true))
        .collect();
    v.sort_by_key(|(g, w)| (w.step != Step::SignAsked, !*g, w.claim_asked, w.at));
    v.truncate(CLAIMS_PER_TAP);
    v.into_iter().map(|(_, w)| w).collect()
}

/// A claim's step set (a `SpentNotRestored` row keeps its step and has `prior` set instead, so that the
/// mint's word, not the card's, takes it out of the reported state).
fn set_claim_step(w: &mut PayRow, step: Step) {
    if w.step == Step::SpentNotRestored {
        w.prior = Some(step);
    } else {
        w.step = step;
    }
}

/// A claim of `sale` by this card, let go or not recovered, whose pieces do not read unspent on the card
/// now: that card may have paid the sale already, so it may not pay it again (`SameSale`). The short
/// listing of the tap says at once of a claim whose places it does not show unspent as they were; the
/// rest are read whole, one named read per distinct set of places, at most `CLAIMS_PER_TAP` sets
/// (`TooManyClaims` past that: the sale refused for this card, nothing taken).
fn open_claim_of_sale(cx: &Ctx, card: &mut Card, sale: &str, r: &CardRead) -> Result<(), PayError> {
    let key = r.key_hex();
    let claims: Vec<PayRow> = rows(cx.j()).into_iter().filter(|w| w.sale == sale && w.card_key == key && w.asks_card() && w.step != Step::SignAsked).collect();
    let listed: HashSet<(u8, String, u32, u32)> = r.slots.iter().filter(|s| s.unspent).map(|s| (s.place, s.keyset.clone(), s.amount, s.date)).collect();
    let mut sets: BTreeMap<Vec<u8>, Vec<PayRow>> = BTreeMap::new();
    for row in claims {
        let Some(plan) = &row.plan else { continue };
        let short = |i: &crate::secret::SignedInput| crate::parse::short_id(&i.id);
        let shown = plan.places.iter().zip(&plan.inputs).all(|(p, i)| listed.contains(&(*p, short(i), i.amount as u32, plan.keys.date)));
        if !shown {
            return Err(PayError::SameSale { payment_id: row.id });
        }
        sets.entry(plan.places.clone()).or_default().push(row);
    }
    if sets.len() > CLAIMS_PER_TAP {
        return Err(PayError::TooManyClaims { count: sets.values().map(|v| v.len() as u32).sum() });
    }
    for (places, rows) in sets {
        let now = card.named(&places).map_err(fault)?;
        for row in rows {
            let inputs = &row.plan.as_ref().expect("a claim with places has a plan").inputs;
            if !now.iter().zip(inputs.iter()).all(|(s, i)| matches!(s, Some(s) if s.unspent && s.c == i.c)) {
                return Err(PayError::SameSale { payment_id: row.id });
            }
        }
    }
    Ok(())
}

/// Claims (of the card `key`, or every card's) whose pieces another payment this journal completed
/// spent: closed silently (`Failed`, why `spent-by-another`). This till's own completed swap is the
/// evidence, not the card's word. Answers how many were closed.
fn close_claims_spent_by_ours(j: &dyn Journal, key: Option<&str>) -> usize {
    let all = rows(j);
    let spent: HashMap<&str, &str> = all.iter().filter(|o| o.completed()).flat_map(|o| o.plan.iter().flat_map(move |p| p.inputs.iter().map(move |i| (i.secret.as_str(), o.id.as_str())))).collect();
    let mut n = 0;
    for r in all.iter().filter(|r| r.claim() && key.map(|k| r.card_key == k).unwrap_or(true)) {
        let Some(plan) = &r.plan else { continue };
        if plan.inputs.iter().any(|i| spent.get(i.secret.as_str()).map(|by| *by != r.id).unwrap_or(false)) {
            update(j, &r.id, |w| {
                if w.claim() {
                    w.step = Step::Failed;
                    w.why = WHY_SPENT_BY_ANOTHER.into();
                }
            });
            n += 1;
        }
    }
    n
}

/// Whether another payment this journal completed (its swap answered) spent any of a claim's pieces.
fn spent_by_another(j: &dyn Journal, row: &PayRow) -> bool {
    overlapping(j, row, PayRow::completed)
}

/// Whether another payment of this journal is signed over any of these pieces, its swap not answered yet.
fn signing_another(j: &dyn Journal, row: &PayRow) -> bool {
    overlapping(j, row, |o| o.step == Step::Signed)
}

fn overlapping(j: &dyn Journal, row: &PayRow, which: impl Fn(&PayRow) -> bool) -> bool {
    let Some(plan) = &row.plan else { return false };
    let mine: HashSet<&str> = plan.inputs.iter().map(|i| i.secret.as_str()).collect();
    rows(j).iter().any(|o| o.id != row.id && which(o) && o.plan.as_ref().map(|p| p.inputs.iter().any(|i| mine.contains(i.secret.as_str()))).unwrap_or(false))
}

/// A claim, asked of the card at a later tap of it (tap 1 of any sale, or `give_back_to_card`): its
/// signature by the payment's own digest (SPEND_ALL_AGAIN P1 = 1), so that a later payment's is never
/// taken for it. LEFTOVER.md "After SIGN" has the table. Nothing here ever ends a claim: only its
/// signature had, or the mint at `settle` (`settle_claims`).
///
/// - The signature, held to the digest and the date key: the row is `Signed`.
/// - Not given for want of the PIN (a payment signed under it, and no PIN in this tap): its pieces
///   read unspent let it go with its claim kept (`Released`), unless this is a give-back and the claim
///   is due (aging); else the PIN is asked once where `prompt` allows (a `SignAsked` payment at any tap,
///   any claim in `give_back_to_card`), and the card asked again; declined, it stays as it was.
/// - "No such signature" where that answer is final (the PIN given in this tap, or a payment made with
///   none): the card's last signature (P1 = 0), held to the digest and key, is this payment's only if it
///   was the card's last. Not had: pieces read unspent, `Released`; spent, `Unrecovered`.
///
/// Every answer but the signature counts one ask (`claim_asks`), and a paying tap asks it again only at
/// the card's tap `claim_next`.
#[allow(clippy::too_many_arguments)]
fn recover(cx: &Ctx, card: &mut Card, r: &CardRead, row: PayRow, pin: &mut PinOnce, prompt: bool, tap: u64) -> Result<Recovered, PayError> {
    let id = row.id.clone();
    let out = ask_claim(cx, card, r, row, pin, prompt, tap);
    if let Ok(Recovered::Kept(_) | Recovered::Unrecovered) = &out {
        update(cx.j(), &id, |w| {
            w.claim_asks = w.claim_asks.saturating_add(1);
            w.claim_next = tap.saturating_add(1u64 << w.claim_asks.min(CLAIM_AGING_MOST));
        });
    }
    out
}

fn ask_claim(cx: &Ctx, card: &mut Card, r: &CardRead, row: PayRow, pin: &mut PinOnce, prompt: bool, tap: u64) -> Result<Recovered, PayError> {
    cx.nfc.say("Signing".into());
    let now = cx.now();
    update(cx.j(), &row.id, |w| w.claim_asked = now);
    let Some(d) = unhex(&row.digest).and_then(|v| <[u8; 32]>::try_from(v).ok()) else {
        return Ok(keep(cx, &row, "no-digest"));
    };
    let key = row.plan.as_ref().and_then(|p| unhex(&p.keys.key)).unwrap_or_default();
    let mut answer = card.again(&d);
    let needs_pin = |a: &Result<Vec<u8>, CardFault>| matches!(a, Err(CardFault::Refused(Refusal::EmptyPlace | Refusal::PinNeeded, _)));
    if needs_pin(&answer) && row.pin_used && !pin.given {
        // the pieces as they are: read unspent, nothing was burned that this card could show (the claim is kept)
        let unspent = never_signed(card, &row).map_err(fault)?;
        let due = prompt && row.claim_next <= tap;
        if unspent && !due {
            return Ok(release(cx, &row, "unspent"));
        }
        // the PIN is asked (once a tap, declinable) at give-back, for a payment whose SIGN is still out, and at
        // any tap for one whose pieces the card spent: it holds the signature, or nothing will
        if pin.asked || !(prompt || row.step == Step::SignAsked || !unspent) {
            return Ok(if unspent { release(cx, &row, "unspent") } else { keep(cx, &row, "pin-not-given") });
        }
        pin.asked = true;
        let Some(p) = ask_pin(cx, row.shown_total, &row.unit, PinReason::Recover, 0, None, None) else {
            return Ok(if unspent { release(cx, &row, "unspent") } else { keep(cx, &row, "pin-not-given") });
        };
        let mut holding = |_n: u32| cx.stage(Stage::Waiting, "Keep holding");
        card.verify_pin(&r.key, &p, r.info.owner, &mut holding).map_err(|e| match e {
            CardFault::Refused(Refusal::WrongPin { count }, _) => wrong_pin(r.info.owner, count),
            e => fault(e),
        })?;
        pin.given = true;
        answer = card.again(&d);
    }
    let sig = match answer {
        Ok(s) if verify_card_signature(&key, &d, &s) => s,
        Ok(_) => return Ok(keep(cx, &row, "bad-card-signature")),
        Err(CardFault::Refused(Refusal::EmptyPlace, _)) if pin.given || !row.pin_used => match card.again_last() {
            Ok(s) if verify_card_signature(&key, &d, &s) => s,
            Ok(_) | Err(CardFault::Refused(..)) => return missed(cx, card, row),
            Err(e) => return Err(fault(e)),
        },
        Err(CardFault::Refused(..)) => return Ok(keep(cx, &row, "no-receipt")),
        Err(e) => return Err(fault(e)),
    };
    let mut row = row;
    row.signature = hex(&sig);
    row.step = Step::Signed;
    row.prior = None;
    row.recheck_tries = 0;
    row.recheck_last = 0;
    row.recovered = true;
    row.why.clear();
    put_row(cx.j(), &row)?;
    Ok(Recovered::Signed(Box::new(row)))
}

/// The card answered, where its answer is final, that it has no signature for a claim: counted, and the
/// claim moved by its pieces as the card shows them now. Never closed: the card's word ends nothing.
fn missed(cx: &Ctx, card: &mut Card, row: PayRow) -> Result<Recovered, PayError> {
    let misses = row.claim_misses.saturating_add(1);
    let unspent = never_signed(card, &row).map_err(fault)?;
    let (step, why) = if unspent { (Step::Released, "unspent") } else { (Step::Unrecovered, "signature-not-recovered") };
    let was = if row.step == Step::SpentNotRestored { row.prior.unwrap_or(Step::Released) } else { row.step };
    update(cx.j(), &row.id, |w| {
        w.claim_misses = misses;
        set_claim_step(w, step);
        w.why = why.into();
    });
    Ok(if step == Step::Unrecovered && was != Step::Unrecovered { Recovered::Unrecovered } else { Recovered::Kept(why.into()) })
}

fn keep(cx: &Ctx, row: &PayRow, why: &str) -> Recovered {
    update(cx.j(), &row.id, |w| w.why = why.into());
    Recovered::Kept(why.into())
}

/// The claim's pieces read unspent on the card: let go, the claim kept.
fn release(cx: &Ctx, row: &PayRow, why: &str) -> Recovered {
    update(cx.j(), &row.id, |w| {
        set_claim_step(w, Step::Released);
        w.why = why.into();
    });
    Recovered::Kept(why.into())
}

/// A payment whose signature was had again: marked extra first if its sale was paid another way or
/// withdrawn meanwhile (so that no kill between the swap and the mark leaves it to be paid out), then
/// its swap, and the card's change while it is held. `paid`: `Stage::Paid` is shown once it is had (never
/// for an earlier sale's payment finished in a tap for another sale, which answers `Unfinished`).
fn finish_signed(cx: &Ctx, card: &mut Card, slots: &[Slot], row: PayRow, paid: bool) -> Result<Payment, PayError> {
    mark_extra(cx.j(), &row.id);
    let mut row = get_row(cx.j(), &row.id).unwrap_or(row);
    let client = cx.inner.mint(&row.mint);
    /* The card has signed: the payment is held as a signed claim whatever the mint's keys say now. No answer, a rate
     * limit, or keys that are not their keyset's (`KeysetMismatch`) leave it `Signed` for `settle`, which finishes it
     * or posts it again under another keyset, so the till is told `SwapUnfinished` (NOT PAID YET), never "mint not
     * accepted" or "mint unreachable", which say nothing was signed. */
    let Ok(keysets) = client.keysets_for(&row.unit, |id| id == row.keyset) else {
        return Err(PayError::SwapUnfinished { payment_id: row.id.clone() });
    };
    cx.stage(Stage::Verifying, "Verifying");
    let Some(active) = keysets.iter().find(|k| k.id == row.keyset).cloned() else {
        // the outputs' keyset is gone from the mint's list: the mint says what became of it
        let outs = row.plan.as_ref().map(|p| swap_outs(&row, p, true)).unwrap_or_default();
        match mint_says(cx.j(), &client, &row, &outs) {
            MintSays::Ours(_) | MintSays::Wait(_) => return Err(PayError::SwapUnfinished { payment_id: row.id.clone() }),
            MintSays::Rekey(to) => {
                rekey(cx.j(), &mut row, &to)?;
                card_swap(cx.j(), &client, &to, &mut row, cx.now(), false)?;
                return Ok(payment_of(&get_row(cx.j(), &row.id).unwrap_or(row)));
            }
            end => return Err(end_payment(cx.j(), &mut row, end, cx.now())),
        }
    };
    card_swap(cx.j(), &client, &active, &mut row, cx.now(), true)?;
    let mut writing = Writing::new(slots);
    write_change(cx, card, &mut row, &keysets, &mut writing);
    if paid {
        cx.stage(Stage::Paid, "");
    }
    Ok(payment_of(&get_row(cx.j(), &row.id).unwrap_or(row)))
}

/// A claim's signature had again after its sale was paid another way (or closed): the payment is the
/// payer's to have back, so it is marked `paid-twice` (another payment of the sale stands, or the wallet
/// saw it paid) or `late` (the sale was withdrawn), before its swap is sent, and `settle` never pays it
/// out (`return_extra` makes it back for the card; `export` takes it out).
pub(crate) fn mark_extra(j: &dyn Journal, id: &str) {
    let Some(row) = get_row(j, id) else { return };
    let others = rows(j).iter().any(|o| o.sale == row.sale && o.id != row.id && o.blocks() && o.extra.is_empty());
    let closed = sale_row(j, &row.sale).and_then(|s| s.closed);
    let why = if others || closed.as_deref() == Some("paid") {
        EXTRA_PAID_TWICE
    } else if closed.is_some() {
        EXTRA_LATE
    } else {
        return;
    };
    update(j, id, |w| {
        if w.extra.is_empty() && matches!(w.step, Step::Held | Step::Signed | Step::Unproved) {
            w.extra = why.into();
        }
    });
}

/// `settle`'s part: a sale held by two payments or more that are no extra is paid twice. The one a claim
/// recovered (or, among equals, the later) is marked `paid-twice`, before anything is paid out.
fn mark_paid_twice(j: &dyn Journal) {
    let all = rows(j);
    let mut by: HashMap<&str, Vec<&PayRow>> = HashMap::new();
    for r in all.iter().filter(|r| r.extra.is_empty() && matches!(r.step, Step::Held | Step::Delivered | Step::Exported | Step::Unproved | Step::Signed)) {
        by.entry(r.sale.as_str()).or_default().push(r);
    }
    for (_, mut v) in by.into_iter().filter(|(_, v)| v.len() > 1) {
        // the one kept: not recovered from a claim, already paid out, then the first
        v.sort_by_key(|r| (r.recovered, !matches!(r.step, Step::Delivered | Step::Exported), r.at));
        for r in &v[1..] {
            update(j, &r.id, |w| {
                if w.extra.is_empty() && matches!(w.step, Step::Held | Step::Signed | Step::Unproved) {
                    w.extra = EXTRA_PAID_TWICE.into();
                }
            });
        }
    }
}

/// `PayRow::extra`: the sale was paid another way before this payment's signature was had.
pub const EXTRA_PAID_TWICE: &str = "paid-twice";
/// `PayRow::extra`: the sale was withdrawn before this payment's signature was had.
pub const EXTRA_LATE: &str = "late";

// ---------------------------------------------------------------- the card come back

/// What one tap of a card did with what was owed to it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct GiveBack {
    /// what went onto the card in this tap, in its unit
    pub written: u64,
    /// what is still owed to it
    pub owed: u64,
    /// why something is still waiting ("" for nothing)
    pub waiting: String,
    /// the card needs its PIN in a tap for what is waiting
    pub pin_needed: bool,
    /// the sales of payments not recovered as of this tap (`Step::Unrecovered`: the card spent the
    /// pieces and has, for now, no signature for them; asked again at its later taps)
    pub unrecovered: Vec<String>,
    /// the payments whose signature this tap had again, finished here (or by `settle`); one whose sale
    /// was paid another way meanwhile is `held` with why `paid-twice`
    pub recovered: Vec<String>,
}

fn give_back_to_card(inner: &Inner, nfc: &dyn NfcTransport, listener: &dyn PayListener) -> Result<GiveBack, PayError> {
    let _g = Guard::take()?;
    let cx = Ctx { inner, nfc, listener };
    nfc_begin(cx.nfc, "Hold the card to the phone for its change.")?;
    let stop = || listener.stop();
    let mut card = Card::with_stop(cx.nfc, &stop);
    let r = match card.read(inner.clock.as_ref()) {
        Ok(r) => r,
        Err(e) => {
            cx.nfc.end("Please tap again.".into(), false);
            return Err(fault(e));
        }
    };
    let key = r.key_hex();
    // payments of this card it may have signed as it left, first
    let mut pin = PinOnce::default();
    let mut unrecovered = Vec::new();
    let mut recovered = Vec::new();
    let mut recover_waits = String::new();
    // the call that recovers: its 8 longest-unasked claims, with no aging
    close_claims_spent_by_ours(cx.j(), Some(&key));
    let tap = card_tap(cx.j(), &key);
    for row in claims_of(cx.j(), &key, &r.slots, None) {
        let (sale, id) = (row.sale.clone(), row.id.clone());
        match recover(&cx, &mut card, &r, row, &mut pin, true, tap) {
            Ok(Recovered::Signed(row)) => {
                // the swap: a mint not answering leaves it `Signed`, for `settle`
                let _ = finish_signed(&cx, &mut card, &r.slots, *row, true);
                recovered.push(id);
            }
            Ok(Recovered::Unrecovered) => unrecovered.push(sale),
            Ok(Recovered::Kept(why)) => {
                if recover_waits.is_empty() && why != "unspent" {
                    recover_waits = why;
                }
            }
            Err(e) => {
                cx.nfc.end("Please tap again.".into(), false);
                return Err(e);
            }
        }
    }
    let recover_pin = recover_waits == "pin-not-given";
    // what went on at earlier taps on the card's word alone, shown to be there now
    confirm_change_on_card(&cx, &mut card, &r, PIECES_PER_TAP);
    /* and the leftovers written on its word: asked of each one's own mint (a read on the card is a hint), before
     * the PIN is decided, so that a piece of a lot asked here and owed again asks it in this same tap (a lot left
     * to give_back, past the budget, is asked after the PIN is decided: one owed again there waits for a tap
     * with the PIN, unless this one was given it). A read that fails ends the tap: the card is asked nothing
     * more, and nothing it holds is owed again for it */
    let asked = match confirm_lots(&cx, &mut card, &r) {
        Ok(a) => a,
        Err(e) => {
            cx.nfc.end("Please tap again.".into(), false);
            return Err(fault(e));
        }
    };
    /* what is open after that: owed, the card's own change still unconfirmed, or a lot confirm_lots did not ask
     * all of (its budget spent on earlier rows' held leftovers), which give_back asks. A lot confirm_lots did ask,
     * and left unconfirmed (a genuine leftover, the card holding it), is not asked again in this tap */
    let owing: Vec<PayRow> = rows(cx.j()).into_iter().filter(|w| w.card_key == key && open_at_tap(w, &asked)).collect();
    if owing.is_empty() {
        cx.nfc.end(if recover_waits.is_empty() { "Nothing is owed to this card.".into() } else { "Not finished: tap the card again.".into() }, true);
        return Ok(GiveBack { written: 0, owed: 0, waiting: recover_waits, pin_needed: recover_pin, unrecovered, recovered });
    }
    // what this tap writes: every row of the card, before and after (change written at earlier taps is not counted).
    let before: u64 = rows(cx.j()).iter().filter(|w| w.card_key == key).map(|w| w.given_back()).sum();
    /* what is written in this tap: the payments made at the mint the card's record names (`give_back_others`).
     * That mint is asked (its keys, to show each opening's key; asked while the card is held, and not for long),
     * and the PIN asked, only when one of them is there: a device naming another mint gets no request made to
     * it, and no PIN typed for it. */
    let mint = norm(&r.record.mint);
    let here: Vec<&PayRow> = owing.iter().filter(|w| w.mint == mint).collect();
    // the PIN only for a leftover (LOAD_PROOF); the card's own change needs none
    if !pin.given && !pin.asked && here.iter().any(|w| w.owed.iter().any(|l| l.waiting())) && r.info.pin == PinState::Set && r.info.paid_list() && !r.info.locked {
        let total = here.iter().map(|w| w.owed_to_card()).sum();
        pin.asked = true;
        if let Some(p) = ask_pin(&cx, total, &here[0].unit, PinReason::Leftover, total, None, None) {
            let mut holding = |_n: u32| {
                cx.stage(Stage::Waiting, "Keep holding");
                cx.nfc.say("Keep holding".into());
            };
            if let Err(e) = card.verify_pin(&r.key, &p, r.info.owner, &mut holding) {
                cx.nfc.end("Please tap again.".into(), false);
                return Err(match e {
                    CardFault::Refused(Refusal::WrongPin { count }, _) => wrong_pin(r.info.owner, count),
                    e => fault(e),
                });
            }
            pin.given = true;
        }
    }
    let mut room = r.info.empty as usize;
    let mut budget = PIECES_PER_TAP;
    let done = if here.is_empty() {
        Vec::new()
    } else {
        let client = inner.mint(&mint);
        let keysets: Vec<Keyset> =
            here.iter().map(|w| w.unit.clone()).collect::<HashSet<_>>().into_iter().filter_map(|u| client.keysets_for(&u, |id| here.iter().any(|w| w.keyset == id)).ok()).flatten().collect();
        give_back_others(&cx, &mut card, &r, &client, &keysets, "", pin.given, &asked, &mut room, &mut budget)
    };
    let now: Vec<PayRow> = rows(cx.j()).into_iter().filter(|w| w.card_key == key).collect();
    let written = now.iter().map(|w| w.given_back()).sum::<u64>().saturating_sub(before);
    let owed = now.iter().map(|w| w.owed_to_card()).sum();
    cx.nfc.end("Done.".into(), true);
    let waiting = if recover_waits.is_empty() { done.iter().find(|d| !d.waiting.is_empty()).map(|d| d.waiting.clone()).unwrap_or_default() } else { recover_waits };
    Ok(GiveBack { written, owed, waiting, pin_needed: recover_pin || done.iter().any(|d| d.pin_needed), unrecovered, recovered })
}

// ---------------------------------------------------------------- settle

/// A cashu token (V4) of proofs at `mint` in `unit`.
pub(crate) fn token_of(mint: &str, unit: &str, proofs: Vec<cashu::nuts::nut00::Proof>) -> Option<String> {
    use std::str::FromStr;
    let url = cashu::mint_url::MintUrl::from_str(mint).ok()?;
    let unit = cashu::nuts::CurrencyUnit::from_str(unit).ok()?;
    Some(cashu::nuts::nut00::Token::new(url, proofs, None, unit).to_string())
}

pub(crate) fn plain_token(mint: &str, unit: &str, proofs: &[PlainProof]) -> Option<String> {
    let ps: Vec<cashu::nuts::nut00::Proof> =
        proofs.iter().map(|p| serde_json::from_value(serde_json::json!({ "amount": p.amount, "id": p.id, "secret": p.secret, "C": p.c })).ok()).collect::<Option<_>>()?;
    token_of(mint, unit, ps)
}

fn settle(i: &Inner) -> Vec<Payment> {
    let j = i.journal.as_ref();
    let _view = ViewGuard::take(j);
    let now = i.now();
    let busy: HashSet<String> = i.taking().keys().cloned().collect();
    let before: HashMap<String, (String, String)> = rows(j).iter().map(|r| (r.id.clone(), (r.state().to_string(), r.why.clone()))).collect();

    // a sale paid twice: the extra one marked before anything is paid out
    mark_paid_twice(j);
    // 1. takes a crash or a lost answer left
    for row in rows(j).into_iter().filter(|r| !busy.contains(&r.sale)) {
        match row.step {
            Step::Planned => {
                update(j, &row.id, |w| {
                    w.step = Step::Failed;
                    w.why = "never asked to sign".into();
                });
            }
            Step::Signed => settle_signed(i, &row, now),
            Step::Returning => finish_return(i, &row, now, false),
            Step::Taking => crate::ecash::finish(i, &row),
            // ecash the mint signed without a proof that holds: its proofs asked again
            Step::Unproved if row.by == "card" => reprove_card(i, &row),
            Step::Unproved => crate::ecash::reprove(i, &row),
            _ => {}
        }
    }

    // 1a. reported losses, asked again when due: never final while the journal lives
    // (at most once a settle: one that became a loss in this settle waits for the next, so this settle's
    // second answer of the mint never undoes its first)
    let lost_before: HashSet<String> = before.iter().filter(|(_, (s, _))| s == "lost" || s == "spent-not-restored").map(|(id, _)| id.clone()).collect();
    for row in rows(j).into_iter().filter(|r| r.reported_loss() && r.by == "card" && !busy.contains(&r.sale) && lost_before.contains(&r.id)) {
        if due(now, row.recheck_last, row.recheck_tries, 3600, RECHECK_WAIT_MOST) {
            recheck_loss(i, &row, now);
        }
    }
    // 1b. claims: those whose pieces a payment of this journal spent, closed; the rest, the mint's word on their inputs
    close_claims_spent_by_ours(j, None);
    settle_claims(i, &busy, now);
    mark_paid_twice(j);
    // 1c. extra payments made back for the payer's card
    if i.options.return_extras {
        for row in rows(j).into_iter().filter(|r| r.step == Step::Held && !r.extra.is_empty() && r.delivery.is_none() && r.by == "card" && r.takes_pieces && !busy.contains(&r.sale)) {
            return_extra(i, &row, now);
        }
    }
    // 1d. pieces written on a card's word alone: confirmed once the mint says the card spent them
    for row in rows(j).into_iter().filter(|r| r.unconfirmed() > 0 && !busy.contains(&r.sale)) {
        confirm_by_mint(i, &row);
    }
    // 1b. change for the card whose signature came back with no proof that holds: asked again (NUT-09), a bounded number of times
    for row in rows(j).into_iter().filter(|r| !busy.contains(&r.sale) && r.change_sigs.iter().any(|c| c.bad && !c.written && !c.let_go && !c.given_up)) {
        retry_change_proofs(i, &row);
    }
    for row in rows(j).into_iter().filter(|r| !busy.contains(&r.sale) && r.owed.iter().any(|l| l.waiting() && l.pieces.iter().any(|p| p.bad && !p.written && p.asked < CHANGE_PROOF_ASKS))) {
        retry_lot_proofs(i, &row);
    }

    // 2. deliveries already set out, sent again with the same body
    for d in deliveries(j).into_iter().filter(|d| (d.state == "sending" || d.state == "refused") && delivery_due(d, now)) {
        deliver(i, d, now);
    }

    // 3. held payments with no delivery: grouped by mint and unit, delivered once they reach the least
    if let Ok(acc) = i.payout.accepts() {
        // a payment held for the payer (`extra`) is never paid out
        let waiting: Vec<PayRow> = rows(j).into_iter().filter(|r| r.step == Step::Held && r.delivery.is_none() && r.extra.is_empty() && !busy.contains(&r.sale)).collect();
        let mut groups: Vec<Vec<PayRow>> = Vec::new();
        let mut by: HashMap<(String, String), Vec<PayRow>> = HashMap::new();
        for r in waiting {
            if sale_row(j, &r.sale).and_then(|s| s.sale.splits).is_some() {
                groups.push(vec![r]);
            } else {
                by.entry((r.mint.clone(), r.unit.clone())).or_default().push(r);
            }
        }
        let mut keys: Vec<(String, String)> = by.keys().cloned().collect();
        keys.sort();
        for key in keys {
            let mut list = by.remove(&key).unwrap_or_default();
            list.sort_by_key(|r| r.at);
            let value: u64 = list.iter().map(|r| r.own_value()).sum();
            if value < acc.least.get(&key.1).copied().unwrap_or(0) {
                for r in &list {
                    if r.why != "under-least" {
                        update(j, &r.id, |w| w.why = "under-least".into());
                    }
                }
                continue;
            }
            // one delivery, or several when the pieces pass what one deposit takes
            let mut cur: Vec<PayRow> = Vec::new();
            for r in list {
                if !cur.is_empty() && cur.iter().map(|x| x.own.len()).sum::<usize>() + r.own.len() > PIECES_MOST {
                    groups.push(std::mem::take(&mut cur));
                }
                cur.push(r);
            }
            if !cur.is_empty() {
                groups.push(cur);
            }
        }
        for g in groups {
            if let Some(d) = set_out(i, &g, acc.to.as_deref()) {
                deliver(i, d, now);
            }
        }
    }

    /* Every payment whose state or why changed in this settle, and every held, non-extra payment with a
     * why (under-least, a delivery's failure) at every settle (the caller table §2, as card-ts reads it). */
    let held_waiting = |r: &PayRow| r.state() == "held" && r.extra.is_empty() && !r.why.is_empty();
    rows(j).iter().filter(|r| r.counts() && (held_waiting(r) || before.get(&r.id).map(|(s, w)| s != r.state() || *w != r.why).unwrap_or(true))).map(payment_of).collect()
}

/// `settle`'s part for what went onto a card on its word alone: the mint asked (NUT-07) whether each
/// piece is spent. Spent, the card had it: confirmed. Unspent says nothing here (the card may hold it
/// unspent); the card's next tap with the PIN looks.
fn confirm_by_mint(i: &Inner, row: &PayRow) {
    let j = i.journal.as_ref();
    let Some(keys) = row.plan.as_ref().map(|p| p.keys.clone()) else { return };
    let y = |secret: Result<String, String>| secret.ok().and_then(|s| cashu::dhke::hash_to_curve(s.as_bytes()).ok()).map(|y| y.to_hex());
    // (a lot's piece, or None for the card's own change; the change's index; the piece's Y)
    type Ask = (Option<(usize, usize)>, usize, String);
    let mut asks: Vec<Ask> = Vec::new();
    for (k, c) in row.change_sigs.iter().enumerate().filter(|(_, c)| c.written && !c.confirmed && !c.nonce.is_empty()) {
        if let Some(y) = y(keys.secret(&c.nonce)) {
            asks.push((None, k, y));
        }
    }
    for (k, l) in row.owed.iter().enumerate() {
        for (n, p) in l.pieces.iter().enumerate().filter(|(_, p)| p.written && !p.confirmed && !p.spent) {
            asks.push((Some((k, n)), 0, change::y_of(p, &l.keys)));
        }
    }
    if asks.is_empty() {
        return;
    }
    let client = i.mint(&row.mint);
    let ys: Vec<String> = asks.iter().map(|a| a.2.clone()).collect();
    let Ok(states) = client.check_state(&ys) else { return };
    update(j, &row.id, |w| {
        for (a, st) in asks.iter().zip(&states) {
            if st != "SPENT" {
                continue;
            }
            match a.0 {
                None => {
                    if let Some(c) = w.change_sigs.get_mut(a.1) {
                        c.confirmed = true;
                    }
                }
                Some((k, n)) => {
                    if let Some(p) = w.owed.get_mut(k).and_then(|l| l.pieces.get_mut(n)) {
                        p.confirmed = true;
                    }
                }
            }
        }
    });
}

/// `settle`'s part for claims: the mint's word on their inputs (NUT-07), asked of each mint for every
/// claim at once, 100 Ys a request. Only a claim whose inputs are all spent is decided (`states_say`):
/// our outputs restored, the payment is had (marked extra first where its sale was paid meanwhile); a
/// completed payment of this journal spent them, closed silently; otherwise, with nothing of this
/// journal still signing over them, `SpentElsewhere`, reported once. Any input unspent or pending, or the
/// mint silent: the claim stays, for ever (the card may hold its signature).
fn settle_claims(i: &Inner, busy: &HashSet<String>, now: u64) {
    let j = i.journal.as_ref();
    let mut by: BTreeMap<String, Vec<PayRow>> = BTreeMap::new();
    for r in rows(j).into_iter().filter(|r| r.claim() && r.plan.is_some() && !busy.contains(&r.sale)) {
        by.entry(r.mint.clone()).or_default().push(r);
    }
    let y = |s: &str| cashu::dhke::hash_to_curve(s.as_bytes()).map(|y| y.to_hex()).unwrap_or_default();
    for (mint, list) in by {
        let client = i.mint(&mint);
        let ys: Vec<Vec<String>> = list.iter().map(|r| r.plan.as_ref().map(|p| p.inputs.iter().map(|x| y(&x.secret)).collect()).unwrap_or_default()).collect();
        let all: Vec<String> = ys.concat();
        let mut states: HashMap<String, String> = HashMap::new();
        for chunk in all.chunks(100) {
            if let Ok(st) = client.check_state(chunk) {
                states.extend(chunk.iter().cloned().zip(st));
            }
        }
        for (row, ys) in list.into_iter().zip(ys) {
            let st: Vec<String> = ys.iter().map(|y| states.get(y).cloned().unwrap_or_default()).collect();
            if st.is_empty() || !st.iter().all(|s| s == "SPENT") {
                continue;
            }
            let outs = row.plan.as_ref().map(|p| swap_outs(&row, p, true)).unwrap_or_default();
            match states_say(j, &client, &row, &outs, &st) {
                MintSays::Ours(sigs) => {
                    // the swap landed (whoever sent it, with the card's signature): had, as if answered
                    update(j, &row.id, |w| {
                        w.step = Step::Signed;
                        w.recovered = true;
                    });
                    mark_extra(j, &row.id);
                    let Some(mut row) = get_row(j, &row.id) else { continue };
                    let (Ok(active), Some(plan)) = (keyset_of(&client, &row), row.plan.clone()) else { continue };
                    let _ = take_sigs(j, &client, &active, &mut row, &plan, sigs, now);
                }
                MintSays::Wait(_) => {}
                end => {
                    let mut row = row;
                    let _ = end_payment(j, &mut row, end, now);
                }
            }
        }
    }
}

/// `settle`'s part for a reported loss (`SpentNotRestored`, `Burned`), when due: the mint asked again.
/// The outputs' keyset listed active again (a `Burned` payment): the same signed swap sent. Every input
/// spent: our outputs asked back (NUT-09); restored, the payment is had (`held`, extra marked first);
/// spent by a completed payment of this journal, closed silently; else it stays, one ask counted. Every
/// input unspent (a `SpentNotRestored` one): back to the step it was in, a signed swap sent again at once.
/// Anything else (pending, a mix, the mint silent): it stays, one ask counted.
fn recheck_loss(i: &Inner, row: &PayRow, now: u64) {
    let j = i.journal.as_ref();
    let Some(plan) = row.plan.clone() else { return };
    let client = i.mint(&row.mint);
    let counted = |why: Option<&str>| {
        update(j, &row.id, |w| {
            w.recheck_tries = w.recheck_tries.saturating_add(1);
            w.recheck_last = now;
            if let Some(why) = why {
                w.why = why.into();
            }
        });
    };
    if row.step == Step::Burned {
        if let Ok(ks) = client.keysets() {
            if ks.iter().any(|k| k.id.to_string() == row.keyset && k.active) {
                let Some(mut w) = update(j, &row.id, |w| {
                    w.step = Step::Signed;
                    w.why = "the mint lists the keyset active again".into();
                    w.swap_tries = 0;
                    w.swap_last = 0;
                    w.recheck_tries = 0;
                    w.recheck_last = 0;
                }) else {
                    return;
                };
                mark_extra(j, &w.id);
                w = get_row(j, &w.id).unwrap_or(w);
                if let Ok(active) = keyset_of(&client, &w) {
                    let _ = card_swap(j, &client, &active, &mut w, now, false);
                }
                return;
            }
        }
        // another active keyset of the unit that has every output amount: the same signed swap posted under it
        if let Ok(list) = client.keysets_for(&row.unit, |_| false).map(|l| if rekeys_spent() { vec![] } else { l }) {
            if let Some(to) = rekey_to(row, &swap_outs(row, &plan, true), &list) {
                mark_extra(j, &row.id);
                let mut w = get_row(j, &row.id).unwrap_or_else(|| row.clone());
                if rekey(j, &mut w, &to).is_ok() {
                    w.recheck_tries = 0;
                    w.recheck_last = 0;
                    let _ = card_swap(j, &client, &to, &mut w, now, false);
                }
                return;
            }
        }
    }
    let ys: Vec<String> = plan.inputs.iter().filter_map(|p| cashu::dhke::hash_to_curve(p.secret.as_bytes()).ok()).map(|y| y.to_hex()).collect();
    let states = match client.check_state(&ys) {
        Ok(s) if s.len() == ys.len() && ys.len() == plan.inputs.len() && !s.is_empty() => s,
        _ => return counted(None),
    };
    let outs = swap_outs(row, &plan, true);
    if states.iter().all(|s| s == "SPENT") {
        match restore_sigs(&client, &outs) {
            Ok(Some(sigs)) => {
                update(j, &row.id, |w| {
                    w.step = Step::Signed;
                    w.recovered = w.recovered || w.signature.is_empty();
                    w.recheck_tries = 0;
                    w.recheck_last = 0;
                });
                mark_extra(j, &row.id);
                let Some(mut w) = get_row(j, &row.id) else { return };
                if let Ok(active) = keyset_of(&client, &w) {
                    let _ = take_sigs(j, &client, &active, &mut w, &plan, sigs, now);
                }
            }
            Ok(None) if spent_by_another(j, row) => {
                update(j, &row.id, |w| {
                    w.step = Step::Failed;
                    w.why = WHY_SPENT_BY_ANOTHER.into();
                });
            }
            Ok(None) if row.step == Step::Burned => {
                let mut w = row.clone();
                let _ = end_payment(j, &mut w, MintSays::SpentNotRestored, now);
            }
            _ => counted(None),
        }
        return;
    }
    if row.step == Step::SpentNotRestored && states.iter().all(|s| s == "UNSPENT") {
        // the mint shows the inputs unspent after all: the claim or the signed swap, as it was
        let back =
            row.prior.filter(|s| matches!(s, Step::SignAsked | Step::Released | Step::Unrecovered | Step::Signed)).unwrap_or(if row.signature.is_empty() { Step::Released } else { Step::Signed });
        let back = if back != Step::Signed && !row.signature.is_empty() { Step::Signed } else { back };
        let Some(mut w) = update(j, &row.id, |w| {
            w.step = back;
            w.prior = None;
            w.why = "the mint shows the pieces unspent again".into();
            w.recheck_tries = 0;
            w.recheck_last = 0;
            w.swap_tries = 0;
            w.swap_last = 0;
        }) else {
            return;
        };
        if back == Step::Signed {
            mark_extra(j, &w.id);
            w = get_row(j, &w.id).unwrap_or(w);
            if let Ok(active) = keyset_of(&client, &w) {
                let _ = card_swap(j, &client, &active, &mut w, now, false);
            }
        }
        return;
    }
    counted(None)
}

/// `settle`'s part for a signed swap not answered with our signatures: sent again (the same body) once
/// its wait is over, marked extra first where its sale was paid meanwhile.
fn settle_signed(i: &Inner, row: &PayRow, now: u64) {
    let j = i.journal.as_ref();
    mark_extra(j, &row.id);
    let Some(mut row) = get_row(j, &row.id).filter(|r| r.step == Step::Signed) else { return };
    let client = i.mint(&row.mint);
    let Ok(keysets) = client.keysets_for(&row.unit, |id| id == row.keyset) else { return };
    match keysets.into_iter().find(|k| k.id == row.keyset) {
        // its wait not over: only asked whether it landed (a restore), not sent again
        Some(ks) if !swap_due(&row, now) => {
            let Some(plan) = row.plan.clone() else { return };
            if let Ok(Some(sigs)) = restore_sigs(&client, &swap_outs(&row, &plan, true)) {
                let _ = take_sigs(j, &client, &ks, &mut row, &plan, sigs, now);
            }
        }
        Some(ks) => {
            let _ = card_swap(j, &client, &ks, &mut row, now, false);
        }
        None => {
            let outs = row.plan.as_ref().map(|p| swap_outs(&row, p, true)).unwrap_or_default();
            match mint_says(j, &client, &row, &outs) {
                MintSays::Ours(_) | MintSays::Wait(_) => {}
                MintSays::Rekey(to) => {
                    if rekey(j, &mut row, &to).is_ok() {
                        let _ = card_swap(j, &client, &to, &mut row, now, false);
                    }
                }
                end => {
                    let _ = end_payment(j, &mut row, end, now);
                }
            }
        }
    }
}

/// `settle`'s part for an extra payment (`Options.return_extras`, a card that takes pieces): its own
/// ecash swapped, in one swap at its mint, into pieces locked to the card's keys for the payment's date
/// (as a leftover is), the outputs journalled first (`Returning`), the input fee the holder's. The
/// answer is a lot owed to the card (`Returned`), written at its next tap with the PIN.
///
/// Not when the payment's date (the pieces' locktime) is within a day of now (`plan::ONLINE_MARGIN`):
/// every reader leaves out a dated piece less than a day ahead of its own clock, and the card reads no
/// dates, so such a piece would reach the card stale. It stays held, why `date-too-near`, for `export`.
/// Nor while the mint leaves out the keyset of one of its pieces: held, why `return-keyset-gone`.
fn return_extra(i: &Inner, row: &PayRow, now: u64) {
    let j = i.journal.as_ref();
    let Some(keys) = row.plan.as_ref().map(|p| p.keys.clone()) else { return };
    if keys.date != 0 && (keys.date as u64) < now.saturating_add(plan::ONLINE_MARGIN) {
        if row.why != EXTRA_DATE_NEAR {
            update(j, &row.id, |w| w.why = EXTRA_DATE_NEAR.into());
        }
        return;
    }
    // a return refused for good before: made again once its wait is over
    if !due(now, row.return_last, row.return_tries as u32, 60, SWAP_WAIT_MOST) {
        return;
    }
    let client = i.mint(&row.mint);
    let Ok(keysets) = client.keysets_for(&row.unit, |id| row.own.iter().any(|p| p.id == id)) else { return };
    let Some(active) = keysets.iter().filter(|k| k.active && !k.keys.is_empty()).max_by_key(|k| k.keys.len()).cloned() else { return };
    /* every piece's keyset, with its fee: one the mint left out (gone, or its keys not its own) is never a fee of 0,
     * which would ask too little and have the return refused. It waits, held, no ask counted, why
     * `return-keyset-gone`, for a later settle (or `export`) */
    let Some(ppks) = row.own.iter().map(|p| keysets.iter().find(|k| k.id == p.id).map(|k| k.input_fee_ppk)).collect::<Option<Vec<u64>>>() else {
        if row.why != EXTRA_KEYSET_GONE {
            update(j, &row.id, |w| w.why = EXTRA_KEYSET_GONE.into());
        }
        return;
    };
    let fee = crate::mint::input_fee(ppks);
    let value = row.own_value();
    if row.own.is_empty() || value <= fee {
        return;
    }
    let outs: Result<Vec<OwnOutput>, String> = crate::util::binary(value - fee, active.max_amount()).into_iter().map(|a| plan::card_output(a, &keys)).collect();
    let Ok(outs) = outs else { return };
    let set = update(j, &row.id, |w| {
        if w.step == Step::Held && w.delivery.is_none() && !w.extra.is_empty() {
            w.step = Step::Returning;
            if w.why == EXTRA_KEYSET_GONE {
                w.why.clear();
            }
            w.return_outputs = outs;
            w.return_fee = fee;
            w.return_keyset = active.id.clone();
        }
    });
    if let Some(row) = set.filter(|w| w.step == Step::Returning) {
        finish_return(i, &row, now, true);
    }
}

/// `Payment.why` of an extra payment not made back because its date is within a day of now.
pub const EXTRA_DATE_NEAR: &str = "date-too-near";
/// `Payment.why` of an extra payment not made back yet because the mint left out the keyset of one of its pieces
/// (it says the keyset is gone, or gives keys that are not its own): held, made back once the mint gives those keys,
/// or taken out by `export`.
pub const EXTRA_KEYSET_GONE: &str = "return-keyset-gone";

/// An extra's return refused for good with its inputs unspent and nothing restored: its outputs dropped,
/// held (extra) again, made again when next due, at the keyset then active.
fn return_refused(j: &dyn Journal, id: &str, now: u64, why: &str) {
    update(j, id, |w| {
        if w.step == Step::Returning {
            w.step = Step::Held;
            w.return_outputs.clear();
            w.return_fee = 0;
            w.return_keyset.clear();
            w.return_tries = w.return_tries.saturating_add(1);
            w.return_last = now;
            w.why = why.into();
        }
    });
}

/// The return swap of an extra payment, sent (or, after a lost answer, restored by its outputs first).
/// Refused for good (or its outputs' keyset no longer active) with its inputs all unspent and nothing
/// restored: made again later (`return_refused`).
fn finish_return(i: &Inner, row: &PayRow, now: u64, first: bool) {
    let j = i.journal.as_ref();
    let client = i.mint(&row.mint);
    let Ok(keysets) = client.keysets_for(&row.unit, |id| id == row.return_keyset) else { return };
    let ks = keysets.into_iter().find(|k| k.id == row.return_keyset);
    let outs: Vec<SignedOutput> = row.return_outputs.iter().map(|o| SignedOutput { id: row.return_keyset.clone(), amount: o.amount, b_: o.b_.clone() }).collect();
    let secrets: Vec<String> = row.own.iter().map(|p| p.secret.clone()).collect();
    let again = if first { None } else { restore_sigs(&client, &outs).ok().flatten() };
    let sendable = ks.as_ref().map(|k| k.active).unwrap_or(false);
    let sigs = match again {
        Some(s) => s,
        // its keyset retired or gone: nothing sent; if nothing of it landed, it is made again later
        None if !sendable => {
            // (a copy sent before is shown not to have landed: nothing restored, its inputs unspent)
            if first || all_unspent_secrets(&client, &secrets) {
                return_refused(j, &row.id, now, "return-keyset-retired");
            }
            return;
        }
        None => match client.swap_plain(&row.own, &outs) {
            Ok(s) if s.len() == outs.len() => s,
            Ok(_) => return,
            Err(MintError::Refused { code, detail, .. }) => match after_refusal(&client, &secrets, &outs, code, &detail, false) {
                AfterRefusal::Ours(s) => s,
                // the receiver's ecash spent by nothing of ours: gone, as a payout would say
                AfterRefusal::Refused { spent: true } => {
                    update(j, &row.id, |w| {
                        w.step = Step::Gone;
                        w.why = WHY_SPENT_ELSEWHERE.into();
                    });
                    return;
                }
                AfterRefusal::Refused { spent: false } => {
                    return_refused(j, &row.id, now, &detail);
                    return;
                }
                AfterRefusal::Wait => return,
            },
            Err(_) => match restore_sigs(&client, &outs) {
                Ok(Some(s)) => s,
                _ => return,
            },
        },
    };
    let Some(ks) = ks else { return };
    let Some(keys) = row.plan.as_ref().map(|p| p.keys.clone()) else { return };
    let pieces: Vec<change::CardPiece> = row.return_outputs.iter().zip(&sigs).map(|(o, s)| change::piece_of(o, s, &ks)).collect();
    let Some(mut lot) = change::locked_lot(pieces, &keys, now) else { return };
    lot.reason = change::REASON_EXTRA.into();
    update(j, &row.id, |w| {
        if w.step == Step::Returning {
            w.owed.push(lot);
            // its own ecash was the return swap's input: spent, the lot is the money now
            w.own.clear();
            w.step = Step::Returned;
            w.why = EXTRA_RETURNED.into();
        }
    });
}

/// Whether the mint says every one of these secrets' pieces is unspent (NUT-07).
fn all_unspent_secrets(client: &MintClient, secrets: &[String]) -> bool {
    let ys: Vec<String> = secrets.iter().filter_map(|s| cashu::dhke::hash_to_curve(s.as_bytes()).ok()).map(|y| y.to_hex()).collect();
    if ys.is_empty() || ys.len() != secrets.len() {
        return false;
    }
    client.check_state(&ys).map(|st| st.len() == ys.len() && st.iter().all(|s| s == "UNSPENT")).unwrap_or(false)
}

/// `Payment.why` of a `returned` extra payment.
pub const EXTRA_RETURNED: &str = "owed-to-card";

/// The card's own change whose signature was put apart (no proof, or one that did not read): asked of
/// the mint again by its B_ (NUT-09). One that now reads with its proof is owed to the card again. A
/// mint that answers and still gives no proof that holds is asked `CHANGE_PROOF_ASKS` times, then no
/// more: the change is `given_up`, counted in `Payment.unproved`.
fn retry_change_proofs(i: &Inner, row: &PayRow) {
    let j = i.journal.as_ref();
    let client = i.mint(&row.mint);
    let open = |c: &ChangeSig| c.bad && !c.written && !c.let_go && !c.given_up;
    let outs: Vec<SignedOutput> = row.change_sigs.iter().filter(|c| open(c)).map(|c| SignedOutput { id: row.keyset.clone(), amount: c.amount, b_: c.b_.clone() }).collect();
    let Ok(got) = client.restore(&outs) else { return };
    let by: HashMap<String, Value> = got.into_iter().collect();
    update(j, &row.id, |w| {
        for c in w.change_sigs.iter_mut().filter(|c| open(c)) {
            c.asked = c.asked.saturating_add(1);
            if c.asked >= CHANGE_PROOF_ASKS {
                c.given_up = true;
            }
            let read = by.get(&c.b_.to_ascii_lowercase()).and_then(|s| read_sig(s, &w.keyset, c.amount)).and_then(|s| s.dleq.clone().map(|d| (s.c.to_hex(), d.e.to_secret_hex(), d.s.to_secret_hex())));
            if let Some((c_, e, sv)) = read {
                c.c_ = c_;
                c.e = e;
                c.s = sv;
                c.bad = false;
            }
        }
    });
}

/// The leftover's pieces whose proof is missing or did not hold: asked of the mint again by their B_
/// (NUT-09). One that now comes with a proof that holds is written at the card's next tap with the PIN;
/// one still without is asked `CHANGE_PROOF_ASKS` times, then no more (`Payment.unproved`), still owed.
fn retry_lot_proofs(i: &Inner, row: &PayRow) {
    let j = i.journal.as_ref();
    let client = i.mint(&row.mint);
    /* each piece is asked, and checked, at its own keyset (`p.id`): an extra payment made back after the mint rotated
     * has its pieces at another keyset than the payment's `row.keyset` (H6) */
    let Ok(keysets) = client.keysets_for(&row.unit, |id| id == row.keyset || row.owed.iter().any(|l| l.pieces.iter().any(|p| p.id == id))) else { return };
    let open = |p: &change::CardPiece| p.bad && !p.written && p.asked < CHANGE_PROOF_ASKS;
    let mut asks: Vec<(usize, usize, OwnOutput, Keyset)> = Vec::new();
    for (k, l) in row.owed.iter().enumerate().filter(|(_, l)| l.waiting()) {
        for (n, p) in l.pieces.iter().enumerate().filter(|(_, p)| open(p)) {
            let id = if p.id.is_empty() { &row.keyset } else { &p.id };
            let Some(ks) = keysets.iter().find(|x| x.id == *id) else { continue };
            if let Some(o) = change::output_of(p, &l.keys) {
                asks.push((k, n, o, ks.clone()));
            }
        }
    }
    if asks.is_empty() {
        return;
    }
    let outs: Vec<SignedOutput> = asks.iter().map(|(_, _, o, ks)| SignedOutput { id: ks.id.clone(), amount: o.amount, b_: o.b_.clone() }).collect();
    let Ok(got) = client.restore(&outs) else { return };
    let by: HashMap<String, Value> = got.into_iter().collect();
    update(j, &row.id, |w| {
        for (k, n, o, ks) in &asks {
            let Some(p) = w.owed.get_mut(*k).and_then(|l| l.pieces.get_mut(*n)) else { continue };
            if !open(p) {
                continue;
            }
            p.asked = p.asked.saturating_add(1);
            if let Some(sig) = by.get(&o.b_.to_ascii_lowercase()) {
                let again = change::piece_of(o, sig, ks);
                if !again.bad {
                    p.c = again.c;
                    p.e = again.e;
                    p.s = again.s;
                    p.bad = false;
                }
            }
        }
        for l in w.owed.iter_mut().filter(|l| l.waiting()) {
            if l.state == "stuck" {
                // an earlier version's lot put apart: owed, its pieces unproved until proved
                l.state = "locked".into();
            }
            if !l.pieces.iter().any(|p| p.bad && !p.written) && l.why == change::UNPROVED {
                l.why.clear();
            }
        }
    });
}

/// A delivery for these payments, written to the journal before it is first sent.
fn set_out(i: &Inner, group: &[PayRow], to: Option<&str>) -> Option<DeliveryRow> {
    let j = i.journal.as_ref();
    let first = group.first()?;
    let proofs: Vec<PlainProof> = group.iter().flat_map(|r| r.own.clone()).collect();
    let value: u64 = proofs.iter().map(|p| p.amount).sum();
    let token = plain_token(&first.mint, &first.unit, &proofs)?;
    let sale = sale_row(j, &first.sale).map(|s| s.sale);
    let one_sale = group.iter().all(|r| r.sale == first.sale);
    // the destination goes into the delivery itself: the same delivery always makes the same body
    let splits = sale.as_ref().and_then(|s| s.splits.clone()).filter(|_| group.len() == 1).or_else(|| to.map(|to| vec![Split { to: to.to_string(), amount: value, fee: None, note: None }]));
    let amount = splits.as_ref().map(|s| s.iter().map(|x| x.amount).sum()).unwrap_or(value);
    let memo = if one_sale { sale.and_then(|s| s.memo) } else { None };
    let d = DeliveryRow {
        v: 2,
        delivery: Delivery { id: delivery_id(), mint: first.mint.clone(), unit: first.unit.clone(), amount, token, memo, splits },
        payments: group.iter().map(|r| r.id.clone()).collect(),
        state: "sending".into(),
        why: String::new(),
        reference: None,
        retry_at: 0,
        sent_at: 0,
        wait: 0,
    };
    // Claimed under ROWS, and only while no delivery has them: another `CashuCard` over the same journal
    // that set them out first keeps them, and this one sets out nothing.
    let _g = ROWS.lock().unwrap_or_else(|e| e.into_inner());
    let mut claimed = Vec::new();
    for r in group {
        let mut w = get_row(j, &r.id).filter(|w| w.step == Step::Held && w.delivery.is_none())?;
        w.delivery = Some(d.delivery.id.clone());
        w.why.clear();
        claimed.push(w);
    }
    put(j, format!("{DELIVERY_PREFIX}{}", d.delivery.id), &d).ok()?;
    for w in &claimed {
        let _ = put(j, format!("{ROW_PREFIX}{}", w.id), w);
    }
    Some(d)
}

/// Deliver once and write down what became of it. A payment's state only moves forward.
///
/// A payout's word about a delivery's pieces rather than the delivery itself (gone, or deposited
/// before under another delivery) is held against the mint (NUT-07), member by member: a member whose pieces are all spent takes that word; a member whose pieces are
/// all unspent goes back to held, out of this delivery (the engine never had them), to go again or be
/// exported; anything else (pending, the mint not answering) leaves the delivery unanswered, sent
/// again at the next `settle`.
fn deliver(i: &Inner, mut d: DeliveryRow, now: u64) {
    let j = i.journal.as_ref();
    let mut answer = i.payout.deliver(d.delivery.clone());
    let mut back: Vec<String> = Vec::new();
    {
        if let Delivered::Accepted { elsewhere: true, .. } | Delivered::Refused { gone: true, .. } = &answer {
            let why = match &answer {
                Delivered::Refused { why, .. } => why.clone(),
                _ => "already_deposited".to_string(),
            };
            match members_unspent(i, &d) {
                Some(unspent) => back = unspent,
                None => answer = Delivered::Later { why, retry_after: 0 },
            }
        }
    }
    let (state, why, reference, step) = match &answer {
        Delivered::Accepted { reference, .. } => ("delivered", String::new(), Some(reference.clone()), Some(Step::Delivered)),
        Delivered::Later { why, retry_after } => {
            let wait = (*retry_after).min(DELIVERY_WAIT_MOST);
            d.retry_at = now.saturating_add(wait);
            d.sent_at = now.max(1);
            d.wait = wait;
            ("sending", why.clone(), None, None)
        }
        Delivered::Refused { why, gone: true } => ("gone", why.clone(), None, Some(Step::Gone)),
        Delivered::Refused { why, gone: false } => ("refused", why.clone(), None, None),
    };
    if d.state == "delivered" && state != "delivered" {
        return;
    }
    let left_why = match &answer {
        Delivered::Refused { why, .. } => why.clone(),
        _ => "not-taken".to_string(),
    };
    for id in &back {
        update(j, id, |w| {
            w.delivery = None;
            w.why = left_why.clone();
        });
    }
    d.payments.retain(|p| !back.contains(p));
    if d.payments.is_empty() {
        j.remove(format!("{DELIVERY_PREFIX}{}", d.delivery.id));
        return;
    }
    d.state = state.into();
    d.why = why.clone();
    if reference.is_some() {
        d.reference = reference.clone();
    }
    let _ = put_delivery(j, &d);
    for id in &d.payments {
        update(j, id, |w| {
            if w.step != Step::Held {
                return;
            }
            if let Some(s) = step {
                w.step = s;
            }
            w.why = why.clone();
            if reference.is_some() {
                w.reference = reference.clone();
            }
        });
    }
}

/// The members of a delivery whose pieces the mint says are all unspent; None unless every member's
/// pieces are all spent or all unspent.
fn members_unspent(i: &Inner, d: &DeliveryRow) -> Option<Vec<String>> {
    let j = i.journal.as_ref();
    let members: Vec<PayRow> = d.payments.iter().filter_map(|id| get_row(j, id)).collect();
    let ys: Vec<Vec<String>> = members.iter().map(|r| r.own.iter().filter_map(|p| cashu::dhke::hash_to_curve(p.secret.as_bytes()).ok()).map(|y| y.to_hex()).collect()).collect();
    if members.len() != d.payments.len() || members.iter().zip(&ys).any(|(r, y)| y.is_empty() || y.len() != r.own.len()) {
        return None;
    }
    let all: Vec<String> = ys.concat();
    let states = i.mint(&d.delivery.mint).check_state(&all).ok()?;
    let mut at = 0;
    let mut back = Vec::new();
    for (r, y) in members.iter().zip(&ys) {
        let of = &states[at..at + y.len()];
        at += y.len();
        if of.iter().all(|s| s == "UNSPENT") {
            back.push(r.id.clone());
        } else if !of.iter().all(|s| s == "SPENT") {
            return None;
        }
    }
    Some(back)
}

/// Whether the mint says every piece of a payment's own ecash is unspent (NUT-07).
fn all_unspent(i: &Inner, row: &PayRow) -> bool {
    let ys: Vec<String> = row.own.iter().filter_map(|p| cashu::dhke::hash_to_curve(p.secret.as_bytes()).ok()).map(|y| y.to_hex()).collect();
    if ys.is_empty() || ys.len() != row.own.len() {
        return false;
    }
    i.mint(&row.mint).check_state(&ys).map(|st| st.len() == ys.len() && st.iter().all(|s| s == "UNSPENT")).unwrap_or(false)
}

/// An extra payment being made back (`Returning`), or made back and not yet tried on the card
/// (`Returned`), taken out by its payment id. Returning: its outputs asked back first (landed, it is
/// finished as returned, and taken out so); else, the mint showing its own ecash all unspent, the return is
/// voided and that ecash taken out. Returned: the extra lot's pieces, locked to the card's keys of the
/// payment's date, while none of them was tried or written.
fn export_extra(i: &Inner, row: &PayRow) -> Result<String, PayError> {
    let j = i.journal.as_ref();
    let now = i.now();
    let mut row = row.clone();
    if row.step == Step::Returning {
        finish_return(i, &row, now, false);
        row = get_row(j, &row.id).ok_or(PayError::Store)?;
        if row.step == Step::Returning {
            let client = i.mint(&row.mint);
            let secrets: Vec<String> = row.own.iter().map(|p| p.secret.clone()).collect();
            if !all_unspent_secrets(&client, &secrets) {
                return Err(PayError::NotHeld { state: row.state().into() });
            }
            let token = plain_token(&row.mint, &row.unit, &row.own).ok_or(PayError::Internal { detail: "the ecash would not make a token".into() })?;
            update(j, &row.id, |w| {
                w.step = Step::Exported;
                w.return_outputs.clear();
                w.return_keyset.clear();
                w.return_fee = 0;
                w.why = "taken out by hand".into();
            })
            .ok_or(PayError::Store)?;
            return Ok(token);
        }
        if row.step != Step::Returned {
            return Err(PayError::NotHeld { state: row.state().into() });
        }
    }
    let Some(k) = row.owed.iter().rposition(|l| l.reason == change::REASON_EXTRA) else { return Err(PayError::NotHeld { state: row.state().into() }) };
    let lot = &row.owed[k];
    if lot.pieces.iter().any(|p| p.tried || p.written) {
        return Err(PayError::NotHeld { state: row.state().into() });
    }
    let proofs: Option<Vec<cashu::nuts::nut00::Proof>> = lot
        .pieces
        .iter()
        .map(|p| {
            let secret = lot.keys.secret(&p.nonce).ok()?;
            serde_json::from_value(serde_json::json!({ "amount": p.amount, "id": p.id, "secret": secret, "C": p.c })).ok()
        })
        .collect();
    let token = proofs.and_then(|ps| token_of(&row.mint, &row.unit, ps)).ok_or(PayError::Internal { detail: "the pieces would not make a token".into() })?;
    update(j, &row.id, |w| {
        if let Some(k) = w.owed.iter().rposition(|l| l.reason == change::REASON_EXTRA) {
            w.owed.remove(k);
        }
        w.step = Step::Exported;
        w.why = "taken out by hand".into();
    })
    .ok_or(PayError::Store)?;
    Ok(token)
}

fn export(i: &Inner, id: &str) -> Result<String, PayError> {
    let j = i.journal.as_ref();
    let all = rows(j);
    if let Some(o) = older_rows(j).into_iter().find(|o| o.key == format!("{ROW_PREFIX}{id}") || o.key == format!("{OLD_ROW_PREFIX}{id}")) {
        return Err(match o.kind {
            RowKind::Older => PayError::OldJournal { what: o.what },
            RowKind::Damaged => PayError::DamagedRow { key: o.key },
        });
    }
    let row = match all.iter().find(|r| r.id == id) {
        Some(r) => r.clone(),
        None => {
            // a sale's id: only when it names one held payment
            let of: Vec<&PayRow> = all.iter().filter(|r| r.sale == id && r.step == Step::Held).collect();
            match of.len() {
                0 => return Err(PayError::NotFound { id: id.into() }),
                1 => of[0].clone(),
                _ => return Err(PayError::Ambiguous { id: id.into() }),
            }
        }
    };
    if row.step == Step::Returning || row.step == Step::Returned {
        return export_extra(i, &row);
    }
    // a held payment, or one whose ecash the mint signed without a proof that holds (taken out as it is)
    if !(row.step == Step::Held || (row.step == Step::Unproved && !row.own.is_empty())) {
        return Err(PayError::NotHeld { state: row.state().into() });
    }
    if let Some(did) = &row.delivery {
        match deliveries(j).into_iter().find(|d| d.delivery.id == *did) {
            /* A definite no: the payout kept nothing. Or sent and never answered, and the mint shows every
             * piece of every payment in the delivery unspent (H12; TS `membersUnspent`): the payout has taken none
             * of it. Either way the delivery is voided
             * in the journal first (its others wait again), then the payment is taken out. */
            Some(d) if d.state == "refused" || (d.state == "sending" && d.payments.iter().all(|p| all.iter().find(|r| r.id == *p).is_some_and(|r| all_unspent(i, r)))) => {
                j.remove(format!("{DELIVERY_PREFIX}{did}"));
                for p in &d.payments {
                    update(j, p, |w| w.delivery = None);
                }
            }
            _ => return Err(PayError::DeliveryUnanswered),
        }
    }
    let token = plain_token(&row.mint, &row.unit, &row.own).ok_or(PayError::Internal { detail: "the ecash would not make a token".into() })?;
    update(j, &row.id, |w| {
        w.step = Step::Exported;
        w.why = "taken out by hand".into();
    })
    .ok_or(PayError::Store)?;
    Ok(token)
}
