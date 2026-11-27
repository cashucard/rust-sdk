//! cashucard: the card (card software 3.x: 3.0 and 3.1) and phone taps in any wallet.
//!
//! - `payload` (always): the offer a receiver sends and its BIP-321 link (PAYLOAD-SPEC.md).
//! - `tap` (feature `tap`): both sides of the Bluetooth tap, as sessions with frames in and out.
//! - the rest (feature `card`, the default): the card's pieces or a phone's ecash taken in one swap at its
//!   mint, the change made by the card or locked to the payer in that swap, and the ecash then paid out by
//!   a `Payout`: an engine, or the wallet itself. No melt is made here.
//!
//! The card protocol is the Cashu card protocol 3.0 (major `03`): a card of an earlier major is refused at
//! SELECT as an older card. Radios, storage, the clock and the screen are the platform's, behind traits.
//!
//! **A card can be loaded by anyone who has its PIN, without teaching it anything.** The card checks no
//! mint's signature when it takes a piece, and takes pieces under keysets it was never taught. A piece
//! on a card is therefore not money until it is checked: this crate counts and pays with a piece only
//! once the mint's proof kept with it holds against the mint's own keys and the mint says it is unspent
//! (`CardOffer::left_out` is what it left out). Do not conclude that a piece is money because the card
//! holds it, that a keyset in its table is the mint's, that the card's owner put it there, or that a card
//! holding pieces under a keyset never taught was tampered with (older wallets load that way).

#[cfg(feature = "card")]
uniffi::setup_scaffolding!();

pub mod json;
pub mod payload;
pub mod util;

pub use payload::{build_offer, link_to_offer, offer_to_link, parse_offer, Asked, Offer, OfferError, OfferParts};

#[cfg(feature = "tap")]
pub mod tap;

#[cfg(feature = "card")]
pub mod apdu;
#[cfg(feature = "card")]
pub mod card;
#[cfg(feature = "card")]
pub mod change;
#[cfg(feature = "card")]
pub mod ecash;
#[cfg(feature = "card")]
pub mod header;
#[cfg(feature = "card")]
pub mod keys;
#[cfg(feature = "card")]
pub mod mint;
#[cfg(feature = "card")]
pub mod parse;
#[cfg(feature = "card")]
pub mod pay;
#[cfg(feature = "card")]
pub mod payout;
#[cfg(feature = "card")]
pub mod pin;
#[cfg(feature = "card")]
pub mod plan;
#[cfg(feature = "card")]
pub mod secret;
#[cfg(feature = "card")]
pub mod traits;

#[cfg(feature = "card")]
pub use pay::*;
#[cfg(feature = "card")]
pub use payout::*;
#[cfg(feature = "card")]
pub use traits::*;

#[cfg(feature = "wasm")]
mod wasm;

/// The crate's version and the wire versions it speaks.
#[cfg_attr(feature = "card", uniffi::export)]
pub fn cashu_card_version() -> String {
    format!("{} (payload 2, tap wire 3, card software 3.x: 3.0, 3.1)", env!("CARGO_PKG_VERSION"))
}
