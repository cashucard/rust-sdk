//! The Bluetooth tap to pay (PAYLOAD-SPEC.md and the tap's own document): the crypto, a session for
//! either role, the payer's rules and the receiver's GATT logic.

pub mod crypto;
pub mod payer;
pub mod receiver;
pub mod session;
