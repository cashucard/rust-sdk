//! The payer's side of a tap (PAYLOAD-SPEC.md section 4), as a session with frames in and out and no
//! radio: the app scans, links and moves the bytes; this keeps the rules. A Lightning wallet uses
//! `paid` and `gave_up`; a Cashu wallet may also answer the request with `send_ecash`.
//!
//! The rules it keeps so no wallet has to: one invoice per link (a different later one ends the link
//! and is never shown), a day's memory of what was paid by tap, `paid` only for the link's own
//! invoice, a gave-up word cut to fit its 252 bytes, and a link ended by any message out of place.

use std::sync::{Arc, Mutex};

use super::crypto::{self, RESULT_SIZE};
use super::session::{kind, Role, Session, Step};
use crate::json::{self, Value};
use crate::payload::{self, Offer, OfferError, OFFER_DEPTH};

/// How long a payer remembers an invoice it paid by tap, in seconds.
pub const PAID_MEMORY_SECS: u64 = 24 * 3600;
/// How long a payer waits for an invoice by M11 when the offer had none, in seconds.
pub const INVOICE_WAIT_SECS: u64 = 5;

pub const SAID_DISAGREE: &str = "The two amounts in this offer do not agree.";
pub const SAID_UPDATE: &str = "This wallet cannot read that offer; one of the two phones needs an update.";
pub const SAID_UNREADABLE: &str = "This wallet cannot read that offer.";
pub const SAID_LIGHTNING_ONLY: &str = "This wallet pays by Lightning only.";
pub const SAID_CHANGED: &str = "The other phone changed its invoice; tap again.";
/// How long a payer waits for the receiver's word on ecash it sent (M6), in seconds: past it, `tick`
/// answers 504 itself (the receiver's own clock is 25 s).
pub const RESULT_WAIT_SECS: u64 = 30;
/// The payer's own 504, its clock past `RESULT_WAIT_SECS`.
pub const SAID_NO_RESULT: &str = "The other phone did not answer in time. The payment may have landed. Swap your pieces back to yourself before paying another way.";
/// A receiver's word that does not read as a status (missing, or past 599): taken as 504.
pub const SAID_BAD_RESULT: &str = "The other phone's answer does not read. The payment may have landed. Swap your pieces back to yourself before paying another way.";

/// The payment hashes this phone paid by tap, kept a day. One per app, shared by every tap.
#[derive(Default)]
pub struct PaidMemory {
    paid: Mutex<Vec<(String, u64)>>,
}

impl PaidMemory {
    pub fn new() -> Arc<Self> {
        Arc::new(PaidMemory::default())
    }
    pub fn remember(&self, hash: &str, now: u64) {
        let mut p = self.paid.lock().unwrap();
        p.retain(|(_, at)| now.saturating_sub(*at) < PAID_MEMORY_SECS);
        p.push((hash.to_string(), now));
    }
    pub fn knows(&self, hash: &str, now: u64) -> bool {
        self.paid.lock().unwrap().iter().any(|(h, at)| h == hash && now.saturating_sub(*at) < PAID_MEMORY_SECS)
    }
}

/// Why a link ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    Paid,
    GaveUp,
    /// This phone paid that invoice already: the paid word went again, nothing was shown.
    AlreadyPaid,
    /// A different invoice came on the same link: nothing was paid, and the person taps again.
    InvoiceChanged,
    /// No invoice in the offer and none will come.
    LightningOnly,
    /// The offer was refused (it says why to the receiver).
    BadOffer(OfferError),
    /// A message out of place, or one that would not open.
    Broken(String),
    OtherVersion(u8),
    Stopped,
}

impl Ended {
    pub fn name(&self) -> &'static str {
        match self {
            Ended::Paid => "paid",
            Ended::GaveUp => "gaveUp",
            Ended::AlreadyPaid => "alreadyPaid",
            Ended::InvoiceChanged => "invoiceChanged",
            Ended::LightningOnly => "lightningOnly",
            Ended::BadOffer(_) => "badOffer",
            Ended::Broken(_) => "broken",
            Ended::OtherVersion(_) => "otherVersion",
            Ended::Stopped => "stopped",
        }
    }
}

/// What the payer tells the wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The four digits.
    Code(String),
    /// The offer to show, once per link.
    Offer(Offer),
    /// The receiver's word on ecash sent (M6).
    Result {
        status: u16,
        why: Option<String>,
    },
    /// Change for an overpayment, locked to the key the wallet sent (M7). Answer with `kept_change`.
    Change(String),
    Ended(Ended),
}

/// What one step gives: messages to put on the wire (kind ‖ body, not yet framed), in order, and events.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Out {
    pub send: Vec<Vec<u8>>,
    pub events: Vec<Event>,
}

pub struct TapPayer {
    session: Session,
    memory: Arc<PaidMemory>,
    /// This wallet can pay a request with ecash.
    ecash: bool,
    offer: Option<Offer>,
    shown: bool,
    sent_ecash: bool,
    ended: Option<Ended>,
    /// the key the ecash sent named for change: change locked to anything else is never passed on
    change_key: Option<String>,
    /// the receiver's word on the ecash was had (or this payer's own clock answered)
    result_heard: bool,
    /// when the wait for that word ends (seconds), set by `send_ecash_at` or the first `tick` after a send
    result_by: Option<u64>,
}

/// The gave-up word: control characters dropped, cut at a character's edge until the text is at most 252 bytes.
pub fn gave_up_text(sentence: &str) -> String {
    let mut s: Vec<char> = sentence.chars().filter(|c| !c.is_control()).collect();
    loop {
        let text: String = s.iter().collect();
        let word = format!("{{\"gaveUp\":{}}}", json::quote(&text));
        if word.len() <= RESULT_SIZE - 4 || s.is_empty() {
            return word;
        }
        s.pop();
    }
}

/// The paid word: the last 16 characters of the invoice, lower case.
pub fn paid_text(invoice: &str) -> String {
    let inv = invoice.to_ascii_lowercase();
    let tail = &inv[inv.len().saturating_sub(16)..];
    format!("{{\"paid\":{{\"tail\":{}}}}}", json::quote(tail))
}

impl TapPayer {
    /// A payer for one link to the receiver advertising `service`. `ecash`: this wallet can pay a request.
    pub fn new(service: [u8; 16], memory: Arc<PaidMemory>, ecash: bool) -> Self {
        Self::with_session(Session::new(Role::Payer, service), memory, ecash)
    }

    /// For the document's vectors: fixed keys.
    pub fn with_session(session: Session, memory: Arc<PaidMemory>, ecash: bool) -> Self {
        TapPayer { session, memory, ecash, offer: None, shown: false, sent_ecash: false, ended: None, change_key: None, result_heard: false, result_by: None }
    }

    /// M1, the first word.
    pub fn start(&self) -> Vec<u8> {
        self.session.begin()
    }

    pub fn code(&self) -> Option<String> {
        self.session.code()
    }

    pub fn ended(&self) -> Option<&Ended> {
        self.ended.as_ref()
    }

    fn end(&mut self, out: &mut Out, why: Ended) {
        if self.ended.is_none() {
            self.ended = Some(why.clone());
            out.events.push(Event::Ended(why));
        }
    }

    fn word(&mut self, out: &mut Out, text: &str) {
        if let Some(m) = self.session.seal_text(kind::WORD, text.as_bytes(), RESULT_SIZE) {
            out.send.push(m);
        }
    }

    fn refuse(&mut self, out: &mut Out, sentence: &str, why: Ended) {
        let t = gave_up_text(sentence);
        self.word(out, &t);
        self.end(out, why);
    }

    /// The offer as it now stands has an invoice: say paid again if it was paid, else show it once.
    fn show(&mut self, out: &mut Out, now: u64) {
        let Some(o) = self.offer.clone() else { return };
        if let Some(inv) = &o.invoice {
            if self.memory.knows(&memory_key(inv), now) {
                let t = paid_text(inv);
                self.word(out, &t);
                self.end(out, Ended::AlreadyPaid);
                return;
            }
        }
        if !self.shown && (o.invoice.is_some() || (self.ecash && o.asked.is_some())) {
            self.shown = true;
            out.events.push(Event::Offer(o));
        }
    }

    /// One whole message off the wire (kind ‖ body).
    pub fn received(&mut self, msg: &[u8], now: u64) -> Out {
        let mut out = Out::default();
        if self.ended.is_some() {
            return out;
        }
        let k = msg.first().copied();
        let step = self.session.received(msg);
        match step {
            Step::Send(m) => {
                out.send.push(m);
                if let Some(c) = self.session.code() {
                    out.events.push(Event::Code(c));
                }
            }
            Step::OtherVersion { theirs, .. } => self.end(&mut out, Ended::OtherVersion(theirs)),
            Step::Offer(bytes) => {
                if self.offer.is_some() {
                    self.end(&mut out, Ended::Broken("a second offer".into()));
                    return out;
                }
                match payload::parse_offer_bytes(&bytes) {
                    Ok(o) => {
                        let lightning_only = o.invoice.is_none() && !(self.ecash && o.asked.is_some());
                        let up = o.up;
                        self.offer = Some(o);
                        if lightning_only && up == Some(false) {
                            self.refuse(&mut out, SAID_LIGHTNING_ONLY, Ended::LightningOnly);
                        } else {
                            self.show(&mut out, now);
                        }
                    }
                    Err(e) => {
                        let said = match e {
                            OfferError::AmountsDisagree => SAID_DISAGREE,
                            OfferError::WrongVersion => SAID_UPDATE,
                            _ => SAID_UNREADABLE,
                        };
                        self.refuse(&mut out, said, Ended::BadOffer(e));
                    }
                }
            }
            Step::Terms(bytes) => {
                let Some(o) = self.offer.clone() else {
                    self.end(&mut out, Ended::Broken("terms before an offer".into()));
                    return out;
                };
                // an M11 that does not read, or holds no invoice, is opened, counted and passed over
                let Some(inv) = json::read(&bytes, OFFER_DEPTH).as_ref().and_then(|v| v.get("inv")).and_then(Value::as_str).map(str::to_string) else {
                    return out;
                };
                match &o.invoice {
                    Some(have) if *have == inv => {}
                    Some(_) => self.refuse(&mut out, SAID_CHANGED, Ended::InvoiceChanged),
                    // an ecash payer already shown the request: an invoice now is not this link's to pay
                    None if self.shown => {}
                    None => match payload::join_invoice(&o, &inv) {
                        Ok(joined) => {
                            self.offer = Some(joined);
                            self.show(&mut out, now);
                        }
                        Err(OfferError::AmountsDisagree) => self.refuse(&mut out, SAID_DISAGREE, Ended::BadOffer(OfferError::AmountsDisagree)),
                        Err(e) => self.refuse(&mut out, SAID_UNREADABLE, Ended::BadOffer(e)),
                    },
                }
            }
            Step::Result(text) if self.sent_ecash && k == Some(kind::RESULT) => {
                if self.result_heard {
                    return out;
                }
                self.result_heard = true;
                let v = json::read(text.as_bytes(), OFFER_DEPTH);
                // a status past a u16, or not a status at all, is no answer: 504, never read as another code
                match v.as_ref().and_then(|v| v.get("code")).and_then(Value::as_u64).filter(|c| (100..=599).contains(c)) {
                    Some(status) => {
                        let why = v.as_ref().and_then(|v| v.get("why")).and_then(Value::as_str).map(str::to_string);
                        out.events.push(Event::Result { status: status as u16, why });
                    }
                    None => {
                        out.events.push(Event::Result { status: 504, why: Some(SAID_BAD_RESULT.into()) });
                        self.end(&mut out, Ended::Broken("a result that does not read".into()));
                    }
                }
            }
            // change is passed on only locked wholly to the key the payment named; anything else is dropped
            Step::Change(token) if self.sent_ecash => {
                if self.change_key.as_deref().map(|k| super::receiver::locked_to(&token, k)).unwrap_or(false) {
                    out.events.push(Event::Change(token));
                }
            }
            Step::Stop(why) => self.end(&mut out, Ended::Broken(why)),
            other => self.end(&mut out, Ended::Broken(format!("{other:?} where it does not belong"))),
        }
        out
    }

    /// The offer had no invoice and none came by M11 in `INVOICE_WAIT_SECS`.
    pub fn no_invoice_in_time(&mut self) -> Out {
        let mut out = Out::default();
        if self.ended.is_none() && !self.shown {
            self.refuse(&mut out, SAID_LIGHTNING_ONLY, Ended::LightningOnly);
        }
        out
    }

    /// The wallet paid the link's invoice: the paid word. None (nothing sent) for any other invoice.
    pub fn paid(&mut self, invoice: &str, now: u64) -> Option<Out> {
        let mine = self.offer.as_ref().and_then(|o| o.invoice.clone())?;
        if self.ended.is_some() || !mine.eq_ignore_ascii_case(invoice.trim()) {
            return None;
        }
        let mut out = Out::default();
        self.memory.remember(&memory_key(&mine), now);
        let t = paid_text(&mine);
        self.word(&mut out, &t);
        self.end(&mut out, Ended::Paid);
        Some(out)
    }

    /// The wallet will not pay: one plain sentence, cut to fit.
    pub fn gave_up(&mut self, sentence: &str) -> Out {
        let mut out = Out::default();
        if self.ended.is_none() {
            self.refuse(&mut out, sentence, Ended::GaveUp);
        }
        out
    }

    /// A Cashu wallet pays the request: the payment (NUT-18, with `changeTo`), sealed in one message
    /// or, past 48 KB, as its size, its parts and its last part. None when it cannot be sent.
    pub fn send_ecash(&mut self, payment: &str) -> Option<Out> {
        self.send_ecash_inner(payment, None)
    }

    /// `send_ecash` with the clock (seconds): the wait for the receiver's word starts now.
    pub fn send_ecash_at(&mut self, payment: &str, now: u64) -> Option<Out> {
        self.send_ecash_inner(payment, Some(now))
    }

    /// The payer's own clock (call it about once a second while a link stands): ecash sent with no word
    /// from the receiver within `RESULT_WAIT_SECS` is answered 504 here (once), and the link ends.
    pub fn tick(&mut self, now: u64) -> Out {
        let mut out = Out::default();
        if !self.sent_ecash || self.result_heard || self.ended.is_some() {
            return out;
        }
        let by = *self.result_by.get_or_insert(now.saturating_add(RESULT_WAIT_SECS));
        if now >= by {
            self.result_heard = true;
            out.events.push(Event::Result { status: 504, why: Some(SAID_NO_RESULT.into()) });
            self.end(&mut out, Ended::Broken("no result in time".into()));
        }
        out
    }

    fn send_ecash_inner(&mut self, payment: &str, now: Option<u64>) -> Option<Out> {
        if self.ended.is_some() || self.sent_ecash || !self.ecash || self.offer.as_ref()?.asked.is_none() {
            return None;
        }
        let body = payment.as_bytes();
        if body.len() > crypto::MOST_PAYMENT_TOTAL {
            return None;
        }
        let mut out = Out::default();
        if body.len() + 4 <= crypto::MOST_PAYMENT {
            out.send.push(self.session.seal_payment(kind::PAYMENT, body)?);
        } else {
            out.send.push(self.session.seal_text(kind::PAYMENT_SIZE, body.len().to_string().as_bytes(), RESULT_SIZE)?);
            let parts: Vec<&[u8]> = body.chunks(crypto::PART_BODY).collect();
            for (i, p) in parts.iter().enumerate() {
                let k = if i + 1 == parts.len() { kind::PAYMENT } else { kind::PAYMENT_PART };
                out.send.push(self.session.seal_payment(k, p)?);
            }
        }
        self.sent_ecash = true;
        self.change_key = super::receiver::change_key_of(payment);
        self.result_by = now.map(|n| n.saturating_add(RESULT_WAIT_SECS));
        Some(out)
    }

    /// The wallet has the change written down (M8).
    pub fn kept_change(&mut self) -> Option<Vec<u8>> {
        self.session.seal_text(kind::CHANGE_TAKEN, b"kept", RESULT_SIZE)
    }

    /// Let the link go.
    pub fn stop(&mut self) -> Out {
        let mut out = Out::default();
        self.end(&mut out, Ended::Stopped);
        out
    }
}

/// What the memory keeps of an invoice: its payment hash, or the invoice itself when it names none (as the Swift and
/// Kotlin payers keep it).
fn memory_key(invoice: &str) -> String {
    payload::payment_hash(invoice).unwrap_or_else(|| format!("invoice:{}", invoice.to_ascii_lowercase()))
}
