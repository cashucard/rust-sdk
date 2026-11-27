//! The payout: one interface, two kinds (API.md section 7). After the take the receiver holds its own
//! ecash; a payout places it.
//!
//! - *engine*: an Ecash Engine's `POST /v1/deposit` (ENGINE-API version 2), which pays the wallet's
//!   node, a Lightning address or an Ecash ID. Made here by `engine_payout`.
//! - *wallet*: the app keeps the ecash itself (it is a Cashu wallet). Made here by `wallet_payout`.
//!
//! `deliver` may be called any number of times with the same `Delivery`; the same `id` never pays
//! twice. The engine kind keeps that by sending the same body with the same idempotency key, so a
//! repeat is also the status call.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::json::{self, Value};
use crate::traits::{HttpFetch, HttpRequest, ReqwestFetch};

/// What a payout takes. Amounts are in each unit (sats, or cents).
#[derive(Debug, Clone, PartialEq, Eq, Default, uniffi::Record)]
pub struct Accepts {
    pub mints: Vec<String>,
    /// mint → its units
    pub units: HashMap<String, Vec<String>>,
    /// unit → what held payments wait for before they go as one delivery (absent: none wait)
    pub least: HashMap<String, u64>,
    /// unit → the most that may wait
    pub most: HashMap<String, u64>,
    /// Set when this payout can place nothing now: the sentence the owner reads.
    pub refuse: Option<String>,
    /// The one split this payout names for a delivery that carries none (an engine's `to`). It is
    /// written into each delivery as it is set out, so a later change of the payout's settings never
    /// changes the body of a delivery already sent.
    pub to: Option<String>,
    /// An engine's: the kinds of split it pays (`cashuid`, `address`, `node`).
    pub kinds: Vec<String>,
    /// An engine's: the least of a Lightning split, in the sale's unit.
    pub lightning_min: u64,
}

/// The most splits a deposit names.
pub const SPLITS_MOST: usize = 20;
/// The most a memo or a note may be, as the engine counts: UTF-16 code units.
pub const TEXT_MOST: usize = 140;

/// A text's length as the engine counts it (JavaScript's `length`): a character outside the basic
/// plane is two.
pub fn text_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// What kind of payee a split names, read as the engine reads it.
pub fn kind_of(to: &str) -> &'static str {
    let t = to.trim();
    if t == "node" {
        "node"
    } else if t.contains('@') {
        "address"
    } else {
        "cashuid"
    }
}

/// Why an engine's deposit would refuse these splits (ENGINE-API 2.1 sections 1 and 3), in words,
/// or None: checked when the sale opens, so no money is taken for a deposit that cannot be made.
/// Without the payout's terms only what needs none is checked. Amounts and their sum are the caller's.
pub fn splits_problem(splits: &[Split], a: Option<&Accepts>) -> Option<String> {
    if splits.len() > SPLITS_MOST {
        return Some(format!("a sale has at most {SPLITS_MOST} splits"));
    }
    for (i, x) in splits.iter().enumerate() {
        if x.fee.as_deref().map(|f| f != "shop" && f != "payee").unwrap_or(false) {
            return Some(format!("split {i}: fee is shop or payee"));
        }
        if x.note.as_deref().map(|n| text_len(n) > TEXT_MOST).unwrap_or(false) {
            return Some(format!("split {i}: a note is at most {TEXT_MOST} characters"));
        }
        let Some(a) = a else { continue };
        let kind = kind_of(&x.to);
        if !a.kinds.iter().any(|k| k == kind) {
            return Some(match kind {
                "node" => format!("split {i} names the node, and the engine has no node"),
                "address" => format!("split {i}: the engine does not pay to a Lightning address"),
                _ => format!("split {i}: the engine does not pay to an Ecash ID"),
            });
        }
        if kind != "cashuid" && x.amount < a.lightning_min {
            return Some(format!("split {i} is paid by Lightning and is under the engine's least of {}", a.lightning_min));
        }
    }
    None
}

/// One share of a delivery, passed to the engine untouched (the first is the rest share).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct Split {
    pub to: String,
    pub amount: u64,
    /// `shop` (the default) or `payee`: who bears this share's fees
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// What is handed to a payout: one token of one mint and unit, under an id the journal made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct Delivery {
    /// `fx-` and 26 base32 letters: random, never the sale's id
    pub id: String,
    pub mint: String,
    pub unit: String,
    /// what the delivery is for: the splits' sum, or the token's value when it names none
    pub amount: u64,
    /// one `cashuB` token
    pub token: String,
    pub memo: Option<String>,
    pub splits: Option<Vec<Split>>,
}

/// What became of one delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Enum)]
pub enum Delivered {
    /// The payout has it; `reference` is its own name for it (the engine's pay id). `elsewhere`: the
    /// payout names a deposit it took before under another delivery (`already_deposited`), so it
    /// speaks of pieces, not of this delivery: the library holds it against the mint, member by member.
    /// (Named `Delivered` before 0.5.0: a variant named as its enum does not compile in Kotlin.)
    Accepted { reference: String, elsewhere: bool },
    /// Not now; asked again at the next `settle` (not before `retry_after` seconds when it is set).
    Later { why: String, retry_after: u64 },
    /// Refused. `gone`: the ecash is spent elsewhere and nothing is left to deliver; else it stays
    /// held and is offered again at each `settle`, since the owner can mend the payout's settings.
    Refused { why: String, gone: bool },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum PayoutError {
    #[error("the payout did not answer: {why}")]
    Silent { why: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for PayoutError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        PayoutError::Silent { why: e.reason }
    }
}

/// Where the receiver's ecash goes after the take.
#[uniffi::export(with_foreign)]
pub trait Payout: Send + Sync {
    /// "engine" or "wallet".
    fn kind(&self) -> String;
    fn accepts(&self) -> Result<Accepts, PayoutError>;
    fn deliver(&self, delivery: Delivery) -> Delivered;
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum KeepError {
    #[error("{why}")]
    NotKept { why: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for KeepError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        KeepError::NotKept { why: e.reason }
    }
}

/// A Cashu wallet's own store: `keep` returns only once the token is where the wallet's backup
/// reaches, and answers at once, storing nothing twice, for a delivery id it has kept before.
#[uniffi::export(with_foreign)]
pub trait Keep: Send + Sync {
    fn keep(&self, delivery: Delivery) -> Result<(), KeepError>;
}

// ---------------------------------------------------------------- kind wallet

struct WalletPayout {
    mints: Vec<String>,
    keep: Arc<dyn Keep>,
}

/// A payout of the kind *wallet*: the app keeps the ecash. Takes `mints` in sats and in dollars, with no least.
#[uniffi::export]
pub fn wallet_payout(mints: Vec<String>, keep: Arc<dyn Keep>) -> Arc<dyn Payout> {
    Arc::new(WalletPayout { mints: mints.iter().map(|m| norm(m)).collect(), keep })
}

impl Payout for WalletPayout {
    fn kind(&self) -> String {
        "wallet".into()
    }
    fn accepts(&self) -> Result<Accepts, PayoutError> {
        Ok(Accepts { mints: self.mints.clone(), units: self.mints.iter().map(|m| (m.clone(), vec!["sat".to_string(), "usd".to_string()])).collect(), ..Default::default() })
    }
    fn deliver(&self, delivery: Delivery) -> Delivered {
        let id = delivery.id.clone();
        match self.keep.keep(delivery) {
            Ok(()) => Delivered::Accepted { reference: id, elsewhere: false },
            Err(e) => Delivered::Later { why: e.to_string(), retry_after: 0 },
        }
    }
}

// ---------------------------------------------------------------- kind engine

/// How long an engine's `/v1/info` is kept.
pub const ACCEPTS_KEPT_SECS: u64 = 600;
/// How soon an answer with a mint of no units (the engine has not yet fetched that mint's keysets) is asked again:
/// not sooner, so an engine that stays that way is not hammered.
pub const ACCEPTS_RETRY_SECS: u64 = 5;
/// How long a deposit is given.
pub const DEPOSIT_WAIT_SECS: u32 = 45;
/// Why an engine at a url that is not https is never asked (`Delivered::Later`'s why, `PayoutError::Silent`'s).
pub const ENGINE_NOT_HTTPS: &str = "engine-not-https";

pub struct EnginePayout {
    url: String,
    /// the url is one the engine may be reached at (`pay::mint_reach` with no .onion over http): https, or
    /// the loopback over http in a test build. Otherwise nothing is ever sent to it.
    reach: bool,
    token: String,
    to: String,
    least: HashMap<String, u64>,
    most: HashMap<String, u64>,
    fetch: Arc<dyn HttpFetch>,
    /// when it was asked, what was answered, and whether every accepted mint had units
    kept: Mutex<Option<(u64, Accepts, bool)>>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

/// A payout of the kind *engine*. `url` reaches the engine's `/v1/deposit` and `/v1/info` (the engine
/// itself on a server; a pass-through on the wallet's own backend from a phone); `token` goes as
/// `Authorization: Bearer`; `to` is the one split of every delivery: `node`, a Lightning address or
/// an Ecash ID. `least` and `most` are per unit (neither the sat nor the cent least is under
/// the engine's `lightning_min` when `to` is paid by Lightning).
///
/// `url` must be https (an .onion included). Any other is refused at use, before anything is sent, whatever
/// `http` the app passes: `accepts` answers `PayoutError::Silent` and a delivery `Later` with why
/// `engine-not-https`, so the ecash stays held. The crate's own client (`http` None) follows no redirect and
/// speaks https only.
#[uniffi::export]
pub fn engine_payout(url: String, token: String, to: String, least: HashMap<String, u64>, most: HashMap<String, u64>, http: Option<Arc<dyn HttpFetch>>) -> Arc<dyn Payout> {
    Arc::new(EnginePayout::new(&url, &token, &to, least, most, http))
}

impl EnginePayout {
    pub fn new(url: &str, token: &str, to: &str, least: HashMap<String, u64>, most: HashMap<String, u64>, http: Option<Arc<dyn HttpFetch>>) -> Self {
        let url = url.trim().trim_end_matches('/').to_string();
        EnginePayout {
            reach: crate::pay::mint_reach(&url, false).is_ok(),
            url,
            token: token.to_string(),
            to: to.to_string(),
            least,
            most,
            fetch: http.unwrap_or_else(|| ReqwestFetch::new_engine(DEPOSIT_WAIT_SECS)),
            kept: Mutex::new(None),
            clock: Arc::new(crate::util::now_secs),
        }
    }

    /// The same payout reading time from `clock` (seconds), for tests of how long an answer is kept.
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    fn headers(&self) -> HashMap<String, String> {
        HashMap::from([("authorization".to_string(), format!("Bearer {}", self.token)), ("content-type".to_string(), "application/json".to_string())])
    }

    /// The exact body of a deposit: the same delivery always makes the same bytes.
    pub fn body(&self, d: &Delivery) -> String {
        let splits = d.splits.clone().unwrap_or_else(|| vec![Split { to: self.to.clone(), amount: d.amount, fee: None, note: None }]);
        let splits: Vec<String> = splits
            .iter()
            .map(|s| {
                // the contract's order: to, amount, fee, note
                let mut x = format!("{{\"to\":{},\"amount\":{}", json::quote(&s.to), s.amount);
                if let Some(f) = &s.fee {
                    x.push_str(&format!(",\"fee\":{}", json::quote(f)));
                }
                if let Some(n) = &s.note {
                    x.push_str(&format!(",\"note\":{}", json::quote(n)));
                }
                x.push('}');
                x
            })
            .collect();
        let mut b = format!("{{\"idempotency_key\":{},\"unit\":{},\"token\":{},\"splits\":[{}]", json::quote(&d.id), json::quote(&d.unit), json::quote(&d.token), splits.join(","));
        if let Some(m) = d.memo.as_ref().filter(|m| !m.is_empty()) {
            b.push_str(&format!(",\"memo\":{}", json::quote(m)));
        }
        b.push('}');
        b
    }

    fn paid_by_lightning(&self) -> bool {
        kind_of(&self.to) != "cashuid"
    }
}

impl Payout for EnginePayout {
    fn kind(&self) -> String {
        "engine".into()
    }

    fn accepts(&self) -> Result<Accepts, PayoutError> {
        let now = (self.clock)();
        if let Some((at, a, full)) = self.kept.lock().unwrap().as_ref() {
            // an answer with a mint of no units is used as it is, but only for ACCEPTS_RETRY_SECS
            let kept_for = if *full { ACCEPTS_KEPT_SECS } else { ACCEPTS_RETRY_SECS };
            if now.saturating_sub(*at) < kept_for {
                return Ok(a.clone());
            }
        }
        let silent = |why: String| PayoutError::Silent { why };
        if !self.reach {
            return Err(silent(ENGINE_NOT_HTTPS.into()));
        }
        let r = self.fetch.fetch(HttpRequest { method: "GET".into(), url: format!("{}/v1/info", self.url), body: String::new(), headers: self.headers() }).map_err(|e| silent(e.to_string()))?;
        if r.status != 200 {
            return Err(silent(format!("HTTP {}", r.status)));
        }
        let v = json::read(r.body.as_bytes(), 8).ok_or_else(|| silent("an answer that does not read".into()))?;
        let texts = |v: Option<&Value>| -> Vec<String> {
            match v {
                Some(Value::Arr(a)) => a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
                _ => vec![],
            }
        };
        let mints: Vec<String> = texts(v.get("mints")).iter().map(|m| norm(m)).collect();
        let mut units = HashMap::new();
        if let Some(Value::Obj(o)) = v.get("units") {
            for (m, list) in o {
                units.insert(norm(m), texts(Some(list)));
            }
        }
        let kinds = texts(v.get("kinds"));
        let lightning_min = v.get("limits").and_then(|l| l.get("lightning_min")).and_then(Value::as_u64).unwrap_or(0);
        let mut least = self.least.clone();
        if self.paid_by_lightning() {
            // the engine's least of a Lightning split holds in the sale's unit, cents as sats
            for u in ["sat", "usd"] {
                let l = least.entry(u.into()).or_insert(0);
                *l = (*l).max(lightning_min);
            }
        }
        let mut most = self.most.clone();
        for (u, l) in &least {
            most.entry(u.clone()).or_insert(l.saturating_mul(2));
        }
        let need = kind_of(&self.to);
        let refuse = (!kinds.iter().any(|k| k == need)).then(|| match need {
            "node" => "The engine has no node to pay out to.".to_string(),
            "address" => "The engine does not pay Lightning addresses.".to_string(),
            _ => "The engine does not pay Ecash IDs.".to_string(),
        });
        let a = Accepts { mints, units, least, most, refuse, to: Some(self.to.clone()), kinds, lightning_min };
        let full = a.mints.iter().all(|m| a.units.get(m).is_some_and(|u| !u.is_empty()));
        *self.kept.lock().unwrap() = Some((now, a.clone(), full));
        Ok(a)
    }

    fn deliver(&self, d: Delivery) -> Delivered {
        if !self.reach {
            return Delivered::Later { why: ENGINE_NOT_HTTPS.into(), retry_after: 0 };
        }
        let req = HttpRequest { method: "POST".into(), url: format!("{}/v1/deposit", self.url), body: self.body(&d), headers: self.headers() };
        match self.fetch.fetch(req) {
            Ok(r) => read_deposit_answer(r.status, Some(&r.body), &d),
            Err(_) => read_deposit_answer(0, None, &d),
        }
    }
}

/// A mint's address as compared: no slash at the end.
pub fn norm(m: &str) -> String {
    m.trim().trim_end_matches('/').to_string()
}

/// The engine's answer to a deposit, read by its status object's `state` whenever it carries one
/// (ENGINE-API version 2 sections 2 and 6; API.md section 7's table, one rule in every library).
/// `status` 0 is no answer. Only 200 and 202 carry a status object, read by the strict reader; it
/// must name `deposit`, the delivery's mint (a slash at the end aside), unit and amount (an integer
/// written as one) and a non-empty text `id`, or it is `later` with why `answer-mismatch`. An error
/// is read by its code: a 400, 409, 413 or 422 with no code is `later`, never a refusal, and a 409
/// `idempotency_mismatch` is `later` too, since the same key's first body may have been taken.
pub fn read_deposit_answer(status: u16, body: Option<&str>, d: &Delivery) -> Delivered {
    let later = |why: &str| Delivered::Later { why: why.into(), retry_after: 0 };
    let v = body.and_then(|b| json::read(b.as_bytes(), 8));
    if status == 0 {
        return later("no-answer");
    }
    if status == 200 || status == 202 {
        let Some(v) = v.filter(|v| matches!(v, Value::Obj(_))) else { return later("answer-mismatch") };
        let ours = v.get("kind").and_then(Value::as_str) == Some("deposit")
            && v.get("mint").and_then(Value::as_str).map(|m| m.trim_end_matches('/').to_string()) == Some(d.mint.trim_end_matches('/').to_string())
            && v.get("unit").and_then(Value::as_str) == Some(d.unit.as_str())
            && v.get("amount").and_then(Value::as_u64) == Some(d.amount);
        let id = v.get("id").and_then(Value::as_str).unwrap_or("").to_string();
        if !ours || id.is_empty() {
            return later("answer-mismatch");
        }
        return match v.get("state").and_then(Value::as_str) {
            Some("paid" | "complete") => Delivered::Accepted { reference: id, elsewhere: false },
            Some("received") => later("received"),
            Some("refused") => Delivered::Refused { why: "refused".into(), gone: true },
            _ => later("answer-mismatch"),
        };
    }
    let err = v.as_ref().and_then(|v| v.get("error"));
    let code = err.and_then(|e| e.get("code")).and_then(Value::as_str).filter(|c| !c.is_empty()).map(str::to_string);
    let why = code.clone().unwrap_or_else(|| format!("http-{status}"));
    let refused = |why: &str, gone: bool| Delivered::Refused { why: why.into(), gone };
    match (status, code.as_deref()) {
        (409, Some("already_deposited")) => match err.and_then(|e| e.get("pay")).and_then(Value::as_str) {
            Some(pay) if !pay.is_empty() => Delivered::Accepted { reference: pay.into(), elsewhere: true },
            _ => refused("deposited-elsewhere", true),
        },
        (409, Some("deposit_refused")) => refused("deposit_refused", true),
        (409, Some("idempotency_mismatch")) => later("idempotency_mismatch"),
        (400 | 409 | 413 | 422, Some(c)) => refused(c, false),
        (429, _) => Delivered::Later { why, retry_after: err.and_then(|e| e.get("retry_after")).and_then(Value::as_u64).unwrap_or(0) },
        _ => later(&why),
    }
}
