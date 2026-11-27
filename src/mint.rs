//! A Cashu mint client (NUT-01, 02, 03, 06, 07, 09), over an injectable `HttpFetch`. Response types
//! are the CDK's `cashu` crate's where they fit; the swap request is written by hand so that the
//! inputs and outputs go in exactly the order the card signed. No melt: this library makes none.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use cashu::nuts::nut00::BlindSignature;
use cashu::nuts::nut01::KeysResponse;
use cashu::nuts::nut01::PublicKey;
use cashu::nuts::nut02::{Id, KeySet, KeySetInfo, KeysetResponse};
use serde::Deserialize;

use crate::secret::{SignedInput, SignedOutput};
use crate::traits::{HttpFetch, HttpRequest};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MintError {
    /// No answer (network, Tor, timeout).
    Unreachable(String),
    /// The mint answered with an error (`code`, `detail`, HTTP status): a 4xx.
    Refused { status: u16, code: i64, detail: String },
    /// A 5xx (or 1xx, 3xx): no answer as far as what was asked goes, it may or may not have been done. The
    /// words, where the body has them, are kept for `why` (CDK before 0.14 answers every refusal so, with
    /// its words in `error`), never read as a refusal: the mint's state decides (NUT-07, NUT-09).
    Failed { status: u16, code: i64, detail: String },
    /// An answer that does not read.
    Malformed(String),
    /// The keys the mint gave for a keyset are not that keyset's (NUT-02): none or two under the id asked,
    /// keys whose hash is not the id, or a unit or fee other than the keyset's listing. The mint is refused,
    /// never taken for unreachable.
    KeysetMismatch(String),
}

impl std::fmt::Display for MintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MintError::Unreachable(m) => write!(f, "unreachable: {m}"),
            MintError::Refused { status, code, detail } => write!(f, "refused ({status}, {code}): {detail}"),
            MintError::Failed { status, code, detail } => write!(f, "HTTP {status} ({code}): {detail}"),
            MintError::Malformed(m) => write!(f, "malformed answer: {m}"),
            MintError::KeysetMismatch(m) => write!(f, "keyset mismatch: {m}"),
        }
    }
}

/// A keyset of one unit with its keys and fee.
#[derive(Debug, Clone)]
pub struct Keyset {
    pub id: String,
    pub unit: String,
    pub active: bool,
    pub input_fee_ppk: u64,
    /// amount → compressed key (hex)
    pub keys: BTreeMap<u64, String>,
}

impl Keyset {
    pub fn key_for(&self, amount: u64) -> Option<&String> {
        self.keys.get(&amount)
    }
    pub fn max_amount(&self) -> u64 {
        self.keys.keys().copied().max().unwrap_or(0)
    }
}

#[derive(Debug, Deserialize)]
struct ErrorBody {
    #[serde(default)]
    code: Option<i64>,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

/// A swap's or a restore's signatures are kept as the mint wrote them and read one at a time against
/// the output each answers (`read_sig`), so one that does not read is a failed proof for its output,
/// never an answer lost.
#[derive(Debug, Deserialize)]
struct SwapAnswer {
    signatures: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct RestoreAnswer {
    outputs: Vec<serde_json::Value>,
    #[serde(alias = "promises")]
    signatures: Vec<serde_json::Value>,
}

/// A mint's signature read as NUT-00 writes it, against the output it answers (shared vector
/// odd-signatures.json): `id` the keyset asked, the same text; `amount` the amount asked; `C_` a
/// point in its 33-byte form (66 hex digits, 02 or 03 first); a `dleq`, when there is one, that
/// reads. None for anything else: a failed proof for that output.
pub fn read_sig(sig: &serde_json::Value, id: &str, amount: u64) -> Option<BlindSignature> {
    let c = sig.get("C_")?.as_str()?;
    let point = c.len() == 66 && (c.starts_with("02") || c.starts_with("03")) && c.bytes().all(|b| b.is_ascii_hexdigit());
    if sig.get("id")?.as_str()? != id || sig.get("amount")?.as_u64()? != amount || !point {
        return None;
    }
    serde_json::from_value(sig.clone()).ok()
}

/// A proof as the mint is shown it (no witness): a plain swap's input.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct PlainProof {
    pub id: String,
    pub amount: u64,
    pub secret: String,
    #[serde(rename = "C")]
    pub c: String,
}

pub struct MintClient {
    pub url: String,
    fetch: Arc<dyn HttpFetch>,
    keys: KeyCache,
}

/// Keys already held to their keyset (`keysets_of`), by mint and keyset id, with the listing (unit, fee, expiry)
/// they were checked against. The keys of a keyset id never change once checked against the id, so a keyset is
/// asked for its keys once; one listed again with another unit, fee or expiry is checked again. Shared by every
/// `MintClient` made with the same cache (`MintClient::with_cache`): a `CashuCard` keeps one for its life.
#[derive(Clone, Default)]
pub struct KeyCache(Arc<Mutex<KeyCacheIn>>);

#[derive(Default)]
struct KeyCacheIn {
    held: HashMap<(String, String), Held>,
    /// keysets skipped (an inactive keyset the mint says is gone, or gave wrong keys for): each said once
    said: HashSet<(String, String)>,
}

/// The keysets a call needs (`MintClient::keysets_checked`): those held to their ids, and the inactive ones
/// listed and needed but left out, each with its listed fee and why.
#[derive(Debug, Clone, Default)]
pub struct Checked {
    pub keysets: Vec<Keyset>,
    pub left_out: Vec<LeftOut>,
}

/// An inactive keyset listed, needed, and left out: the mint refused its keys, or gave keys that are not its
/// own (`MintError::KeysetMismatch`). Its fee is the listing's.
#[derive(Debug, Clone)]
pub struct LeftOut {
    pub id: String,
    pub input_fee_ppk: u64,
    pub why: MintError,
}

impl Checked {
    /// The fee of keyset `id` as listed: checked or left out (none if the mint does not list it in the unit).
    pub fn fee_of(&self, id: &str) -> Option<u64> {
        self.keysets.iter().find(|k| k.id == id).map(|k| k.input_fee_ppk).or_else(|| self.left_out.iter().find(|l| l.id == id).map(|l| l.input_fee_ppk))
    }

    /// Whether keyset `id` was left out because the mint gave keys that are not its own.
    pub fn mismatched(&self, id: &str) -> bool {
        self.left_out.iter().any(|l| l.id == id && matches!(l.why, MintError::KeysetMismatch(_)))
    }
}

#[derive(Clone)]
struct Held {
    unit: String,
    fee: u64,
    expiry: Option<u64>,
    keys: BTreeMap<u64, String>,
}

impl KeyCache {
    fn get(&self, url: &str, ks: &KeySetInfo) -> Option<BTreeMap<u64, String>> {
        let c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let h = c.held.get(&(url.to_string(), ks.id.to_string()))?;
        (h.unit == unit_of(ks) && h.fee == ks.input_fee_ppk && h.expiry == ks.final_expiry).then(|| h.keys.clone())
    }

    fn put(&self, url: &str, ks: &KeySetInfo, keys: BTreeMap<u64, String>) {
        let mut c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        c.held.insert((url.to_string(), ks.id.to_string()), Held { unit: unit_of(ks), fee: ks.input_fee_ppk, expiry: ks.final_expiry, keys });
    }

    /// Drops the keys (and the skips said) of every keyset of `url` the mint no longer lists: the cache holds
    /// no more than the mint's own listing.
    fn keep_listed(&self, url: &str, listed: &HashSet<String>) {
        let mut c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        c.held.retain(|(u, id), _| u != url || listed.contains(id));
        c.said.retain(|(u, id)| u != url || listed.contains(id));
    }

    /// true the first time `id` at `url` is skipped
    fn first_skip(&self, url: &str, id: &str) -> bool {
        let mut c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        c.said.insert((url.to_string(), id.to_string()))
    }
}

fn unit_of(ks: &KeySetInfo) -> String {
    ks.unit.to_string().to_ascii_lowercase()
}

/// A keyset's keys, checked, or why not.
type KeysGot = Result<BTreeMap<u64, String>, MintError>;

/// The NUT error code for a keyset the mint does not know (both numberings), answered with HTTP 400 by CDK and
/// Nutshell for the keys of a keyset they no longer serve.
pub const KEYSET_UNKNOWN: i64 = 12001;

/// The most keysets asked for their keys at once.
const KEYS_AT_ONCE: usize = 8;

fn esc(s: &str) -> String {
    serde_json::to_string(s).expect("a string")
}

impl MintClient {
    pub fn new(url: &str, fetch: Arc<dyn HttpFetch>) -> Self {
        Self::with_cache(url, fetch, KeyCache::default())
    }

    /// A client whose checked keys are kept in `keys`, shared with every other client made with it.
    pub fn with_cache(url: &str, fetch: Arc<dyn HttpFetch>, keys: KeyCache) -> Self {
        MintClient { url: url.trim_end_matches('/').to_string(), fetch, keys }
    }

    fn call(&self, method: &str, path: &str, body: String) -> Result<String, MintError> {
        let r = self.fetch.fetch(HttpRequest { method: method.into(), url: format!("{}{}", self.url, path), body, headers: Default::default() }).map_err(|e| MintError::Unreachable(e.to_string()))?;
        /* One rule in every library (vectors/mint-status.json): a 2xx is the answer, a 4xx is the
         * mint's refusal, and anything else (no answer, 1xx, a redirect, 5xx) is no answer at all,
         * after which the request may or may not have been done. Never read as a refusal: a swap
         * that went through behind a 504 must be restored, not given up. */
        if (200..300).contains(&r.status) {
            return Ok(r.body);
        }
        // the words: `detail`, else `error` (CDK before 0.14 leaves `detail` null and says it in `error`)
        let e: Option<ErrorBody> = serde_json::from_str(&r.body).ok();
        let code = e.as_ref().and_then(|e| e.code).unwrap_or(0);
        let detail = e.and_then(|e| e.detail.filter(|d| !d.trim().is_empty()).or(e.error)).unwrap_or_else(|| r.body.chars().take(200).collect());
        if !(400..500).contains(&r.status) {
            return Err(MintError::Failed { status: r.status, code, detail: detail.chars().take(200).collect() });
        }
        Err(MintError::Refused { status: r.status, code, detail })
    }

    fn json<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, MintError> {
        serde_json::from_str(s).map_err(|e| MintError::Malformed(e.to_string()))
    }

    pub fn info(&self) -> Result<serde_json::Value, MintError> {
        Self::json(&self.call("GET", "/v1/info", String::new())?)
    }

    pub fn keysets(&self) -> Result<Vec<KeySetInfo>, MintError> {
        let r: KeysetResponse = Self::json(&self.call("GET", "/v1/keysets", String::new())?)?;
        Ok(r.keysets)
    }

    /// The mint's answer for one keyset's keys, as it gave it: nothing is checked. `keysets_of` holds the
    /// keys to their keyset; use it for anything signed or verified.
    pub fn keys(&self, id: &str) -> Result<Vec<KeySet>, MintError> {
        let r: KeysResponse = Self::json(&self.call("GET", &format!("/v1/keys/{id}"), String::new())?)?;
        Ok(r.keysets)
    }

    /// Every keyset of `unit` with its keys and fee. The keys of each are the keys of that keyset (NUT-02),
    /// as the TypeScript library holds them (`MintClient.keys`): exactly one set answered under the id asked;
    /// its unit the listing's; its fee and expiry, where its keys say them, the listing's; and its id derived
    /// from its keys (v00: the keys alone; v01: the keys, the unit, the fee and the expiry, taken from the
    /// listing). An active keyset that fails this is `KeysetMismatch` (or the mint's refusal), and no keyset
    /// of the unit is returned. An inactive one is left out (and said once on stderr) only when the mint says
    /// it is gone (404, 410, or 400 with code 12001) or gives keys that are not its own, so one retired keyset the mint no longer
    /// serves does not stop the mint; any other refusal of its keys (a 429, a 403, a 400 with another code) is
    /// no answer, and fails the call. Checked keys are kept (`KeyCache`).
    pub fn keysets_of(&self, unit: &str) -> Result<Vec<Keyset>, MintError> {
        self.keysets_for(unit, |_| true)
    }

    /// The keysets of `unit` a call needs: every active one, and each inactive one whose id `need` names,
    /// held to their ids as `keysets_of` holds them. Only those are asked for their keys (the ones not
    /// already checked, at most `KEYS_AT_ONCE` at a time, each on a thread of its own: `HttpFetch::fetch` is
    /// called from up to that many threads at once), never every keyset the mint ever had.
    pub fn keysets_for(&self, unit: &str, need: impl Fn(&str) -> bool) -> Result<Vec<Keyset>, MintError> {
        self.keysets_checked(unit, need).map(|c| c.keysets)
    }

    /// `keysets_for`, with the needed inactive keysets left out and why (`Checked`): a caller that must know
    /// a left-out keyset's fee, or tell keys that are not the keyset's from a keyset gone, asks this.
    pub fn keysets_checked(&self, unit: &str, need: impl Fn(&str) -> bool) -> Result<Checked, MintError> {
        let all = self.keysets()?;
        // the cache keeps only what the mint still lists (any unit)
        self.keys.keep_listed(&self.url, &all.iter().map(|ks| ks.id.to_string()).collect());
        let listed: Vec<KeySetInfo> = all.into_iter().filter(|ks| unit_of(ks) == unit && (ks.active || need(&ks.id.to_string()))).collect();
        let mut got: Vec<Option<KeysGot>> = listed.iter().map(|ks| self.keys.get(&self.url, ks).map(Ok)).collect();
        let ask: Vec<usize> = (0..listed.len()).filter(|&n| got[n].is_none()).collect();
        for part in ask.chunks(KEYS_AT_ONCE) {
            let answers: Vec<(usize, KeysGot)> = if part.len() == 1 {
                vec![(part[0], self.checked_map(&listed[part[0]]))]
            } else {
                let l = &listed;
                std::thread::scope(|sc| {
                    let hs: Vec<_> = part.iter().map(|&n| (n, sc.spawn(move || self.checked_map(&l[n])))).collect();
                    hs.into_iter().map(|(n, h)| (n, h.join().unwrap_or_else(|_| Err(MintError::Unreachable("the keys could not be asked".into()))))).collect()
                })
            };
            for (n, a) in answers {
                if let Ok(keys) = &a {
                    self.keys.put(&self.url, &listed[n], keys.clone());
                }
                got[n] = Some(a);
            }
        }
        let mut out = Checked::default();
        for (ks, a) in listed.iter().zip(got) {
            let keys = match a.expect("every keyset asked") {
                Ok(k) => k,
                // no answer is no answer for every keyset: never read as the keyset gone
                Err(e @ (MintError::Unreachable(_) | MintError::Failed { .. })) => return Err(e),
                Err(e) if ks.active => return Err(e),
                /* An inactive keyset the mint says is gone or gives wrong keys for is left out, as if not listed, which
                 * the mint could do anyway. Gone: 404 or 410, or a 400 with the NUT error code 12001, "keyset not
                 * known", which is how CDK and Nutshell answer the keys of a keyset they no longer serve (cdk-mintd
                 * 0.18, Nutshell 0.20: "Unknown Keyset", "keyset not found"). Any other refusal (a 429 rate limit, a
                 * 403, a 400 with another code or none) or an answer that does not read is no answer: it says
                 * nothing of the keyset, so the call fails as for a mint not answering, and the keyset is asked
                 * again at the next call. Left out on a rate limit, a card take would count the pieces at that
                 * keyset as none ("not enough"), and a signed swap would be posted again under another keyset. */
                Err(e @ (MintError::Refused { status: 404 | 410, .. } | MintError::Refused { status: 400, code: KEYSET_UNKNOWN, .. } | MintError::KeysetMismatch(_))) => {
                    if self.keys.first_skip(&self.url, &ks.id.to_string()) {
                        eprintln!("cashucard: inactive keyset {} of {} left out: {e}", ks.id, self.url);
                    }
                    out.left_out.push(LeftOut { id: ks.id.to_string(), input_fee_ppk: ks.input_fee_ppk, why: e });
                    continue;
                }
                Err(e) => return Err(e),
            };
            out.keysets.push(Keyset { id: ks.id.to_string(), unit: unit.to_string(), active: ks.active, input_fee_ppk: ks.input_fee_ppk, keys });
        }
        Ok(out)
    }

    fn checked_map(&self, ks: &KeySetInfo) -> Result<BTreeMap<u64, String>, MintError> {
        let set = self.checked_keys(ks)?;
        let mut keys = BTreeMap::new();
        for (a, k) in set.keys.iter() {
            let amount: u64 = a.to_string().parse().map_err(|_| MintError::Malformed("an amount".into()))?;
            keys.insert(amount, k.to_hex());
        }
        Ok(keys)
    }

    /// The keys of the listed keyset `ks`, held to it (see `keysets_of`).
    fn checked_keys(&self, ks: &KeySetInfo) -> Result<KeySet, MintError> {
        let id = ks.id.to_string();
        let no = |why: &str| MintError::KeysetMismatch(format!("{why} {id}"));
        let v: serde_json::Value = Self::json(&self.call("GET", &format!("/v1/keys/{id}"), String::new())?)?;
        let sets = v["keysets"].as_array().ok_or(MintError::Malformed("keys".into()))?;
        // the set answered under the id asked, never another one the mint put first; one, never two
        let mine: Vec<&serde_json::Value> = sets.iter().filter(|s| s["id"].as_str().and_then(|t| t.parse::<Id>().ok()) == Some(ks.id)).collect();
        let raw = match mine.as_slice() {
            [] => return Err(no("the mint gave no keys for keyset")),
            [one] => *one,
            _ => return Err(no("the mint gave two sets of keys for keyset")),
        };
        let mut set: KeySet = serde_json::from_value(raw.clone()).map_err(|_| no("the mint gave keys that do not read for keyset"))?;
        if !set.unit.to_string().eq_ignore_ascii_case(&ks.unit.to_string()) {
            return Err(no("the mint gives in another unit than it lists it in keyset"));
        }
        // a fee or an expiry the keys say (an absent one is not 0) must be the listing's
        if let Some(fee) = raw.get("input_fee_ppk").filter(|f| !f.is_null()) {
            if fee.as_u64() != Some(ks.input_fee_ppk) {
                return Err(no("the mint gives another fee than it lists for keyset"));
            }
        }
        let expiry_said = raw.get("final_expiry").filter(|e| !e.is_null()).map(|e| e.as_u64().ok_or_else(|| no("the mint gives an expiry that does not read for keyset"))).transpose()?;
        if let (Some(said), Some(listed)) = (expiry_said, ks.final_expiry) {
            if said != listed {
                return Err(no("the mint gives another expiry than it lists for keyset"));
            }
        }
        set.input_fee_ppk = ks.input_fee_ppk;
        /* Safe: the expiry set here only feeds `verify_id` below (a v01 id is made from it), and nothing else
         * reads it; `Keyset` keeps no expiry. A listing's expiry, else the keys' own; a wrong one gives another
         * id and is refused, and the two cannot differ (checked just above). */
        set.final_expiry = ks.final_expiry.or(expiry_said);
        set.verify_id().map_err(|_| no("the keys the mint gave do not match the id of keyset"))?;
        Ok(set)
    }

    /// The swap request, by hand: inputs in signed order, the signature on the first
    /// only, outputs in signed order. Returned as text so it can be re-hashed before it goes.
    pub fn swap_body(inputs: &[SignedInput], outputs: &[SignedOutput], sig_hex: &str) -> String {
        let mut s = String::from("{\"inputs\":[");
        for (k, p) in inputs.iter().enumerate() {
            if k > 0 {
                s.push(',');
            }
            s.push_str(&format!("{{\"amount\":{},\"id\":{},\"secret\":{},\"C\":{}", p.amount, esc(&p.id), esc(&p.secret), esc(&p.c)));
            if k == 0 {
                let w = format!("{{\"signatures\":[\"{sig_hex}\"]}}");
                s.push_str(&format!(",\"witness\":{}", esc(&w)));
            }
            s.push('}');
        }
        s.push_str("],\"outputs\":[");
        s.push_str(&outputs_json(outputs));
        s.push_str("]}");
        s
    }

    /// A swap of plain proofs (no witness): a phone's ecash into the receiver's own and the payer's change.
    pub fn swap_plain(&self, inputs: &[PlainProof], outputs: &[SignedOutput]) -> Result<Vec<serde_json::Value>, MintError> {
        let mut s = String::from("{\"inputs\":[");
        for (k, p) in inputs.iter().enumerate() {
            if k > 0 {
                s.push(',');
            }
            s.push_str(&format!("{{\"amount\":{},\"id\":{},\"secret\":{},\"C\":{}}}", p.amount, esc(&p.id), esc(&p.secret), esc(&p.c)));
        }
        s.push_str("],\"outputs\":[");
        s.push_str(&outputs_json(outputs));
        s.push_str("]}");
        self.swap_raw(s)
    }

    pub fn swap_raw(&self, body: String) -> Result<Vec<serde_json::Value>, MintError> {
        let r: SwapAnswer = Self::json(&self.call("POST", "/v1/swap", body)?)?;
        Ok(r.signatures)
    }

    /// NUT-07: the state of each Y (hash_to_curve of a secret, compressed hex): "UNSPENT", "PENDING" or "SPENT".
    pub fn check_state(&self, ys: &[String]) -> Result<Vec<String>, MintError> {
        let body = format!("{{\"Ys\":[{}]}}", ys.iter().map(|y| esc(y)).collect::<Vec<_>>().join(","));
        let v: serde_json::Value = Self::json(&self.call("POST", "/v1/checkstate", body)?)?;
        let states = v["states"].as_array().ok_or(MintError::Malformed("checkstate".into()))?;
        let by: std::collections::HashMap<String, String> = states.iter().map(|s| (s["Y"].as_str().unwrap_or("").to_ascii_lowercase(), s["state"].as_str().unwrap_or("").to_string())).collect();
        Ok(ys.iter().map(|y| by.get(&y.to_ascii_lowercase()).cloned().unwrap_or_default()).collect())
    }

    /// NUT-09: the signatures for outputs the mint has signed before, matched by B_.
    pub fn restore(&self, outputs: &[SignedOutput]) -> Result<Vec<(String, serde_json::Value)>, MintError> {
        let body = format!("{{\"outputs\":[{}]}}", outputs_json(outputs));
        let r: RestoreAnswer = Self::json(&self.call("POST", "/v1/restore", body)?)?;
        Ok(r.outputs.iter().zip(r.signatures).map(|(o, s)| (o.get("B_").and_then(|b| b.as_str()).unwrap_or("").to_ascii_lowercase(), s)).collect())
    }
}

fn outputs_json(outputs: &[SignedOutput]) -> String {
    outputs.iter().map(|o| format!("{{\"amount\":{},\"id\":{},\"B_\":{}}}", o.amount, esc(&o.id), esc(&o.b_))).collect::<Vec<_>>().join(",")
}

/// What a mint's refusal says, read from its words and its code. The NUT error codes were renumbered
/// (NUTs, 2026-01-02) and mints in the field send both numberings, and Nutshell and CDK each put
/// refusals of their own under codes the table gives another meaning. What they send (LEFTOVER.md "How a
/// refusal reads", tested row by row against Nutshell 0.16.5 to main and CDK 0.8 to main):
///
/// | meaning | new numbering | old numbering | what Nutshell and CDK also send |
/// |---|---|---|---|
/// | proofs could not be verified | 10001 | 10003 | CDK to 0.14: 9999 "Token not verified" (HTTP 500) |
/// | proofs already spent | 11001 | 11001 | |
/// | proofs pending | 11002 | (none) | Nutshell to 0.18: 11000 "proofs are pending."; CDK to 0.14: 11012 "Token Pending" |
/// | outputs already signed | 11003 | 10002 | |
/// | outputs pending | 11004 | (none) | |
/// | transaction not balanced | 11005 | 11002 | Nutshell, every version: 11000 "... are not balanced." / "input amounts ... less than output ..." |
/// | amount outside the limit | 11006 | 11006 | |
/// | duplicate inputs, outputs | 11007, 11008 | 11007, 11008 | |
/// | units mixed | 11009, 11010 | 11009, 11010 | Nutshell 0.16: 11005 "... have different units." |
/// | unit not supported | 11013 | 11005 | Nutshell to 0.20: 10000 "unit '…' not supported in any keyset." |
/// | too many inputs, outputs | 11014, 11015 | (none) | |
/// | keyset not known | 12001 | 12001 | Nutshell to main: 11000 "keyset id unknown."; CDK to 0.14: 9999 "Unknown Keyset" |
/// | keyset inactive, expired | 12002, 12003 | 12002 | Nutshell to 0.20: 11000 "keyset id inactive."; CDK to 0.14: 9999 "Inactive Keyset" |
///
/// 11002 and 11005 mean different things in the two numberings: the words decide them, and with words that
/// say nothing the reading that ends nothing is taken (11002 as pending, so the mint's state is asked). A
/// code neither numbering gives, with words that say nothing (Nutshell's other 11000s, CDK's 50000 and
/// 9999, a rate limit's none), is `Unknown`, which ends nothing either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MintSaid {
    /// an input is spent
    Spent,
    /// an input is pending
    Pending,
    /// an output was signed before
    OutputsSigned,
    /// an output is pending
    OutputsPending,
    /// a proof could not be verified
    NotVerified,
    /// inputs and outputs do not balance
    NotBalanced,
    /// the keyset of an output is inactive or expired
    KeysetInactive,
    /// a keyset the mint does not know
    KeysetUnknown,
    /// another definite refusal of the request as sent (an amount past a limit, duplicates, units, too many
    /// inputs or outputs)
    Refused,
    /// neither numbering, and words that say nothing
    Unknown,
}

impl MintSaid {
    /// A refusal of the request itself: nothing it asked was done, and sending the same again is
    /// refused the same. The others (pending, already signed, unknown) may mean it landed.
    pub fn definite(self) -> bool {
        matches!(self, MintSaid::Spent | MintSaid::NotVerified | MintSaid::NotBalanced | MintSaid::KeysetInactive | MintSaid::KeysetUnknown | MintSaid::Refused)
    }
    /// The refusal is of the outputs' keyset (inactive, expired or unknown): outputs made at the active
    /// keyset may be taken where nothing was signed.
    pub fn keyset(self) -> bool {
        matches!(self, MintSaid::KeysetInactive | MintSaid::KeysetUnknown)
    }
}

/// Read a mint's refusal: its words first (they settle the numbers the numberings share, and the codes
/// Nutshell and CDK give their own refusals), then its code in either numbering.
pub fn read_refusal(code: i64, detail: &str) -> MintSaid {
    let d = detail.to_ascii_lowercase();
    let has = |w: &str| d.contains(w);
    if has("already spent") || (has("spent") && !has("unspent")) {
        return MintSaid::Spent;
    }
    if has("pending") {
        return if has("output") || has("blinded") { MintSaid::OutputsPending } else { MintSaid::Pending };
    }
    if has("already signed") || has("been signed") {
        return MintSaid::OutputsSigned;
    }
    if has("keyset") && (has("inactive") || has("expired")) || has("no active keyset") {
        return MintSaid::KeysetInactive;
    }
    if has("keyset") && (has("unknown") || has("not known") || has("not found")) {
        return MintSaid::KeysetUnknown;
    }
    if has("not balanced") || has("less than output") || has("inputs should equal outputs") || (has("inputs") && has("outputs") && has("fee")) {
        return MintSaid::NotBalanced;
    }
    if has("verif") || has("no secret") {
        return MintSaid::NotVerified;
    }
    if has("duplicate") || has("unit") || has("insufficient funds") || has("maximum inputs") || has("maximum outputs") || has("amount must be between") || has("maximum mint amount") {
        return MintSaid::Refused;
    }
    match code {
        11001 => MintSaid::Spent,
        // new: pending; old: not balanced. Unsaid: the reading that ends nothing
        11002 | 11012 => MintSaid::Pending,
        11003 | 10002 => MintSaid::OutputsSigned,
        11004 => MintSaid::OutputsPending,
        // new: not balanced; old: unit not supported. Either is a definite refusal
        11005 => MintSaid::Refused,
        10001 | 10003 => MintSaid::NotVerified,
        11006..=11010 | 11013..=11015 => MintSaid::Refused,
        12001 => MintSaid::KeysetUnknown,
        12002 | 12003 => MintSaid::KeysetInactive,
        _ => MintSaid::Unknown,
    }
}

/// Re-read a swap request and give back what it signs over, in the order it is written
/// (`cardSwapFixed`'s check).
pub fn swap_body_message(body: &str) -> Result<String, String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
    let mut ins = Vec::new();
    for p in v["inputs"].as_array().ok_or("no inputs")? {
        ins.push(SignedInput {
            id: p["id"].as_str().unwrap_or("").into(),
            amount: p["amount"].as_u64().unwrap_or(0),
            secret: p["secret"].as_str().ok_or("no secret")?.into(),
            c: p["C"].as_str().ok_or("no C")?.into(),
        });
    }
    let mut outs = Vec::new();
    for o in v["outputs"].as_array().ok_or("no outputs")? {
        outs.push(SignedOutput { id: o["id"].as_str().unwrap_or("").into(), amount: o["amount"].as_u64().ok_or("no amount")?, b_: o["B_"].as_str().ok_or("no B_")?.into() });
    }
    Ok(crate::secret::all_message(&ins, &outs))
}

/// ceil(Σ ppk / 1000) over the inputs (NUT-02).
pub fn input_fee(ppks: impl IntoIterator<Item = u64>) -> u64 {
    // saturating: a keyset's ppk is the mint's to say, and is held to `plan::PPK_MOST` before it is paid with
    let s: u64 = ppks.into_iter().fold(0u64, |a, p| a.saturating_add(p));
    s.div_ceil(1000)
}

pub fn pubkey(hex: &str) -> Result<PublicKey, String> {
    PublicKey::from_hex(hex).map_err(|e| e.to_string())
}
