//! The tap payload every wallet shares (PAYLOAD-SPEC.md, payload version 2): the offer a receiver sends in
//! M4, `{"v":2,"inv":…,"req":…}`, and its text form, the BIP-321 link `bitcoin:?lightning=…&creq=…`.
//!
//! Four calls: `parse_offer`, `build_offer`, `offer_to_link`, `link_to_offer`. Everything is read by
//! this file's own few lines (the strict JSON reader in `json`, a small CBOR reader for the NUT-18
//! request, the invoice's grammar and its bech32 checksum), so the verdict is the same in every
//! language and needs none of the heavy crates. The invoice's signature is never checked here: that
//! is the paying wallet's.

use serde::{Deserialize, Serialize};

use crate::json::{self, Value};

/// The most an offer's text may be (a 2,048-byte padded body less its 4-byte length).
pub const OFFER_MOST: usize = 2044;
/// How deep an offer's JSON may go, counting the offer itself as level 1.
pub const OFFER_DEPTH: usize = 4;

/// An offer, read.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Offer {
    /// The BOLT11 invoice, lower case.
    pub invoice: Option<String>,
    /// The invoice's amount by the grammar of PAYLOAD-SPEC.md section 3, in millisats.
    pub msat: Option<u64>,
    /// The Cashu request, `creqA` and padded base64 (or a `creqb1` text passed on from a link).
    pub request: Option<String>,
    /// What the request asks, when it is a NUT-18 request.
    pub asked: Option<Asked>,
    /// The receiver could reach its mint a moment ago; None when the offer does not say.
    pub up: Option<bool>,
}

/// What a NUT-18 request asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asked {
    pub id: String,
    /// In the unit: sats, or cents.
    pub amount: u64,
    /// `sat` or `usd`.
    pub unit: String,
    pub mints: Vec<String>,
    /// The request names a lock (`nut10`) the payment must carry.
    pub locked: bool,
}

/// What `build_offer` writes.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OfferParts {
    pub invoice: Option<String>,
    pub request: Option<String>,
    pub up: Option<bool>,
}

/// Why an offer or a link was refused. The verdict never depends on who reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OfferError {
    TooLong,
    BadJson,
    WrongVersion,
    NothingToPay,
    BadInvoice,
    NoAmount,
    BadRequest,
    AmountsDisagree,
    RequiredKeyUnknown,
}

impl OfferError {
    pub fn name(&self) -> &'static str {
        match self {
            OfferError::TooLong => "TooLong",
            OfferError::BadJson => "BadJson",
            OfferError::WrongVersion => "WrongVersion",
            OfferError::NothingToPay => "NothingToPay",
            OfferError::BadInvoice => "BadInvoice",
            OfferError::NoAmount => "NoAmount",
            OfferError::BadRequest => "BadRequest",
            OfferError::AmountsDisagree => "AmountsDisagree",
            OfferError::RequiredKeyUnknown => "RequiredKeyUnknown",
        }
    }
}

impl std::fmt::Display for OfferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl std::error::Error for OfferError {}

// ---------------------------------------------------------------- the four calls

/// Read an offer's text by the rules of PAYLOAD-SPEC.md section 3.
pub fn parse_offer(text: &str) -> Result<Offer, OfferError> {
    parse_offer_bytes(text.as_bytes())
}

/// The same, from the bytes as they came off the tap.
pub fn parse_offer_bytes(bytes: &[u8]) -> Result<Offer, OfferError> {
    if bytes.len() > OFFER_MOST {
        return Err(OfferError::TooLong);
    }
    let v = json::read(bytes, OFFER_DEPTH).ok_or(OfferError::BadJson)?;
    if !matches!(v, Value::Obj(_)) {
        return Err(OfferError::BadJson);
    }
    if !matches!(v.get("v"), Some(Value::Num(n)) if n == "2") {
        return Err(OfferError::WrongVersion);
    }
    // the invoice is read before the request, so an offer with both malformed is refused the same everywhere
    let invoice = match v.get("inv") {
        None => None,
        Some(Value::Str(s)) => {
            read_invoice(s)?;
            Some(s.clone())
        }
        Some(_) => return Err(OfferError::BadInvoice),
    };
    let request = match v.get("req") {
        None => None,
        Some(Value::Str(s)) => Some(s.clone()),
        Some(_) => return Err(OfferError::BadRequest),
    };
    let up = v.get("up").and_then(|u| u.as_bool());
    pair(invoice.as_deref(), request.as_deref(), up)
}

/// Write an offer: `v` first, then `inv`, `req` (padded) and `up`. Refuses what `parse_offer` would.
pub fn build_offer(parts: &OfferParts) -> Result<String, OfferError> {
    let o = pair(parts.invoice.as_deref(), parts.request.as_deref(), parts.up)?;
    let mut t = String::from("{\"v\":2");
    if let Some(i) = &o.invoice {
        t.push_str(&format!(",\"inv\":{}", json::quote(i)));
    }
    if let Some(r) = &o.request {
        t.push_str(&format!(",\"req\":{}", json::quote(r)));
    }
    if let Some(u) = o.up {
        t.push_str(if u { ",\"up\":true" } else { ",\"up\":false" });
    }
    t.push('}');
    if t.len() > OFFER_MOST {
        return Err(OfferError::TooLong);
    }
    Ok(t)
}

/// The BIP-321 text form: `bitcoin:?lightning=<inv>&creq=<req without its padding>`.
pub fn offer_to_link(offer: &Offer) -> String {
    let mut q = Vec::new();
    if let Some(i) = &offer.invoice {
        q.push(format!("lightning={i}"));
    }
    if let Some(r) = &offer.request {
        q.push(format!("creq={}", r.trim_end_matches('=')));
    }
    format!("bitcoin:?{}", q.join("&"))
}

/// Read a BIP-321 link back into an offer (PAYLOAD-SPEC.md section 7). `up` is always None.
pub fn link_to_offer(link: &str) -> Result<Offer, OfferError> {
    let lower = link.get(..8).map(|s| s.to_ascii_lowercase());
    if lower.as_deref() != Some("bitcoin:") {
        return Err(OfferError::NothingToPay);
    }
    let Some((_, query)) = link[8..].split_once('?') else { return Err(OfferError::NothingToPay) };
    let pairs: Vec<(String, &str)> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (k.to_ascii_lowercase(), v)
        })
        .collect();
    if pairs.iter().any(|(k, _)| k.starts_with("req-")) {
        return Err(OfferError::RequiredKeyUnknown);
    }
    // the first lightning value that reads is taken; with none, the first one's refusal
    let mut invoice: Option<(String, u64)> = None;
    let mut first_err: Option<OfferError> = None;
    for (_, v) in pairs.iter().filter(|(k, _)| k == "lightning") {
        let read = unescape(v).ok_or(OfferError::BadInvoice).and_then(|s| {
            let s = if s.bytes().any(|c| c.is_ascii_lowercase()) { s } else { s.to_ascii_lowercase() };
            read_invoice(&s).map(|m| (s, m))
        });
        match read {
            Ok(x) => {
                invoice = Some(x);
                break;
            }
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    if invoice.is_none() {
        if let Some(e) = first_err {
            return Err(e);
        }
    }
    let request = match pairs.iter().find(|(k, _)| k == "creq") {
        None => None,
        Some((_, v)) => {
            let s = unescape(v).ok_or(OfferError::BadRequest)?;
            if s.contains('+') || s.contains('/') {
                return Err(OfferError::BadRequest);
            }
            // by `get`, never by index: a letter of several bytes at place 5 or 6 is no boundary to slice at
            if s.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("creqb1")) {
                // a NUT-26 request is passed on as text, once it is 20 to 4,096 bech32 letters
                // one case for the whole of it, its creqb1 too, as bech32 asks
                let letters = &s[6..];
                let one_case = s.bytes().all(|c| !c.is_ascii_uppercase()) || s.bytes().all(|c| !c.is_ascii_lowercase());
                if s.len() < 20 || s.len() > 4096 || !one_case || !letters.bytes().all(|c| BECH32.contains(&c.to_ascii_lowercase())) {
                    return Err(OfferError::BadRequest);
                }
                Some((s, None))
            } else if s.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("creqa")) {
                Some(read_request(&format!("creqA{}", &s[5..]))?)
            } else {
                return Err(OfferError::BadRequest);
            }
        }
    };
    if invoice.is_none() && request.is_none() {
        return Err(OfferError::NothingToPay);
    }
    if let (Some((_, msat)), Some((_, v))) = (&invoice, pairs.iter().find(|(k, _)| k == "amount")) {
        let agrees = unescape(v).and_then(|a| btc_to_sats(&a)).map(|sats| msat % 1000 == 0 && sats == msat / 1000).unwrap_or(false);
        if !agrees {
            return Err(OfferError::AmountsDisagree);
        }
    }
    let (request, asked) = match request {
        Some((r, a)) => (Some(r), a),
        None => (None, None),
    };
    agree(Offer { msat: invoice.as_ref().map(|i| i.1), invoice: invoice.map(|i| i.0), request, asked, up: None })
}

// ---------------------------------------------------------------- the pair

fn pair(invoice: Option<&str>, request: Option<&str>, up: Option<bool>) -> Result<Offer, OfferError> {
    let msat = match invoice {
        Some(i) => Some(read_invoice(i)?),
        None => None,
    };
    let (req, asked) = match request {
        Some(r) => {
            let (r, a) = read_request(r)?;
            (Some(r), a)
        }
        None => (None, None),
    };
    if msat.is_none() && req.is_none() {
        return Err(OfferError::NothingToPay);
    }
    agree(Offer { invoice: invoice.map(str::to_string), msat, request: req, asked, up })
}

/// A sat request beside an invoice must ask for exactly the invoice's amount.
fn agree(o: Offer) -> Result<Offer, OfferError> {
    if let (Some(msat), Some(a)) = (o.msat, &o.asked) {
        if a.unit == "sat" && a.amount.checked_mul(1000) != Some(msat) {
            return Err(OfferError::AmountsDisagree);
        }
    }
    Ok(o)
}

/// `%XX` decoded once, nothing else (`+` stays a plus). None for a bad escape or bytes that are not UTF-8.
fn unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut k = 0;
    while k < b.len() {
        if b[k] == b'%' {
            let h = std::str::from_utf8(b.get(k + 1..k + 3)?).ok()?;
            if !h.bytes().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(h, 16).ok()?);
            k += 3;
        } else {
            out.push(b[k]);
            k += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// A link's `amount`: digits, at most one point and eight digits after it; in sats.
fn btc_to_sats(a: &str) -> Option<u64> {
    let (whole, frac) = a.split_once('.').unwrap_or((a, ""));
    if whole.is_empty() || !whole.bytes().all(|c| c.is_ascii_digit()) || whole.len() > 8 {
        return None;
    }
    if a.contains('.') && (frac.is_empty() || frac.len() > 8 || !frac.bytes().all(|c| c.is_ascii_digit())) {
        return None;
    }
    let w: u64 = whole.parse().ok()?;
    let f: u64 = if frac.is_empty() { 0 } else { format!("{frac:0<8}").parse().ok()? };
    w.checked_mul(100_000_000)?.checked_add(f)
}

// ---------------------------------------------------------------- the invoice's grammar

const BECH32: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const NETWORKS: [&str; 5] = ["bc", "tb", "tbs", "bcrt", "sb"];
const MSAT_MOST: u128 = 2_100_000_000_000_000_000;

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for v in values {
        let b = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ (*v as u32);
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// A BOLT11 invoice's amount in millisats, read by PAYLOAD-SPEC.md section 3: 20 to 2,048 bytes, all
/// lower case, `ln`, a network, an amount with no leading zero (a `p` amount ends in 0), the separator
/// (the last `1`), bech32 letters, and a checksum that holds. NoAmount for an invoice that names none.
pub fn read_invoice(s: &str) -> Result<u64, OfferError> {
    let bad = Err(OfferError::BadInvoice);
    if s.len() < 20 || s.len() > 2048 || !s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) {
        return bad;
    }
    let Some(sep) = s.rfind('1') else { return bad };
    let (hrp, data) = (&s[..sep], &s[sep + 1..]);
    let Some(rest) = hrp.strip_prefix("ln") else { return bad };
    if data.len() < 6 {
        return bad;
    }
    let mut values: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
    values.push(0);
    values.extend(hrp.bytes().map(|c| c & 31));
    for c in data.bytes() {
        match BECH32.iter().position(|x| *x == c) {
            Some(p) => values.push(p as u8),
            None => return bad,
        }
    }
    if polymod(&values) != 1 {
        return bad;
    }
    let net_end = rest.bytes().position(|c| c.is_ascii_digit()).unwrap_or(rest.len());
    let (net, amount) = rest.split_at(net_end);
    if !NETWORKS.contains(&net) {
        return bad;
    }
    if amount.is_empty() {
        return Err(OfferError::NoAmount);
    }
    let digits_end = amount.bytes().position(|c| !c.is_ascii_digit()).unwrap_or(amount.len());
    let (digits, unit) = amount.split_at(digits_end);
    if digits.starts_with('0') || digits.len() > 20 || unit.len() > 1 {
        return bad;
    }
    let n: u128 = digits.parse().map_err(|_| OfferError::BadInvoice)?;
    let msat = match unit {
        "" => n * 100_000_000_000,
        "m" => n * 100_000_000,
        "u" => n * 100_000,
        "n" => n * 100,
        "p" if n.is_multiple_of(10) => n / 10,
        _ => return bad,
    };
    if msat == 0 || msat > MSAT_MOST {
        return bad;
    }
    Ok(msat as u64)
}

/// The invoice's payment hash (its `p` field), hex, for a payer's memory of what it paid.
pub fn payment_hash(invoice: &str) -> Option<String> {
    let sep = invoice.rfind('1')?;
    let words: Vec<u8> = invoice[sep + 1..].bytes().map(|c| BECH32.iter().position(|x| *x == c).map(|p| p as u8)).collect::<Option<_>>()?;
    // 7 words of time, then tagged fields, then 104 words of signature and 6 of checksum
    let body = words.get(7..words.len().checked_sub(110)?)?;
    let mut k = 0;
    while k + 3 <= body.len() {
        let (tag, len) = (body[k], (body[k + 1] as usize) << 5 | body[k + 2] as usize);
        let data = body.get(k + 3..k + 3 + len)?;
        if tag == 1 && len == 52 {
            let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
            for w in data {
                acc = (acc << 5) | *w as u32;
                bits += 5;
                if bits >= 8 {
                    bits -= 8;
                    out.push((acc >> bits) as u8);
                    acc &= (1 << bits) - 1;
                }
            }
            return (out.len() == 32).then(|| crate::util::hex(&out));
        }
        k += 3 + len;
    }
    None
}

// ---------------------------------------------------------------- the request (NUT-18)

/// The most a request may ask, in its unit: the largest whole number every library's numbers hold exactly.
pub const REQUEST_MOST: u64 = (1 << 53) - 1;

/// A request's text checked and given back as `creqA` with padded base64, with what it asks. Inside a
/// tap the prefix is `creqA` exactly; a link's is read in any case and written so before this.
fn read_request(s: &str) -> Result<(String, Option<Asked>), OfferError> {
    let bad = Err(OfferError::BadRequest);
    if s.len() < 20 || s.len() > 4096 || !s.is_ascii() || !s.starts_with("creqA") {
        return bad;
    }
    let Some(bytes) = base64url(&s[5..]) else { return bad };
    let Some(Cbor::Map(m)) = cbor_read(&bytes, 8) else { return bad };
    let get = |k: &str| m.iter().find(|(x, _)| x == k).map(|(_, v)| v);
    let id = match get("i") {
        Some(Cbor::Text(t)) if !t.is_empty() => t.clone(),
        _ => return bad,
    };
    let amount = match get("a") {
        Some(Cbor::Uint(a)) if *a > 0 && *a <= REQUEST_MOST => *a,
        _ => return bad,
    };
    let unit = match get("u") {
        Some(Cbor::Text(t)) if t == "sat" || t == "usd" => t.clone(),
        _ => return bad,
    };
    let mints: Vec<String> = match get("m") {
        Some(Cbor::Arr(list)) if !list.is_empty() => {
            let mut out = Vec::new();
            for x in list {
                match x {
                    Cbor::Text(t) if !t.is_empty() => out.push(t.clone()),
                    _ => return bad,
                }
            }
            out
        }
        _ => return bad,
    };
    // the other keys NUT-18 names, when present, are of the kind it gives them
    let text = |c: Option<&Cbor>| matches!(c, Some(Cbor::Text(_)));
    let fits = |k: &str, ok: &dyn Fn(&Cbor) -> bool| get(k).map(ok).unwrap_or(true);
    let ok = fits("s", &|v| matches!(v, Cbor::Bool(_)))
        && fits("d", &|v| matches!(v, Cbor::Text(_)))
        && fits("t", &|v| matches!(v, Cbor::Arr(a) if a.iter().all(|x| matches!(x, Cbor::Map(_)))))
        && fits("nut10", &|v| match v {
            Cbor::Map(l) => text(l.iter().find(|(k, _)| k == "k").map(|(_, v)| v)) && text(l.iter().find(|(k, _)| k == "d").map(|(_, v)| v)),
            _ => false,
        });
    if !ok {
        return bad;
    }
    let locked = get("nut10").is_some();
    Ok((format!("creqA{}", base64url_write(&bytes, true)), Some(Asked { id, amount, unit, mints, locked })))
}

/// An offer whose invoice came later, by M11: the invoice joined to the offer's request, checked as a
/// pair but not for size (the writer sent it apart because the two did not fit one offer).
pub fn join_invoice(offer: &Offer, invoice: &str) -> Result<Offer, OfferError> {
    let msat = read_invoice(invoice)?;
    agree(Offer { invoice: Some(invoice.to_string()), msat: Some(msat), ..offer.clone() })
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// URL-safe base64, with or without its `=` padding, the unused bits of the last letter zero.
pub fn base64url(s: &str) -> Option<Vec<u8>> {
    let body = s.trim_end_matches('=');
    let pad = s.len() - body.len();
    if pad > 2 || (pad > 0 && !s.len().is_multiple_of(4)) || body.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in body.bytes() {
        let v = B64.iter().position(|x| *x == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if acc != 0 {
        return None;
    }
    if pad > 0 && !(body.len() + pad).is_multiple_of(4) {
        return None;
    }
    if pad > 0 && pad != (4 - body.len() % 4) % 4 {
        return None;
    }
    Some(out)
}

pub fn base64url_write(b: &[u8], padded: bool) -> String {
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for chunk in b.chunks(3) {
        let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
        let letters = chunk.len() + 1;
        for k in 0..4 {
            if k < letters {
                s.push(B64[(n >> (18 - 6 * k)) as usize & 63] as char);
            } else if padded {
                s.push('=');
            }
        }
    }
    s
}

/// A NUT-18 request for a tap: no transport, single use, no lock (`creqA`, padded).
pub fn request_text(id: &str, amount: u64, unit: &str, mints: &[String]) -> String {
    let mut b = vec![0xa6];
    let text = |b: &mut Vec<u8>, s: &str| {
        cbor_head(b, 3, s.len() as u64);
        b.extend_from_slice(s.as_bytes());
    };
    text(&mut b, "t");
    b.push(0x80);
    text(&mut b, "i");
    text(&mut b, id);
    text(&mut b, "a");
    cbor_head(&mut b, 0, amount);
    text(&mut b, "u");
    text(&mut b, unit);
    text(&mut b, "m");
    cbor_head(&mut b, 4, mints.len() as u64);
    for m in mints {
        text(&mut b, m);
    }
    text(&mut b, "s");
    b.push(0xf5);
    format!("creqA{}", base64url_write(&b, true))
}

/// A CBOR head: the major type and its number in the fewest bytes.
pub fn cbor_head(b: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    match n {
        0..=23 => b.push(m | n as u8),
        24..=0xff => b.extend([m | 24, n as u8]),
        0x100..=0xffff => {
            b.push(m | 25);
            b.extend((n as u16).to_be_bytes());
        }
        0x10000..=0xffff_ffff => {
            b.push(m | 26);
            b.extend((n as u32).to_be_bytes());
        }
        _ => {
            b.push(m | 27);
            b.extend(n.to_be_bytes());
        }
    }
}

// ---------------------------------------------------------------- a small CBOR reader

/// The CBOR NUT-18 and cashuB tokens use: definite lengths only, text keys, no tags, no floats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cbor {
    Uint(u64),
    Neg(u64),
    Bytes(Vec<u8>),
    Text(String),
    Arr(Vec<Cbor>),
    /// Text keys in the order written; never one twice.
    Map(Vec<(String, Cbor)>),
    Bool(bool),
    Null,
}

/// One whole CBOR item, no more and no fewer bytes, at most `depth` maps and arrays deep.
pub fn cbor_read(b: &[u8], depth: usize) -> Option<Cbor> {
    let mut at = 0;
    let v = cbor_item(b, &mut at, depth)?;
    (at == b.len()).then_some(v)
}

fn cbor_len(b: &[u8], at: &mut usize, ai: u8) -> Option<u64> {
    let n = match ai {
        0..=23 => return Some(ai as u64),
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => return None,
    };
    let s = b.get(*at..*at + n)?;
    *at += n;
    Some(s.iter().fold(0u64, |a, x| (a << 8) | *x as u64))
}

fn cbor_item(b: &[u8], at: &mut usize, depth: usize) -> Option<Cbor> {
    let first = *b.get(*at)?;
    *at += 1;
    let (major, ai) = (first >> 5, first & 31);
    if major == 7 {
        return match ai {
            20 => Some(Cbor::Bool(false)),
            21 => Some(Cbor::Bool(true)),
            22 => Some(Cbor::Null),
            _ => None,
        };
    }
    let n = cbor_len(b, at, ai)?;
    let take = |at: &mut usize| -> Option<Vec<u8>> {
        let n = usize::try_from(n).ok()?;
        let s = b.get(*at..at.checked_add(n)?)?.to_vec();
        *at += n;
        Some(s)
    };
    match major {
        0 => Some(Cbor::Uint(n)),
        1 => Some(Cbor::Neg(n)),
        2 => take(at).map(Cbor::Bytes),
        3 => String::from_utf8(take(at)?).ok().map(Cbor::Text),
        4 => {
            if depth == 0 || n > (b.len() - *at) as u64 {
                return None;
            }
            (0..n).map(|_| cbor_item(b, at, depth - 1)).collect::<Option<Vec<_>>>().map(Cbor::Arr)
        }
        5 => {
            if depth == 0 || n > (b.len() - *at) as u64 {
                return None;
            }
            let mut out: Vec<(String, Cbor)> = Vec::new();
            for _ in 0..n {
                let Cbor::Text(k) = cbor_item(b, at, 0)? else { return None };
                if out.iter().any(|(x, _)| *x == k) {
                    return None;
                }
                let v = cbor_item(b, at, depth - 1)?;
                out.push((k, v));
            }
            Some(Cbor::Map(out))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn base64_both_ways() {
        for n in 0..10 {
            let b: Vec<u8> = (0..n as u8).map(|x| x.wrapping_mul(37).wrapping_add(250)).collect();
            assert_eq!(base64url(&base64url_write(&b, true)), Some(b.clone()));
            assert_eq!(base64url(&base64url_write(&b, false)), Some(b.clone()));
        }
        assert_eq!(base64url("QQ"), Some(b"A".to_vec()));
        assert_eq!(base64url("QR"), None);
        assert_eq!(base64url("QQ="), None);
        assert_eq!(base64url("Q"), None);
    }
}
