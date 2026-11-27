//! The four payload calls for JavaScript, and nothing more: a page can be neither a tap's receiver
//! (Web Bluetooth has no peripheral role) nor a payer that keeps the proximity rule, so no tap session
//! is here. Each call answers JSON text: `{"verdict":"ok","offer":{…}}`, `{"verdict":"BadJson"}`,
//! `{"text":"…"}` or `{"error":"TooLong"}`, the same shapes the shared vectors use. A host calls them
//! through `bindings/wasm/payload.mjs`, which checks each argument's kind before it crosses.

use wasm_bindgen::prelude::wasm_bindgen;

use crate::payload::{self, Offer, OfferError, OfferParts};

fn verdict(r: Result<Offer, OfferError>) -> String {
    match r {
        Ok(o) => serde_json::json!({ "verdict": "ok", "offer": o }).to_string(),
        Err(e) => serde_json::json!({ "verdict": e.name() }).to_string(),
    }
}

/// An offer's bytes, as they came off the tap.
#[wasm_bindgen(js_name = parseOffer)]
pub fn parse_offer(bytes: &[u8]) -> String {
    verdict(payload::parse_offer_bytes(bytes))
}

/// `parts` is `{"invoice","request","up"}` as JSON.
#[wasm_bindgen(js_name = buildOffer)]
pub fn build_offer(parts: &str) -> String {
    match serde_json::from_str::<OfferParts>(parts) {
        Ok(p) => match payload::build_offer(&p) {
            Ok(t) => serde_json::json!({ "text": t }).to_string(),
            Err(e) => serde_json::json!({ "error": e.name() }).to_string(),
        },
        Err(_) => serde_json::json!({ "error": "BadJson" }).to_string(),
    }
}

/// `offer` is an Offer as JSON, as `parseOffer` gives it. Its parts go through `buildOffer`'s checks first, so a
/// host that made the object by hand gets an error name, never a link carrying what no reader would take:
/// `{"text":"bitcoin:?…"}` or `{"error":"…"}`.
#[wasm_bindgen(js_name = offerToLink)]
pub fn offer_to_link(offer: &str) -> String {
    let Ok(o) = serde_json::from_str::<Offer>(offer) else { return serde_json::json!({ "error": "BadJson" }).to_string() };
    // A bech32 request (`creqb1`) comes only from a link and is passed on as text: no tap offer carries one, so
    // `buildOffer`'s checks would refuse it. Its link is checked by reading it back instead.
    if o.request.as_deref().is_some_and(|r| r.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("creqb1"))) {
        let text = payload::offer_to_link(&o);
        return match payload::link_to_offer(&text) {
            Ok(back) if back.invoice == o.invoice && back.request == o.request => serde_json::json!({ "text": text }).to_string(),
            Ok(_) => serde_json::json!({ "error": "BadRequest" }).to_string(),
            Err(e) => serde_json::json!({ "error": e.name() }).to_string(),
        };
    }
    let parts = OfferParts { invoice: o.invoice.clone(), request: o.request.clone(), up: None };
    match payload::build_offer(&parts).and_then(|t| payload::parse_offer(&t)) {
        Ok(checked) if checked.invoice == o.invoice && checked.request == o.request => serde_json::json!({ "text": payload::offer_to_link(&o) }).to_string(),
        Ok(_) => serde_json::json!({ "error": "BadRequest" }).to_string(),
        Err(e) => serde_json::json!({ "error": e.name() }).to_string(),
    }
}

#[wasm_bindgen(js_name = linkToOffer)]
pub fn link_to_offer(link: &str) -> String {
    verdict(payload::link_to_offer(link))
}
