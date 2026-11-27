//! What the platform implements (radios, storage, clock, prompts), as UniFFI
//! foreign traits: Swift and Kotlin classes implement them and pass them in.

use std::sync::Arc;

// ---------------------------------------------------------------- NFC

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum NfcError {
    /// The card left the field (or never answered).
    #[error("the card was taken away")]
    Gone,
    /// The person closed the reader sheet.
    #[error("cancelled")]
    Cancelled,
    /// This phone has no reader, or the app lacks the entitlement.
    #[error("no card reader")]
    NoReader,
    #[error("{msg}")]
    Other { msg: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for NfcError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        NfcError::Other { msg: e.reason }
    }
}

/// The phone's ISO 7816 reader. iOS: `NFCTagReaderSession` with the card's AID in
/// `com.apple.developer.nfc.readersession.iso7816.select-identifiers`; Android:
/// reader mode and `IsoDep` with a timeout of several seconds.
#[uniffi::export(with_foreign)]
pub trait NfcTransport: Send + Sync {
    /// Open the reader sheet with `prompt` and wait until a card is in the field.
    fn begin(&self, prompt: String) -> Result<(), NfcError>;
    /// One APDU out, the answer back (data ‖ SW1 SW2).
    fn transceive(&self, apdu: Vec<u8>) -> Result<Vec<u8>, NfcError>;
    /// Change the sheet's line while the card is held.
    fn say(&self, line: String);
    /// Close the sheet with a last line (`ok` false: an error look).
    fn end(&self, line: String, ok: bool);
}

// ---------------------------------------------------------------- clock

/// The card's clock is Bitcoin block headers (doc §4.7). The app keeps a recent
/// header (Esplora `/api/blocks/tip/hash`, `/api/block/<hash>/header`) and never
/// fetches one during a tap.
#[uniffi::export(with_foreign)]
pub trait Clock: Send + Sync {
    /// The newest 80-byte header this phone holds, if any.
    fn latest_header(&self) -> Option<Vec<u8>>;
    /// The phone's Unix time in seconds.
    fn now(&self) -> u64;
}

/// A clock with the phone's time and no header (the card is then told the time as a note only).
pub struct SystemClock;

/// The phone's time and no header.
#[uniffi::export]
pub fn system_clock() -> Arc<dyn Clock> {
    Arc::new(SystemClock)
}

impl Clock for SystemClock {
    fn latest_header(&self) -> Option<Vec<u8>> {
        None
    }
    fn now(&self) -> u64 {
        crate::util::now_secs()
    }
}

// ---------------------------------------------------------------- journal

/// Durable storage for the payments' steps. Every write must be on disk when `put` returns: from the
/// card's signature (or the phone's ecash) to the payout the app carries the money, and a crash in
/// between loses it unless it was written.
#[uniffi::export(with_foreign)]
pub trait Journal: Send + Sync {
    fn put(&self, key: String, value: String) -> bool;
    fn get(&self, key: String) -> Option<String>;
    fn remove(&self, key: String);
    /// Every key that begins with `prefix`.
    fn keys(&self, prefix: String) -> Vec<String>;
}

/// Where the integrator keeps the journal's generation OUTSIDE the journal (the keychain, the app's
/// preferences): a journal restored from a backup or copied from another device then reads lower than
/// the number kept here, and `open` refuses it (`PayError::JournalRolledBack`). `set` answers whether the
/// number is kept. Optional: without it a rolled-back journal is not detected.
#[uniffi::export(with_foreign)]
pub trait GenerationStore: Send + Sync {
    fn get(&self) -> Option<u64>;
    fn set(&self, generation: u64) -> bool;
}

/// A generation store in memory, for tests.
#[derive(Default)]
pub struct MemoryGeneration(pub std::sync::Mutex<Option<u64>>);

impl GenerationStore for MemoryGeneration {
    fn get(&self) -> Option<u64> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn set(&self, generation: u64) -> bool {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(generation);
        true
    }
}

/// An in-memory journal, for tests and previews. Not durable.
#[derive(Default)]
pub struct MemoryJournal {
    map: std::sync::Mutex<std::collections::BTreeMap<String, String>>,
}

impl MemoryJournal {
    pub fn new() -> Arc<Self> {
        Arc::new(MemoryJournal::default())
    }
}

/// An in-memory journal, for tests and previews only: a real app's must be on disk.
#[uniffi::export]
pub fn memory_journal() -> Arc<dyn Journal> {
    MemoryJournal::new()
}

impl Journal for MemoryJournal {
    fn put(&self, key: String, value: String) -> bool {
        self.map.lock().unwrap().insert(key, value);
        true
    }
    fn get(&self, key: String) -> Option<String> {
        self.map.lock().unwrap().get(&key).cloned()
    }
    fn remove(&self, key: String) {
        self.map.lock().unwrap().remove(&key);
    }
    fn keys(&self, prefix: String) -> Vec<String> {
        self.map.lock().unwrap().keys().filter(|k| k.starts_with(&prefix)).cloned().collect()
    }
}

// ---------------------------------------------------------------- HTTP

#[derive(Debug, Clone, uniffi::Record)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    /// JSON, or empty for a GET
    pub body: String,
    /// lower-case names: `authorization` for an engine; none for a mint
    pub headers: std::collections::HashMap<String, String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum FetchError {
    #[error("unreachable: {msg}")]
    Unreachable { msg: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for FetchError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        FetchError::Unreachable { msg: e.reason }
    }
}

/// How mints and the engine are reached. The crate's default is `ReqwestFetch` (clearnet, rustls); an
/// app that reaches mints over Tor passes its own.
///
/// `fetch` is called from several threads at once: the keys of up to eight keysets are asked at the same
/// time (`MintClient::keysets_for`), each on a thread of its own. An implementation, in Swift or Kotlin
/// as in Rust, must take concurrent calls (no shared state without a lock, nothing tied to one thread),
/// and blocks its caller's thread until the answer is had. It should read at most a few MiB of an
/// answer, as `ReqwestFetch` does (`BODY_MOST`).
///
/// It never follows a redirect: a 3xx is handed back as it came (its status in `HttpResponse`), and
/// `MintClient` reads it as no answer. A client that follows redirects by itself (URLSession and OkHttp
/// do by default, Dart's for a GET) must be told not to; one that cannot be must answer
/// `FetchError::Unreachable` whenever the address it ended at is not the one asked. A swap carries the
/// payer's bearer pieces, and a redirect to another address (an http one above all) would send them on.
/// `HttpResponse` carries no final address, so the crate cannot check this for a foreign client.
#[uniffi::export(with_foreign)]
pub trait HttpFetch: Send + Sync {
    fn fetch(&self, request: HttpRequest) -> Result<HttpResponse, FetchError>;
}

/// The most of an answer the crate's own client reads (4 MiB): a mint's keys, a swap's or a restore's answer is a few
/// kilobytes; one that runs on is no answer (`FetchError::Unreachable`), never read whole into memory.
pub const BODY_MOST: u64 = 4 << 20;

pub struct ReqwestFetch {
    client: reqwest::blocking::Client,
}

/// The crate's own HTTPS client (clearnet, rustls), for apps that do not bring theirs.
#[uniffi::export]
pub fn reqwest_fetch(timeout_secs: u32) -> Arc<dyn HttpFetch> {
    ReqwestFetch::new(timeout_secs)
}

impl ReqwestFetch {
    /// The mints' client: no redirect is followed (a 3xx is handed back, and `MintClient` reads it as no
    /// answer), so a body never goes anywhere the mint's own url did not name.
    pub fn new(timeout_secs: u32) -> Arc<Self> {
        Arc::new(ReqwestFetch { client: Self::builder(timeout_secs).build().expect("an HTTP client") })
    }

    /// The engine's client: no redirect, and https only (the loopback's http is taken in a build with the
    /// `test-loopback` feature, for the tests' stand-in engine).
    pub fn new_engine(timeout_secs: u32) -> Arc<Self> {
        let b = Self::builder(timeout_secs);
        let b = if cfg!(feature = "test-loopback") { b } else { b.https_only(true) };
        Arc::new(ReqwestFetch { client: b.build().expect("an HTTP client") })
    }

    fn builder(timeout_secs: u32) -> reqwest::blocking::ClientBuilder {
        reqwest::blocking::Client::builder().timeout(std::time::Duration::from_secs(timeout_secs.max(1) as u64)).redirect(reqwest::redirect::Policy::none())
    }
}

impl HttpFetch for ReqwestFetch {
    fn fetch(&self, r: HttpRequest) -> Result<HttpResponse, FetchError> {
        let mut req = if r.method.eq_ignore_ascii_case("POST") { self.client.post(&r.url).header("content-type", "application/json").body(r.body) } else { self.client.get(&r.url) };
        for (k, v) in r.headers.iter().filter(|(k, _)| k.as_str() != "content-type") {
            req = req.header(k.as_str(), v.as_str());
        }
        let mut res = req.send().map_err(|e| FetchError::Unreachable { msg: e.to_string() })?;
        let status = res.status().as_u16();
        // at most BODY_MOST bytes read (P2-H23): one more read than that is an answer that runs on, and no answer
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(&mut res, BODY_MOST + 1), &mut bytes).map_err(|e| FetchError::Unreachable { msg: e.to_string() })?;
        if bytes.len() as u64 > BODY_MOST {
            return Err(FetchError::Unreachable { msg: format!("an answer longer than {BODY_MOST} bytes") });
        }
        // as `text()` read it: UTF-8, anything that does not read replaced
        let body = String::from_utf8_lossy(&bytes).into_owned();
        Ok(HttpResponse { status, body })
    }
}
