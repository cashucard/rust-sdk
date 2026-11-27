//! The receiving phone's GATT server logic,
//! with the radio behind `BlePeripheral` and the screen behind `BleEvents`.
//!
//! One `TapReceiver` per offer: a fresh service UUID and fresh keys. Advertise only while the offer is
//! on screen; off the air at the payer's first write; one payer at a time; 3 s to finish the
//! handshake; the offer once a link. A link that ends before anything was paid on it (no ecash heard, no
//! paid word for the invoice) puts the receiver back on the air; one central takes the place at most
//! `TAKES_MOST` times in `TAKES_WINDOW`. The payer's "paid" word is a hint only: the wallet decides. Ecash comes
//! only to an offer that carries a request, and is answered once (`answer_ecash`, or 504 after 25 s).
//! Change goes back over the same link only locked to the key the payer sent with its ecash.
//!
//! Every call to the radio (`BlePeripheral`) and the screen (`BleEvents`) is made in order with the
//! receiver's lock let go, by whichever thread is telling them now: a handler may call the receiver back
//! from inside the call (its calls are told after the one it is in), and a slow handler holds up only the
//! calls behind it, never the receiver's lock.

use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use super::crypto::{self, Assembled, Assembler};
use super::session::{carries_ecash, kind, Role, Session, Step};
use crate::json::{self, Value};
use crate::payload::{self, Cbor};

/// The receiver's states, for the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TapState {
    /// on the air, waiting for a payer
    Searching,
    /// a payer subscribed to a near door; detail: "left" or "right"
    Nearby,
    /// no payer near any more
    Far,
    /// a payer's first word took the place; off the air
    Connecting,
    /// the handshake is done: show the four digits
    Linked,
    /// the offer went over
    OfferSent,
    /// the payer left, or the link ended, after its ecash was heard or it said it paid: this receiver is spent
    Gone,
    /// the other phone speaks another version
    Version,
    /// stopped by the app
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteAnswer {
    Success,
    /// a write from a central that is not the payer, or on another characteristic
    InsufficientAuthorization,
}

/// What became of change sent (M7), as the payer's word (M8) arrives or does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeWord {
    /// the payer has it written down
    Kept,
    /// the wait ran out, the payer left, or this receiver stopped first: keep the token and hand it over another way
    NotHanded,
    /// the payer said kept after `NotHanded` was told: it was handed over after all
    Late,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TapError {
    /// the offer's text is one `parse_offer` refuses
    BadOffer(payload::OfferError),
}

impl std::fmt::Display for TapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TapError::BadOffer(e) => write!(f, "that offer is refused: {e}"),
        }
    }
}

impl std::error::Error for TapError {}

/// The platform's BLE peripheral (iOS `CBPeripheralManager`; Android `BluetoothLeAdvertiser` and
/// `BluetoothGattServer`). UUIDs are RFC 4122 strings.
pub trait BlePeripheral: Send + Sync {
    /// One primary service: `out` (notify), `in` (write with response), and the two near doors (notify).
    fn add_service(&self, service: String, out_char: String, in_char: String, near_left: String, near_right: String);
    /// Connectable, the one 128-bit service UUID and nothing else.
    fn start_advertising(&self, service: String);
    fn stop_advertising(&self);
    /// Notify one central. false: the queue is full; call `on_ready_to_update` when it drains.
    fn notify(&self, central: String, characteristic: String, value: Vec<u8>) -> bool;
    /// The most one notification to this central carries.
    fn max_update_len(&self, central: String) -> u32;
    fn remove_service(&self);
}

/// What the receiver tells the app.
pub trait BleEvents: Send + Sync {
    fn state(&self, state: TapState, detail: String);
    /// The four digits, shown over the QR.
    fn code(&self, code: String);
    /// The payer says it paid this invoice (tail matched). Ask the wallet; PAID only on its word.
    fn paid_word(&self, tail: String);
    /// The payer could not pay: its own words (at most 240 characters), to be shown as the payer's.
    fn gave_up(&self, sentence: String);
    /// Ecash for the request (M5). Take it off this thread (the money calls block), then answer with
    /// `answer_ecash`; no answer in 25 s answers 504.
    fn ecash(&self, payment: String);
    /// What became of change sent with `send_change`.
    fn change_word(&self, word: ChangeWord);
}

/// A call to the app, its radio's or its screen's, made with the state's lock let go (`flush`): a handler
/// may call the receiver back from inside it.
enum Call {
    AddService(String, String, String, String, String),
    StartAdvertising(String),
    StopAdvertising,
    RemoveService,
    /// a near door's one byte, with no queue behind it
    Notify(String, String, Vec<u8>),
    /// the frames waiting in `State::queue`, in order, until the radio's queue is full
    Pump,
    State(TapState, String),
    Code(String),
    PaidWord(String),
    GaveUp(String),
    Ecash(String),
    ChangeWord(ChangeWord),
}

struct State {
    started: bool,
    advertising: bool,
    finished: bool,
    linked: bool,
    offer_sent: bool,
    talking_to: Option<String>,
    subscribed: Vec<String>,
    near: Vec<(String, String)>,
    session: Option<Session>,
    arriving: Assembler,
    queue: Vec<(String, String, Vec<u8>)>,
    /// bumps whenever a place is taken or let go, so a stale clock does nothing
    generation: u64,
    code: Option<String>,
    payment_heard: bool,
    /// the payer said it paid this invoice (its tail matched) on this link
    paid_word_heard: bool,
    result_sent: bool,
    change_key: Option<String>,
    change_sent: bool,
    change_answered: bool,
    /// repeat requests (M12) answered on this link: at most `AGAINS_MOST`, then the link is ended
    agains: u32,
    /// messages heard on this link: the idle clock lets a silent linked payer go
    heard: u64,
    /// test hook: the receiver's key and nonce for the next session
    fixed: Option<([u8; 32], [u8; 16])>,
    /// what is to be told to the app, in order, once the lock is let go
    out: VecDeque<Call>,
    /// a thread is telling `out` now: a call that re-enters from a handler only adds to it
    draining: bool,
    /// the most one notification carries, per central, as the radio said before the lock was taken
    mtu: HashMap<String, usize>,
    /// how often each central took the place, and since when (`TAKES_MOST` in `TAKES_WINDOW`)
    takes: HashMap<String, (u32, Instant)>,
}

impl State {
    fn tell(&mut self, c: Call) {
        self.out.push_back(c);
    }
}

/// The most centrals whose notification size is kept.
const MTUS_KEPT: usize = 64;
/// The most centrals whose takes are counted: past it, the oldest count goes.
const TAKES_KEPT: usize = 64;

/// The receiver's clocks, on one thread of its own, started at the first clock and ended with the receiver.
struct Timers {
    jobs: Mutex<Jobs>,
    wake: Condvar,
    /// threads started (one per receiver)
    spawned: AtomicUsize,
}

#[derive(Default)]
struct Jobs {
    heap: BinaryHeap<Job>,
    next: u64,
    running: bool,
    /// the receiver is gone: the thread ends
    closed: bool,
}

type Clocked = Box<dyn FnOnce(&TapReceiver) + Send>;

struct Job {
    at: Instant,
    n: u64,
    f: Clocked,
}

impl PartialEq for Job {
    fn eq(&self, o: &Self) -> bool {
        (self.at, self.n) == (o.at, o.n)
    }
}
impl Eq for Job {}
impl PartialOrd for Job {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Job {
    /// the earliest first (`BinaryHeap` pops its greatest), and of two at one instant the one set first
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        (o.at, o.n).cmp(&(self.at, self.n))
    }
}

/// The clocks' thread: each job at its time, with the receiver if it is still there. A job that panics (an app
/// handler it tells, say) is that job lost, never the thread: every later clock of the receiver still fires.
fn run_timers(t: Arc<Timers>, me: Weak<TapReceiver>) {
    let mut j = t.jobs.lock().unwrap();
    loop {
        if j.closed {
            j.running = false;
            return;
        }
        let now = Instant::now();
        match j.heap.peek().map(|x| x.at) {
            None => j = t.wake.wait(j).unwrap(),
            Some(at) if at > now => j = t.wake.wait_timeout(j, at - now).unwrap().0,
            Some(_) => {
                let job = j.heap.pop().unwrap();
                drop(j);
                match me.upgrade() {
                    Some(rx) => {
                        let f = job.f;
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&rx)));
                        drop(rx);
                    }
                    None => {
                        t.jobs.lock().unwrap_or_else(|e| e.into_inner()).running = false;
                        return;
                    }
                }
                j = t.jobs.lock().unwrap_or_else(|e| e.into_inner());
            }
        }
    }
}

/// The most repeat requests (M12) one link is answered: each answer may be eight sealed frames.
pub const AGAINS_MOST: u32 = 8;
/// The most times one central may take the place (its first word) in `TAKES_WINDOW`: a central that links and
/// leaves before paying puts the receiver back on the air, so it is not let do so for ever. (A central that
/// changes its address is another central: this bounds one, not a radio.)
pub const TAKES_MOST: u32 = 3;
pub const TAKES_WINDOW: Duration = Duration::from_secs(60);

pub struct TapReceiver {
    service: [u8; 16],
    invoice: Option<String>,
    takes_ecash: bool,
    offer: String,
    radio: Arc<dyn BlePeripheral>,
    events: Arc<dyn BleEvents>,
    state: Mutex<State>,
    waits: Waits,
    me: Mutex<Weak<TapReceiver>>,
    timers: Arc<Timers>,
}

impl Drop for TapReceiver {
    fn drop(&mut self) {
        self.timers.jobs.lock().unwrap_or_else(|e| e.into_inner()).closed = true;
        self.timers.wake.notify_all();
    }
}

/// The receiver's clocks.
#[derive(Debug, Clone, Copy)]
pub struct Waits {
    pub handshake: Duration,
    pub result: Duration,
    pub change: Duration,
    /// a linked payer that says nothing for this long lets the receiver go (round 5, H2): the link ends
    pub idle: Duration,
}

impl Default for Waits {
    fn default() -> Self {
        Waits { handshake: Duration::from_secs(3), result: Duration::from_secs(25), change: Duration::from_secs(7), idle: Duration::from_secs(60) }
    }
}

impl Waits {
    /// The three given, `idle` at its default.
    pub fn of(handshake: Duration, result: Duration, change: Duration) -> Self {
        Waits { handshake, result, change, ..Waits::default() }
    }
}

/// What an offer with only an invoice accepts in one message: small words only.
const INVOICE_ONLY_MOST: usize = 4096;

/// Whether `token` (cashuB) is wholly locked to `key`: every piece P2PK to that key alone, with no tag
/// but `sigflag` (the app's rule: change goes back locked to the payer or not at all).
pub fn locked_to(token: &str, key: &str) -> bool {
    let Some(body) = token.strip_prefix("cashuB") else { return false };
    let Some(Cbor::Map(m)) = payload::base64url(body).and_then(|b| payload::cbor_read(&b, 8)) else { return false };
    let Some((_, Cbor::Arr(sets))) = m.iter().find(|(k, _)| k == "t") else { return false };
    let mut n = 0;
    for set in sets {
        let Cbor::Map(s) = set else { return false };
        let Some((_, Cbor::Arr(ps))) = s.iter().find(|(k, _)| k == "p") else { return false };
        for p in ps {
            let Cbor::Map(p) = p else { return false };
            let Some((_, Cbor::Text(secret))) = p.iter().find(|(k, _)| k == "s") else { return false };
            if !secret_locked_to(secret, key) {
                return false;
            }
            n += 1;
        }
    }
    n > 0
}

fn secret_locked_to(secret: &str, key: &str) -> bool {
    let Some(Value::Arr(a)) = json::read(secret.as_bytes(), 4) else { return false };
    if a.len() != 2 || a[0].as_str() != Some("P2PK") {
        return false;
    }
    let s = &a[1];
    if s.get("data").and_then(Value::as_str).map(|d| d.eq_ignore_ascii_case(key)) != Some(true) {
        return false;
    }
    match s.get("tags") {
        None => true,
        Some(Value::Arr(tags)) => tags.iter().all(|t| matches!(t, Value::Arr(x) if x.first().and_then(Value::as_str) == Some("sigflag"))),
        _ => false,
    }
}

/// The key a payer sends with its ecash for change (`changeTo`), lower case, or None.
pub fn change_key_of(payment: &str) -> Option<String> {
    let v = json::read(payment.as_bytes(), 6)?;
    let k = v.get("changeTo")?.as_str()?.to_ascii_lowercase();
    (k.len() == 66 && (k.starts_with("02") || k.starts_with("03")) && k.bytes().all(|c| c.is_ascii_hexdigit())).then_some(k)
}

impl TapReceiver {
    pub fn out_id(&self) -> String {
        crypto::uuid_string(&crypto::out_characteristic(&self.service))
    }
    pub fn in_id(&self) -> String {
        crypto::uuid_string(&crypto::in_characteristic(&self.service))
    }
    fn near_id(&self, left: bool) -> String {
        crypto::uuid_string(&crypto::near_characteristic(&self.service, left))
    }

    /// A receiver for one offer, with a fresh service UUID and keys.
    pub fn new(offer: &str, radio: Arc<dyn BlePeripheral>, events: Arc<dyn BleEvents>) -> Result<Arc<Self>, TapError> {
        Self::with_service(offer, crypto::new_service(), None, radio, events, Waits::default())
    }

    /// For tests and the document's vectors: a given service, fixed receiver keys and clocks.
    pub fn with_service(offer: &str, service: [u8; 16], fixed: Option<([u8; 32], [u8; 16])>, radio: Arc<dyn BlePeripheral>, events: Arc<dyn BleEvents>, waits: Waits) -> Result<Arc<Self>, TapError> {
        let read = payload::parse_offer(offer).map_err(TapError::BadOffer)?;
        let takes_ecash = read.request.is_some();
        let limit = if takes_ecash { crypto::MOST_PAYMENT + 17 } else { INVOICE_ONLY_MOST };
        let me = Arc::new(TapReceiver {
            service,
            invoice: read.invoice,
            takes_ecash,
            offer: offer.to_string(),
            radio,
            events,
            state: Mutex::new(State {
                started: false,
                advertising: false,
                finished: false,
                linked: false,
                offer_sent: false,
                talking_to: None,
                subscribed: vec![],
                near: vec![],
                session: None,
                arriving: Assembler::new(limit),
                queue: vec![],
                generation: 0,
                code: None,
                payment_heard: false,
                paid_word_heard: false,
                result_sent: false,
                change_key: None,
                change_sent: false,
                change_answered: false,
                agains: 0,
                heard: 0,
                fixed,
                out: VecDeque::new(),
                draining: false,
                mtu: HashMap::new(),
                takes: HashMap::new(),
            }),
            waits,
            me: Mutex::new(Weak::new()),
            timers: Arc::new(Timers { jobs: Mutex::new(Jobs::default()), wake: Condvar::new(), spawned: AtomicUsize::new(0) }),
        });
        *me.me.lock().unwrap() = Arc::downgrade(&me);
        Ok(me)
    }

    fn limit(&self) -> usize {
        if self.takes_ecash {
            crypto::MOST_PAYMENT + 17
        } else {
            INVOICE_ONLY_MOST
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Tell the app what the state holds for it, in order, the lock let go for each call, then let the lock go.
    /// One thread tells at a time: a call made meanwhile (another thread's, or a handler's calling back) only
    /// adds to `out`, and the thread telling now tells it too, in its turn.
    fn flush<'a>(&'a self, mut s: MutexGuard<'a, State>) {
        if s.draining {
            return;
        }
        s.draining = true;
        let _reset = Draining(self);
        while let Some(call) = s.out.pop_front() {
            if let Call::Pump = call {
                /* each frame looked at under the lock, sent with it let go, taken off once the radio took it (and
                 * only if it is still the first: a link let go meanwhile drops its own frames) */
                while let Some(head) = s.queue.first().cloned() {
                    drop(s);
                    let sent = self.radio.notify(head.0.clone(), head.1.clone(), head.2.clone());
                    s = self.lock();
                    if !sent {
                        break;
                    }
                    if s.queue.first() == Some(&head) {
                        s.queue.remove(0);
                    }
                }
                continue;
            }
            drop(s);
            self.call(call);
            s = self.lock();
        }
        s.draining = false;
    }

    fn call(&self, c: Call) {
        match c {
            Call::AddService(service, out, inn, left, right) => self.radio.add_service(service, out, inn, left, right),
            Call::StartAdvertising(service) => self.radio.start_advertising(service),
            Call::StopAdvertising => self.radio.stop_advertising(),
            Call::RemoveService => self.radio.remove_service(),
            Call::Notify(central, ch, v) => {
                let _ = self.radio.notify(central, ch, v);
            }
            Call::Pump => {}
            Call::State(state, detail) => self.events.state(state, detail),
            Call::Code(code) => self.events.code(code),
            Call::PaidWord(tail) => self.events.paid_word(tail),
            Call::GaveUp(sentence) => self.events.gave_up(sentence),
            Call::Ecash(payment) => self.events.ecash(payment),
            Call::ChangeWord(word) => self.events.change_word(word),
        }
    }

    /// The most one notification to `central` carries, asked of the radio with the lock not held, and kept.
    fn learn_size(&self, central: &str, again: bool) {
        if !again && self.lock().mtu.contains_key(central) {
            return;
        }
        let size = (self.radio.max_update_len(central.to_string()) as usize).max(20);
        let mut s = self.lock();
        if s.mtu.len() >= MTUS_KEPT && !s.mtu.contains_key(central) {
            s.mtu.clear();
        }
        s.mtu.insert(central.to_string(), size);
    }

    /// `f` after `wait`, on the receiver's one clock thread (started here the first time), if the receiver is
    /// still there. Each clock checks the state's generation itself.
    fn later(&self, wait: Duration, f: impl FnOnce(&TapReceiver) + Send + 'static) {
        let mut j = self.timers.jobs.lock().unwrap();
        let n = j.next;
        j.next += 1;
        j.heap.push(Job { at: Instant::now() + wait, n, f: Box::new(f) });
        if !j.running && !j.closed {
            j.running = true;
            self.timers.spawned.fetch_add(1, Ordering::Relaxed);
            let (timers, me) = (self.timers.clone(), self.me.lock().unwrap().clone());
            std::thread::spawn(move || run_timers(timers, me));
        }
        drop(j);
        self.timers.wake.notify_one();
    }

    /// Whether `central` may take the place now: at most `TAKES_MOST` times in `TAKES_WINDOW`, counted.
    fn may_take(&self, s: &mut State, central: &str) -> bool {
        let now = Instant::now();
        s.takes.retain(|_, (_, since)| now.duration_since(*since) < TAKES_WINDOW);
        if !s.takes.contains_key(central) && s.takes.len() >= TAKES_KEPT {
            if let Some(oldest) = s.takes.iter().min_by_key(|(_, (_, since))| *since).map(|(c, _)| c.clone()) {
                s.takes.remove(&oldest);
            }
        }
        let e = s.takes.entry(central.to_string()).or_insert((0, now));
        if e.0 >= TAKES_MOST {
            return false;
        }
        e.0 += 1;
        true
    }

    /// Something was paid on this link, or said to be: the payer's ecash heard, or its paid word for this invoice.
    fn paid_here(s: &State) -> bool {
        s.payment_heard || s.paid_word_heard
    }

    fn advertise(&self, s: &mut State) {
        if s.finished || s.advertising || !s.started {
            return;
        }
        s.advertising = true;
        s.tell(Call::StartAdvertising(crypto::uuid_string(&self.service)));
        s.tell(Call::State(TapState::Searching, String::new()));
    }

    fn off_air(&self, s: &mut State) {
        if s.advertising {
            s.advertising = false;
            s.tell(Call::StopAdvertising);
        }
    }

    /// Let the place go and go back on the air (a payer that began and did not finish). Its frames not yet sent
    /// go with it: the next payer's are never queued behind frames for a central that left.
    fn reset_place(&self, s: &mut State) {
        s.generation += 1;
        if let Some(old) = s.talking_to.take() {
            s.queue.retain(|(c, _, _)| *c != old);
        }
        s.session = None;
        s.linked = false;
        s.offer_sent = false;
        s.code = None;
        s.arriving = Assembler::new(self.limit());
        self.advertise(s);
    }

    fn take_place(&self, s: &mut State, central: &str) {
        s.talking_to = Some(central.to_string());
        s.agains = 0;
        s.arriving = Assembler::new(self.limit());
        s.session = Some(match s.fixed {
            Some((k, n)) => Session::with_keys(Role::Receiver, self.service, k, n),
            None => Session::new(Role::Receiver, self.service),
        });
        self.off_air(s);
        s.tell(Call::State(TapState::Connecting, String::new()));
        s.generation += 1;
        let generation = s.generation;
        let who = central.to_string();
        self.later(self.waits.handshake, move |me| {
            let mut s = me.lock();
            // the handshake not done in time, a partial frame or not (round 5, H2): the place goes back on the air
            if s.generation != generation || s.linked || s.finished || s.talking_to.as_deref() != Some(who.as_str()) {
                return;
            }
            s.subscribed.retain(|c| *c != who);
            me.reset_place(&mut s);
            me.flush(s);
        });
    }

    /// A linked payer that writes nothing for `Waits::idle` while no answer of the wallet's is awaited lets
    /// the receiver go (the link ends). Re-armed whenever it fires with something heard since.
    fn idle_clock(&self, s: &State) {
        let (generation, heard) = (s.generation, s.heard);
        self.later(self.waits.idle, move |me| {
            let mut s = me.lock();
            if s.generation != generation || s.finished || !s.linked {
                return;
            }
            // the wallet still working on ecash heard: its own clock answers; the link waits for that
            if s.heard != heard || (s.payment_heard && !s.result_sent) {
                me.idle_clock(&s);
                return;
            }
            me.stop_link(&mut s);
            me.flush(s);
        });
    }

    fn push(&self, s: &mut State, central: &str, message: &[u8]) {
        let frame = crypto::framed(message);
        let size = s.mtu.get(central).copied().unwrap_or(20);
        for piece in frame.chunks(size) {
            s.queue.push((central.to_string(), self.out_id(), piece.to_vec()));
        }
        s.tell(Call::Pump);
    }

    fn send_offer(&self, s: &mut State) {
        if !s.linked || s.offer_sent || s.finished {
            return;
        }
        let Some(who) = s.talking_to.clone() else { return };
        let Some(m4) = s.session.as_mut().and_then(|x| x.seal_text(kind::OFFER, self.offer.as_bytes(), crypto::OFFER_SIZE)) else { return };
        s.offer_sent = true;
        self.push(s, &who, &m4);
        s.tell(Call::State(TapState::OfferSent, String::new()));
    }

    fn word(&self, s: &mut State, text: &str) {
        let Some(v) = json::read(text.as_bytes(), 4) else { return };
        if let Some(tail) = v.get("paid").and_then(|p| p.get("tail")).and_then(Value::as_str) {
            let t = tail.to_ascii_lowercase();
            if t.chars().count() >= 12 && self.invoice.as_deref().map(|i| i.ends_with(&t)).unwrap_or(false) {
                s.paid_word_heard = true;
                s.tell(Call::PaidWord(t));
            }
            return;
        }
        if let Some(said) = v.get("gaveUp").and_then(Value::as_str) {
            let plain: String = said.chars().filter(|c| !c.is_control()).take(240).collect();
            s.tell(Call::GaveUp(plain));
        }
        // a price talk (`deciding`, a quote): never acted on here
    }

    /// The link is spent: off the air, and the app is told.
    fn finish(&self, s: &mut State) {
        if s.finished {
            return;
        }
        if s.change_sent && !s.change_answered {
            s.change_answered = true;
            s.tell(Call::ChangeWord(ChangeWord::NotHanded));
        }
        self.off_air(s);
        s.finished = true;
        s.generation += 1;
        s.tell(Call::State(TapState::Gone, String::new()));
    }

    /// M6, said once: the wallet's answer and the clock race, and only one may write.
    fn seal_result(&self, s: &mut State, status: u16, why: &str) {
        if s.result_sent || !s.payment_heard {
            return;
        }
        s.result_sent = true;
        let (Some(who), false) = (s.talking_to.clone(), s.finished) else { return };
        let Some(sess) = s.session.as_mut() else { return };
        let ok = status == 200;
        let cut: String = why.chars().take(160).collect();
        let text = if ok { "{\"v\":2,\"ok\":true,\"code\":200}".to_string() } else { format!("{{\"v\":2,\"ok\":false,\"code\":{status},\"why\":{}}}", json::quote(&cut)) };
        let m = sess
            .seal_text(kind::RESULT, text.as_bytes(), crypto::RESULT_SIZE)
            .or_else(|| sess.seal_text(kind::RESULT, format!("{{\"v\":2,\"ok\":{ok},\"code\":{status}}}").as_bytes(), crypto::RESULT_SIZE));
        if let Some(m) = m {
            self.push(s, &who, &m);
        }
    }

    /// A link that has to go: once something was paid on it (ecash heard, or the paid word), this receiver
    /// is spent; before that, back on the air (a central that took the offer with no person behind it does
    /// not spend the receiver), the next payer seeing the offer anew.
    fn stop_link(&self, s: &mut State) {
        s.arriving = Assembler::new(self.limit());
        if Self::paid_here(s) {
            self.finish(s);
        } else {
            self.reset_place(s);
        }
    }

    /// The service UUID this receiver advertises.
    pub fn service_uuid(&self) -> String {
        crypto::uuid_string(&self.service)
    }

    /// The four digits, once linked.
    pub fn code(&self) -> Option<String> {
        self.lock().code.clone()
    }

    /// Bluetooth is on: add the service and go on the air.
    pub fn start(&self) {
        let mut s = self.lock();
        if s.started || s.finished {
            return;
        }
        s.started = true;
        s.tell(Call::AddService(self.service_uuid(), self.out_id(), self.in_id(), self.near_id(true), self.near_id(false)));
        self.advertise(&mut s);
        self.flush(s);
    }

    /// Off the air and the service down. The next offer is a new receiver.
    pub fn stop(&self) {
        let mut s = self.lock();
        if s.change_sent && !s.change_answered {
            s.change_answered = true;
            s.tell(Call::ChangeWord(ChangeWord::NotHanded));
        }
        self.off_air(&mut s);
        let was = s.finished;
        s.finished = true;
        s.generation += 1;
        s.tell(Call::RemoveService);
        if !was {
            s.tell(Call::State(TapState::Stopped, String::new()));
        }
        self.flush(s);
    }

    /// The wallet's answer for ecash heard (200, 409, 422, 504 and a sentence for the payer).
    pub fn answer_ecash(&self, status: u16, why: String) {
        let mut s = self.lock();
        self.seal_result(&mut s, status, &why);
        self.flush(s);
    }

    /// Change will be owed for this payment (said when the amount is read, before the change exists).
    pub fn expect_change(&self) {
        let mut s = self.lock();
        s.change_sent = false;
        s.change_answered = false;
    }

    /// M7: change for the payer, a token every piece of which is locked to the key the payer sent.
    /// false, with nothing sent, when there is no payer, no key, a token not so locked, or one too large.
    pub fn send_change(&self, token: String) -> bool {
        let mut s = self.lock();
        if !s.linked || s.finished || s.change_sent {
            return false;
        }
        let (Some(key), Some(who)) = (s.change_key.clone(), s.talking_to.clone()) else { return false };
        if !locked_to(&token, &key) {
            return false;
        }
        let Some(m) = s.session.as_mut().and_then(|x| x.seal_change(&token)) else { return false };
        s.change_sent = true;
        s.change_answered = false;
        self.push(&mut s, &who, &m);
        let generation = s.generation;
        self.later(self.waits.change, move |me| {
            let mut s = me.lock();
            if s.generation == generation && s.change_sent && !s.change_answered {
                s.change_answered = true;
                s.tell(Call::ChangeWord(ChangeWord::NotHanded));
            }
            me.flush(s);
        });
        self.flush(s);
        true
    }

    pub fn on_subscribe(&self, central: String, characteristic: String) {
        if characteristic.eq_ignore_ascii_case(&self.out_id()) {
            self.learn_size(&central, true);
        }
        let mut s = self.lock();
        self.subscribe(&mut s, central, characteristic);
        self.flush(s);
    }

    fn subscribe(&self, s: &mut State, central: String, characteristic: String) {
        if s.finished {
            return;
        }
        let ch = characteristic.to_ascii_uppercase();
        for left in [true, false] {
            if ch == self.near_id(left) {
                let edge = if left { "left" } else { "right" };
                s.near.retain(|(c, _)| c != &central);
                s.near.push((central.clone(), edge.into()));
                // bit 0 upside down, bit 1 still on the amount screen: the offer is up, so 00
                s.tell(Call::Notify(central.clone(), self.near_id(left), vec![0x00]));
                if !s.linked && s.talking_to.is_none() {
                    s.tell(Call::State(TapState::Nearby, edge.into()));
                }
                return;
            }
        }
        if ch != self.out_id() || s.linked {
            return;
        }
        if let Some(t) = &s.talking_to {
            if t != &central {
                return;
            }
        }
        if !s.subscribed.contains(&central) {
            s.subscribed.push(central.clone());
        }
        // the payer already talking, subscribing again: its handshake starts over
        if s.talking_to.as_deref() == Some(central.as_str()) {
            self.take_place(s, &central);
        }
    }

    pub fn on_unsubscribe(&self, central: String, characteristic: String) {
        let mut s = self.lock();
        self.unsubscribe(&mut s, central, characteristic);
        self.flush(s);
    }

    fn unsubscribe(&self, s: &mut State, central: String, characteristic: String) {
        let ch = characteristic.to_ascii_uppercase();
        if ch == self.near_id(true) || ch == self.near_id(false) {
            s.near.retain(|(c, _)| c != &central);
            if s.near.is_empty() {
                s.tell(Call::State(TapState::Far, String::new()));
            }
            return;
        }
        s.subscribed.retain(|c| c != &central);
        if ch == self.out_id() {
            // a central that stopped listening hears nothing more: its frames not yet sent go (a version reply
            // queued after the place was let go, say), so the next payer's are not held behind them
            s.queue.retain(|(c, _, _)| c != &central);
        }
        if s.talking_to.as_deref() != Some(central.as_str()) {
            return;
        }
        if s.linked && Self::paid_here(s) {
            // linked, something paid, and the payer left: nothing more can reach it
            self.finish(s);
            return;
        }
        // left before anything was paid on the link: back on the air
        self.reset_place(s);
    }

    /// A write request. Answer the platform's request with what this returns.
    pub fn on_write(&self, central: String, characteristic: String, value: Vec<u8>) -> WriteAnswer {
        self.learn_size(&central, false);
        let mut s = self.lock();
        let answer = self.write(&mut s, central, characteristic, value);
        self.flush(s);
        answer
    }

    fn write(&self, s: &mut State, central: String, characteristic: String, value: Vec<u8>) -> WriteAnswer {
        if s.finished {
            return WriteAnswer::InsufficientAuthorization;
        }
        let ch = characteristic.to_ascii_uppercase();
        // the first word from a phone that is listening takes the place
        if ch == self.in_id() && s.talking_to.is_none() && s.subscribed.contains(&central) && !s.linked {
            if !self.may_take(s, &central) {
                return WriteAnswer::InsufficientAuthorization;
            }
            self.take_place(s, &central);
        }
        if ch != self.in_id() || s.talking_to.as_deref() != Some(central.as_str()) {
            return WriteAnswer::InsufficientAuthorization;
        }
        let added = s.arriving.add(&value);
        s.heard += 1;
        // ecash to an offer with no request is refused as soon as its kind is known
        if !self.takes_ecash && carries_ecash(s.arriving.kind()) {
            self.stop_link(s);
            return WriteAnswer::Success;
        }
        let body = match added {
            Assembled::More => return WriteAnswer::Success,
            Assembled::Bad => {
                self.stop_link(s);
                return WriteAnswer::Success;
            }
            Assembled::Done(body) => body,
        };
        if !self.takes_ecash && carries_ecash(body.first().copied()) {
            self.stop_link(s);
            return WriteAnswer::Success;
        }
        let step = match s.session.as_mut() {
            Some(x) => x.received(&body),
            None => Step::Stop("no session".into()),
        };
        match step {
            Step::Send(m) => self.push(s, &central, &m),
            Step::Linked(code) => {
                s.linked = true;
                s.code = Some(code.clone());
                s.tell(Call::State(TapState::Linked, String::new()));
                s.tell(Call::Code(code));
                self.send_offer(s);
                self.idle_clock(s);
            }
            Step::Word(text) => self.word(s, &text),
            Step::Payment(text) => {
                if s.payment_heard {
                    return WriteAnswer::Success;
                }
                s.payment_heard = true;
                s.change_key = change_key_of(&text);
                let generation = s.generation;
                self.later(self.waits.result, move |me| {
                    let mut s = me.lock();
                    if s.generation == generation {
                        me.seal_result(&mut s, 504, "Their wallet did not answer in time.");
                    }
                    me.flush(s);
                });
                s.tell(Call::Ecash(text));
            }
            Step::ChangeTaken => {
                let word = if !s.change_sent {
                    None
                } else if s.change_answered {
                    Some(ChangeWord::Late)
                } else {
                    s.change_answered = true;
                    Some(ChangeWord::Kept)
                };
                if let Some(w) = word {
                    s.tell(Call::ChangeWord(w));
                }
            }
            Step::Again(from) => {
                // a payer that asks again and again is not one that lost a frame: the link is ended
                s.agains += 1;
                if s.agains > AGAINS_MOST {
                    self.stop_link(s);
                    return WriteAnswer::Success;
                }
                let frames = s.session.as_ref().map(|x| x.frames_since(from)).unwrap_or_default();
                for f in frames {
                    self.push(s, &central, &f);
                }
            }
            Step::PaymentSize(_) | Step::Waiting => {}
            Step::OtherVersion { theirs, reply } => {
                s.tell(Call::State(TapState::Version, theirs.to_string()));
                self.reset_place(s);
                // after the reset, which drops the link's frames: the reply is the last thing it hears
                if let Some(r) = reply {
                    self.push(s, &central, &r);
                }
            }
            Step::Stop(_) | Step::Offer(_) | Step::Terms(_) | Step::Result(_) | Step::Change(_) => self.stop_link(s),
        }
        WriteAnswer::Success
    }

    /// The radio's queue drained: send what is waiting.
    pub fn on_ready_to_update(&self) {
        let mut s = self.lock();
        s.tell(Call::Pump);
        self.flush(s);
    }
}

/// Lets `draining` go if a handler panics while its thread tells the app, so the next call tells again.
struct Draining<'a>(&'a TapReceiver);

impl Drop for Draining<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.state.lock().unwrap_or_else(|e| e.into_inner()).draining = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct Quiet;
    impl BlePeripheral for Quiet {
        fn add_service(&self, _: String, _: String, _: String, _: String, _: String) {}
        fn start_advertising(&self, _: String) {}
        fn stop_advertising(&self) {}
        fn notify(&self, _: String, _: String, _: Vec<u8>) -> bool {
            true
        }
        fn max_update_len(&self, _: String) -> u32 {
            185
        }
        fn remove_service(&self) {}
    }
    impl BleEvents for Quiet {
        fn state(&self, _: TapState, _: String) {}
        fn code(&self, _: String) {}
        fn paid_word(&self, _: String) {}
        fn gave_up(&self, _: String) {}
        fn ecash(&self, _: String) {}
        fn change_word(&self, _: ChangeWord) {}
    }

    const INVOICE: &str = "lnbc21u1p40yh5qpp59lz39t4gw7yx2dvg8xdfdfcta50v7sh057l3zsy29sunx394l74qsp5s6qhh6hk7lljtnx05aylgrnfgtsje30jqep4djzhx2wkussxq44sdqj23mk7grrdanxvet9wvxqzjc9qrsgq7s7geae9j7s7z6zjh3ymp0aur3hmljup0p6uzz732zxnfvdff58jayc4y93vf9e9a8e9zxkwm5js4hzj75ux7hsv360wc0a5v7kse8gp8hqzfx";

    fn until(what: impl Fn() -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            if what() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        what()
    }

    /// A thousand clocks are one thread, each fired once and none before its time; the thread ends with the
    /// receiver.
    #[test]
    fn one_clock_thread_for_every_clock() {
        let offer = payload::build_offer(&payload::OfferParts { invoice: Some(INVOICE.into()), request: None, up: None }).unwrap();
        let q = Arc::new(Quiet);
        let rx = TapReceiver::with_service(&offer, [7; 16], None, q.clone(), q, Waits::default()).unwrap();
        let fired = Arc::new(AtomicUsize::new(0));
        let early = Arc::new(AtomicUsize::new(0));
        for i in 0..1000u64 {
            let (f, e) = (fired.clone(), early.clone());
            let wait = Duration::from_millis(i % 25);
            let due = Instant::now() + wait;
            rx.later(wait, move |_| {
                if Instant::now() < due {
                    e.fetch_add(1, Ordering::SeqCst);
                }
                f.fetch_add(1, Ordering::SeqCst);
            });
        }
        assert!(until(|| fired.load(Ordering::SeqCst) == 1000), "fired {}", fired.load(Ordering::SeqCst));
        assert_eq!(rx.timers.spawned.load(Ordering::Relaxed), 1);
        assert_eq!(early.load(Ordering::SeqCst), 0, "none before its time");
        let timers = rx.timers.clone();
        rx.later(Duration::from_secs(3600), |_| panic!("never: the receiver is gone"));
        drop(rx);
        assert!(until(|| !timers.jobs.lock().unwrap().running), "the thread ended with the receiver");
    }

    /// A clock whose job panics (an app handler it told, say) loses that job only: the clock thread goes on, and
    /// the receiver's next clock still fires on it.
    #[test]
    fn a_panicking_clock_does_not_stop_the_next() {
        let offer = payload::build_offer(&payload::OfferParts { invoice: Some(INVOICE.into()), request: None, up: None }).unwrap();
        let q = Arc::new(Quiet);
        let rx = TapReceiver::with_service(&offer, [7; 16], None, q.clone(), q, Waits::default()).unwrap();
        rx.later(Duration::from_millis(1), |_| panic!("a handler that panics"));
        let fired = Arc::new(AtomicUsize::new(0));
        let f = fired.clone();
        rx.later(Duration::from_millis(20), move |_| {
            f.fetch_add(1, Ordering::SeqCst);
        });
        assert!(until(|| fired.load(Ordering::SeqCst) == 1), "the second clock fired");
        // and a clock set after the panic, on the same thread
        let f = fired.clone();
        rx.later(Duration::from_millis(1), move |_| {
            f.fetch_add(1, Ordering::SeqCst);
        });
        assert!(until(|| fired.load(Ordering::SeqCst) == 2), "a later clock fired");
        assert_eq!(rx.timers.spawned.load(Ordering::Relaxed), 1, "one thread throughout");
    }
}
