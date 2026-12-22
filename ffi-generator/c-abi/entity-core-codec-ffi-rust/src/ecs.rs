//! The `ecs` channel's bytes over the session — C-ABI §4.8, **DRAFT** (targets ABI 1.3).
//!
//! Derived from `ENTITY-CODEC-C-ABI-V1.md` §4.8, `ENTITY-CHANNEL-ECS.md` 1.3 §2–§3 and the
//! transport messages of `ENTITY-CORE-PROTOCOL.md` 0.8.4.11 §4.0 (both under
//! `protocol-generator/shared/spec-data/v0.8.4.11/`). Sans-IO: received bytes go in through
//! [`Channel::feed`], bytes to write come out of [`Channel::take_output`]; no socket, clock
//! or thread is touched. The Noise is this crate's [`Session`] (§4.7), used as a value.
//!
//! The reader is an element machine: [`Want`] names the element being read — one byte of
//! the offer, a `len16`, a fixed-size handshake message, a transport ciphertext, or bytes
//! to skip — and every element either completes, fails at the byte that cannot continue
//! it, or waits for more input.

use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use zeroize::Zeroize;

use crate::session::{Session, SessErr, EC_SESSION_CLOSE, EC_SESSION_DATA, EC_SESSION_FAILED, EC_SESSION_INITIATOR,
                     EC_SESSION_M1_LEN, EC_SESSION_M2_LEN, EC_SESSION_MAX_CT, EC_SESSION_MIN_CT,
                     EC_SESSION_RESPONDER, EC_SESSION_SUITE};
use crate::{EC_INTERNAL_ERROR, EC_INVALID_ARGUMENT, EC_OK};

pub const EC_ECS_MAX_DATA_BODY: usize = 65518;
pub const EC_ECS_ESTABLISHED: i32 = 0x01;
pub const EC_ECS_FAILED: i32 = 0x02;
pub const EC_ECS_CLOSE_RECEIVED: i32 = 0x04;
pub const EC_ECS_CLOSE_SENT: i32 = 0x08;
pub const EC_ECS_RX_MID_FRAME: i32 = 0x10;

const PROLOGUE_LABEL: &[u8] = b"entity-core-session/1";
const OPENING: [u8; 4] = *b"ECS\x01";
/// What one transport message costs beyond its body: `len16`, the type byte, the tag.
const RECORD_OVERHEAD: usize = 2 + EC_SESSION_MIN_CT;

/// What a `len16` announces.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Announces {
    M1,
    SkippedM1,
    M2,
    Record,
}

/// The element being read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Want {
    /// Responder: byte `i` of `"ECS" 0x01`.
    Opening(usize),
    /// Responder: the name count `n`.
    Count,
    /// Responder: the length of name `i`.
    NameLen(usize),
    /// Responder: name `i`, of which `left` bytes are still to come.
    Name(usize, usize),
    /// A big-endian 2-byte length; the first byte, once read, sits in `hi`.
    Len16(Announces, Option<u8>),
    /// `total` bytes gathered into `elem` (M1, M2 or a ciphertext).
    Fixed(Announces, usize),
    /// Responder: the rest of an `M1` under an unsupported `offer[0]`.
    Skip(usize),
    /// Initiator: the first byte of flight 2.
    Status,
    /// Nothing more is taken: failed, or a `CLOSE` was received.
    Nothing,
}

/// §1.6 frames (`length (4) ‖ payload`) over one direction's `DATA` bytes, followed only so
/// a `CLOSE` can be judged against a frame boundary (§4.0).
#[derive(Default, Clone, Copy)]
struct FrameCursor {
    prefix: [u8; 4],
    prefix_len: usize,
    payload_left: u64,
}

impl FrameCursor {
    fn advance(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.payload_left > 0 {
                let k = (self.payload_left.min(bytes.len() as u64)) as usize;
                self.payload_left -= k as u64;
                bytes = &bytes[k..];
            } else {
                self.prefix[self.prefix_len] = bytes[0];
                self.prefix_len += 1;
                bytes = &bytes[1..];
                if self.prefix_len == 4 {
                    self.payload_left = u32::from_be_bytes(self.prefix) as u64;
                    self.prefix_len = 0;
                }
            }
        }
    }
    fn on_boundary(&self) -> bool {
        self.prefix_len == 0 && self.payload_left == 0
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum EcsErr {
    /// A caller error; nothing changed.
    Invalid,
    /// The handle failed (wire input, or the session's nonce bound).
    Failed,
    /// An internal fault; the handle failed.
    Internal,
}

impl EcsErr {
    fn code(&self) -> i32 {
        match self {
            EcsErr::Invalid => EC_INVALID_ARGUMENT,
            EcsErr::Failed => EC_SESSION_FAILED,
            EcsErr::Internal => EC_INTERNAL_ERROR,
        }
    }
}

struct Seeds {
    x25519: [u8; 32],
    mlkem: [u8; 64],
    coins: [u8; 32],
}

impl Drop for Seeds {
    fn drop(&mut self) {
        self.x25519.zeroize();
        self.mlkem.zeroize();
        self.coins.zeroize();
    }
}

pub struct Channel {
    initiator: bool,
    want: Want,
    session: Option<Session>,
    established: bool,
    failed: bool,
    close_received: bool,
    close_sent: bool,
    binding: [u8; 32],
    seeds: Option<Seeds>,
    /// Responder: `"entity-core-session/1" ‖ offer` as read, then `‖ k` after a retry.
    prologue: Vec<u8>,
    /// Responder: `(start, len)` of each offered name within `prologue`.
    names: Vec<(usize, usize)>,
    elem: Vec<u8>,
    fed: u64,
    read_mark: u64,
    /// Received `DATA` bytes not yet read, and per buffered message: (stream offset at its
    /// end, bytes fed at its last byte).
    readable: VecDeque<u8>,
    ends: VecDeque<(u64, u64)>,
    stream_in: u64,
    stream_out: u64,
    rx_frames: FrameCursor,
    tx_frames: FrameCursor,
    out: VecDeque<u8>,
}

fn is_suite(name: &[u8]) -> bool {
    name == EC_SESSION_SUITE.as_bytes()
}

impl Channel {
    fn blank(initiator: bool, seeds: Option<Seeds>) -> Channel {
        Channel {
            initiator,
            want: if initiator { Want::Status } else { Want::Opening(0) },
            session: None,
            established: false,
            failed: false,
            close_received: false,
            close_sent: false,
            binding: [0u8; 32],
            seeds,
            prologue: PROLOGUE_LABEL.to_vec(),
            names: Vec::new(),
            elem: Vec::new(),
            fed: 0,
            read_mark: 0,
            readable: VecDeque::new(),
            ends: VecDeque::new(),
            stream_in: 0,
            stream_out: 0,
            rx_frames: FrameCursor::default(),
            tx_frames: FrameCursor::default(),
            out: VecDeque::new(),
        }
    }

    fn start_session(&mut self, prologue: &[u8]) -> Result<(), EcsErr> {
        let s = match &self.seeds {
            Some(sd) => Session::new_seeded(self.initiator, prologue, &sd.x25519, &sd.mlkem, &sd.coins),
            None => Session::new_random(self.initiator, prologue).map_err(|_| EcsErr::Internal)?,
        };
        self.session = Some(s);
        Ok(())
    }

    /// A new channel. The initiator's flight 1 is queued at once (ECS §2): the offer of the one
    /// suite — never narrowed — then `len16 ‖ M1`, under `P = label ‖ offer`.
    fn create(initiator: bool, seeds: Option<Seeds>) -> Result<Channel, EcsErr> {
        let mut ch = Channel::blank(initiator, seeds);
        if initiator {
            let suite = EC_SESSION_SUITE.as_bytes();
            let mut offer = OPENING.to_vec();
            offer.push(1);
            offer.push(suite.len() as u8);
            offer.extend_from_slice(suite);
            let mut prologue = PROLOGUE_LABEL.to_vec();
            prologue.extend_from_slice(&offer);
            ch.start_session(&prologue)?;
            let m1 = ch.session.as_mut().ok_or(EcsErr::Internal)?.write_handshake(EC_SESSION_M1_LEN)
                .map_err(|_| EcsErr::Internal)?;
            ch.out.extend(offer);
            ch.out.extend((m1.len() as u16).to_be_bytes());
            ch.out.extend(m1);
        }
        Ok(ch)
    }

    pub fn new_random(initiator: bool) -> Result<Channel, EcsErr> {
        Channel::create(initiator, None)
    }

    pub fn new_seeded(initiator: bool, x25519: &[u8; 32], mlkem: &[u8; 64], coins: &[u8; 32]) -> Result<Channel, EcsErr> {
        Channel::create(initiator, Some(Seeds { x25519: *x25519, mlkem: *mlkem, coins: *coins }))
    }

    /// Terminal. Drops the session and everything queued or buffered (no byte, §4.0).
    fn die(&mut self) {
        self.session = None;
        self.seeds = None;
        self.readable.iter_mut().for_each(|b| *b = 0);
        self.readable.clear();
        self.ends.clear();
        self.out.clear();
        self.elem.zeroize();
        self.want = Want::Nothing;
        self.failed = true;
    }

    // ───────────── reading ─────────────

    /// Feed received bytes. Returns how many were taken and the outcome.
    pub fn feed(&mut self, input: &[u8]) -> (usize, Result<(), EcsErr>) {
        if self.failed {
            return (0, Err(EcsErr::Failed));
        }
        let start = self.fed;
        let mut rest = input;
        while !rest.is_empty() {
            match self.step(rest) {
                Ok(n) => rest = &rest[n..],
                Err(e) => {
                    if !self.failed {
                        self.die();
                    }
                    return ((self.fed - start) as usize, Err(e));
                }
            }
        }
        ((self.fed - start) as usize, Ok(()))
    }

    /// Takes at least one byte of `input` (counting it in `fed` before any completion runs,
    /// so a failure counts through the byte that failed). Returns the bytes taken.
    fn step(&mut self, input: &[u8]) -> Result<usize, EcsErr> {
        let b = input[0];
        match self.want {
            Want::Opening(i) => {
                self.fed += 1;
                if b != OPENING[i] {
                    return Err(EcsErr::Failed);
                }
                self.prologue.push(b);
                self.want = if i == 3 { Want::Count } else { Want::Opening(i + 1) };
                Ok(1)
            }
            Want::Count => {
                self.fed += 1;
                if !(1..=16).contains(&b) {
                    return Err(EcsErr::Failed);
                }
                self.prologue.push(b);
                self.want = Want::NameLen(0);
                Ok(1)
            }
            Want::NameLen(i) => {
                self.fed += 1;
                if !(1..=64).contains(&b) {
                    return Err(EcsErr::Failed);
                }
                self.prologue.push(b);
                self.names.push((self.prologue.len(), b as usize));
                self.want = Want::Name(i, b as usize);
                Ok(1)
            }
            Want::Name(i, left) => {
                self.fed += 1;
                if !(0x21..=0x7E).contains(&b) {
                    return Err(EcsErr::Failed);
                }
                self.prologue.push(b);
                if left > 1 {
                    self.want = Want::Name(i, left - 1);
                    return Ok(1);
                }
                self.name_done(i)?;
                Ok(1)
            }
            Want::Len16(what, None) => {
                self.fed += 1;
                self.want = Want::Len16(what, Some(b));
                Ok(1)
            }
            Want::Len16(what, Some(hi)) => {
                self.fed += 1;
                self.length_read(what, u16::from_be_bytes([hi, b]) as usize)?;
                Ok(1)
            }
            Want::Fixed(what, total) => {
                let k = (total - self.elem.len()).min(input.len());
                self.elem.extend_from_slice(&input[..k]);
                self.fed += k as u64;
                if self.elem.len() == total {
                    let whole = std::mem::take(&mut self.elem);
                    let r = self.element_done(what, &whole);
                    let mut whole = whole;
                    whole.zeroize();
                    r?;
                }
                Ok(k)
            }
            Want::Skip(left) => {
                let k = left.min(input.len());
                self.fed += k as u64;
                if k == left {
                    self.answer_offer()?;
                } else {
                    self.want = Want::Skip(left - k);
                }
                Ok(k)
            }
            Want::Status => {
                self.fed += 1;
                // One suite offered: every k is one we did not offer; 0xFF and anything else abort.
                if b != 0x00 {
                    return Err(EcsErr::Failed);
                }
                self.want = Want::Len16(Announces::M2, None);
                Ok(1)
            }
            Want::Nothing => {
                // Anything after a received CLOSE (§4.0), or input to a failed handle.
                self.fed += 1;
                Err(EcsErr::Failed)
            }
        }
    }

    fn name_done(&mut self, i: usize) -> Result<(), EcsErr> {
        let (start, len) = self.names[i];
        let name = &self.prologue[start..start + len];
        if self.names[..i].iter().any(|&(s, l)| &self.prologue[s..s + l] == name) {
            return Err(EcsErr::Failed); // the byte that completes a duplicate
        }
        let count = self.prologue[PROLOGUE_LABEL.len() + 4] as usize;
        self.want = if i + 1 < count {
            Want::NameLen(i + 1)
        } else {
            let (s0, l0) = self.names[0];
            let what = if is_suite(&self.prologue[s0..s0 + l0]) { Announces::M1 } else { Announces::SkippedM1 };
            Want::Len16(what, None)
        };
        Ok(())
    }

    fn length_read(&mut self, what: Announces, len: usize) -> Result<(), EcsErr> {
        self.want = match what {
            Announces::M1 if len == EC_SESSION_M1_LEN => Want::Fixed(Announces::M1, len),
            Announces::M2 if len == EC_SESSION_M2_LEN => Want::Fixed(Announces::M2, len),
            Announces::Record if len >= EC_SESSION_MIN_CT => Want::Fixed(Announces::Record, len),
            Announces::SkippedM1 if len > 0 => Want::Skip(len),
            Announces::SkippedM1 => return self.answer_offer(),
            _ => return Err(EcsErr::Failed),
        };
        self.elem.clear();
        Ok(())
    }

    /// After the skipped `M1`: `k`, the first offered name that is the suite, or `0xFF`.
    fn answer_offer(&mut self) -> Result<(), EcsErr> {
        let k = self.names.iter().position(|&(s, l)| is_suite(&self.prologue[s..s + l]));
        match k {
            Some(k) if k >= 1 => {
                self.out.push_back(k as u8);
                self.prologue.push(k as u8); // P ‖ k
                self.want = Want::Len16(Announces::M1, None);
                Ok(())
            }
            _ => {
                self.die();
                self.out.push_back(0xFF);
                Err(EcsErr::Failed)
            }
        }
    }

    fn element_done(&mut self, what: Announces, whole: &[u8]) -> Result<(), EcsErr> {
        match what {
            Announces::M1 => {
                let prologue = self.prologue.clone();
                self.start_session(&prologue)?;
                let s = self.session.as_mut().ok_or(EcsErr::Internal)?;
                s.read_handshake(whole).map_err(|_| EcsErr::Failed)?;
                let m2 = s.write_handshake(EC_SESSION_M2_LEN).map_err(|_| EcsErr::Failed)?;
                self.out.push_back(0x00);
                self.out.extend((m2.len() as u16).to_be_bytes());
                self.out.extend(m2);
                self.now_established()
            }
            Announces::M2 => {
                let s = self.session.as_mut().ok_or(EcsErr::Internal)?;
                s.read_handshake(whole).map_err(|_| EcsErr::Failed)?;
                self.now_established()
            }
            Announces::Record => self.record(whole),
            Announces::SkippedM1 => Err(EcsErr::Internal),
        }
    }

    fn now_established(&mut self) -> Result<(), EcsErr> {
        let s = self.session.as_ref().ok_or(EcsErr::Internal)?;
        if !s.is_established() {
            return Err(EcsErr::Failed);
        }
        self.binding = s.handshake_hash().map_err(|_| EcsErr::Failed)?;
        self.established = true;
        self.read_mark = self.fed;
        self.want = Want::Len16(Announces::Record, None);
        Ok(())
    }

    /// One whole transport message (ECS §3, core §4.0).
    fn record(&mut self, ct: &[u8]) -> Result<(), EcsErr> {
        let s = self.session.as_mut().ok_or(EcsErr::Internal)?;
        let (ty, body) = s.open(ct, EC_SESSION_MAX_CT).map_err(|e| match e {
            SessErr::Internal => EcsErr::Internal,
            _ => EcsErr::Failed,
        })?;
        if ty == EC_SESSION_CLOSE {
            if !self.rx_frames.on_boundary() {
                return Err(EcsErr::Failed); // a CLOSE not on a frame boundary
            }
            self.close_received = true;
            self.want = Want::Nothing;
            return Ok(());
        }
        if !body.is_empty() {
            self.rx_frames.advance(&body);
            self.readable.extend(body.iter().copied());
            self.stream_in += body.len() as u64;
            self.ends.push_back((self.stream_in, self.fed));
        }
        self.want = Want::Len16(Announces::Record, None);
        Ok(())
    }

    /// Move up to `dst.len()` readable bytes into `dst`.
    pub fn read(&mut self, dst: &mut [u8]) -> Result<usize, EcsErr> {
        if self.failed {
            return Err(EcsErr::Failed);
        }
        if !self.established {
            return Err(EcsErr::Invalid);
        }
        let k = dst.len().min(self.readable.len());
        for (d, s) in dst.iter_mut().zip(self.readable.drain(..k)) {
            *d = s;
        }
        if k > 0 {
            self.stream_out += k as u64;
            while self.ends.front().is_some_and(|&(end, _)| end < self.stream_out) {
                self.ends.pop_front();
            }
            // The message the last byte read came from: through its end, less its unread body.
            if let Some(&(end, fed_at_end)) = self.ends.front() {
                self.read_mark = fed_at_end - (end - self.stream_out);
                if end == self.stream_out {
                    self.ends.pop_front();
                }
            }
        }
        Ok(k)
    }

    // ───────────── writing ─────────────

    /// Seal `data` as consecutive `DATA` messages (at least one) and queue them.
    pub fn write(&mut self, data: &[u8]) -> Result<(), EcsErr> {
        if self.failed {
            return Err(EcsErr::Failed);
        }
        if !self.established || self.close_sent {
            return Err(EcsErr::Invalid);
        }
        let chunks: Vec<&[u8]> = if data.is_empty() { vec![data] } else { data.chunks(EC_ECS_MAX_DATA_BODY).collect() };
        let mut sealed = Vec::with_capacity(data.len() + chunks.len() * RECORD_OVERHEAD);
        let s = self.session.as_mut().ok_or(EcsErr::Internal)?;
        for c in chunks {
            match s.seal(EC_SESSION_DATA, c, RECORD_OVERHEAD + c.len()) {
                Ok(t) => sealed.extend_from_slice(&t),
                Err(_) => {
                    self.die(); // only the nonce bound reaches here
                    return Err(EcsErr::Failed);
                }
            }
        }
        self.out.extend(sealed);
        self.tx_frames.advance(data);
        Ok(())
    }

    /// Seal and queue `CLOSE`, ending the send direction.
    pub fn close(&mut self) -> Result<(), EcsErr> {
        if self.failed {
            return Err(EcsErr::Failed);
        }
        if !self.established || self.close_sent || !self.tx_frames.on_boundary() {
            return Err(EcsErr::Invalid);
        }
        let s = self.session.as_mut().ok_or(EcsErr::Internal)?;
        match s.seal(EC_SESSION_CLOSE, &[], RECORD_OVERHEAD) {
            Ok(t) => {
                self.out.extend(t);
                self.close_sent = true;
                Ok(())
            }
            Err(_) => {
                self.die();
                Err(EcsErr::Failed)
            }
        }
    }

    pub fn take_output(&mut self, dst: &mut [u8]) -> usize {
        let k = dst.len().min(self.out.len());
        for (d, s) in dst.iter_mut().zip(self.out.drain(..k)) {
            *d = s;
        }
        k
    }

    // ───────────── queries ─────────────

    pub fn state(&self) -> i32 {
        let mut f = 0;
        if self.established {
            f |= EC_ECS_ESTABLISHED;
        }
        if self.failed {
            return f | EC_ECS_FAILED;
        }
        if self.close_received {
            f |= EC_ECS_CLOSE_RECEIVED;
        }
        if self.close_sent {
            f |= EC_ECS_CLOSE_SENT;
        }
        if self.established && !self.rx_frames.on_boundary() {
            f |= EC_ECS_RX_MID_FRAME;
        }
        f
    }

    pub fn want(&self) -> usize {
        match self.want {
            Want::Opening(_) | Want::Count | Want::NameLen(_) | Want::Status => 1,
            Want::Name(_, left) => left,
            Want::Len16(_, None) => 2,
            Want::Len16(_, Some(_)) => 1,
            Want::Fixed(_, total) => total - self.elem.len(),
            Want::Skip(left) => left,
            Want::Nothing => 0,
        }
    }

    pub fn binding(&self) -> Result<[u8; 32], EcsErr> {
        if self.failed {
            Err(EcsErr::Failed)
        } else if !self.established {
            Err(EcsErr::Invalid)
        } else {
            Ok(self.binding)
        }
    }

    pub fn pending(&self) -> usize {
        self.out.len()
    }
    pub fn readable(&self) -> usize {
        self.readable.len()
    }
    pub fn fed(&self) -> u64 {
        self.fed
    }
    /// `fed` less the bytes of a transport message not yet whole (§4.10 (g)'s floor).
    pub fn fed_whole(&self) -> u64 {
        let open = match self.want {
            Want::Len16(Announces::Record, None) => 0,
            Want::Len16(Announces::Record, Some(_)) => 1,
            Want::Fixed(Announces::Record, _) => 2 + self.elem.len() as u64,
            _ => 0,
        };
        self.fed - open
    }
    pub fn read_mark(&self) -> u64 {
        if self.established {
            self.read_mark
        } else {
            self.fed
        }
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.readable.iter_mut().for_each(|b| *b = 0);
        self.elem.zeroize();
        self.binding.zeroize();
    }
}

// ───────────────────────────── C-ABI exports ─────────────────────────────

pub type EcEcs = Channel;

unsafe fn new_into(role: i32, out: *mut *mut Channel, mk: impl FnOnce(bool) -> Result<Channel, EcsErr>) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out.is_null() {
            return EC_INVALID_ARGUMENT;
        }
        *out = ptr::null_mut();
        let initiator = match role {
            EC_SESSION_INITIATOR => true,
            EC_SESSION_RESPONDER => false,
            _ => return EC_INVALID_ARGUMENT,
        };
        match mk(initiator) {
            Ok(ch) => {
                *out = Box::into_raw(Box::new(ch));
                EC_OK
            }
            Err(e) => e.code(),
        }
    }))
    .unwrap_or(EC_INTERNAL_ERROR)
}

/// Run `f` on the handle; a panic fails the handle and answers EC_INTERNAL_ERROR.
unsafe fn with<F: FnOnce(&mut Channel) -> i32>(ecs: *mut Channel, f: F) -> i32 {
    if ecs.is_null() {
        return EC_INVALID_ARGUMENT;
    }
    match catch_unwind(AssertUnwindSafe(|| f(&mut *ecs))) {
        Ok(code) => code,
        Err(_) => {
            let _ = catch_unwind(AssertUnwindSafe(|| (*ecs).die()));
            EC_INTERNAL_ERROR
        }
    }
}

fn code_of(r: Result<(), EcsErr>) -> i32 {
    match r {
        Ok(()) => EC_OK,
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn ec_ecs_new(role: i32, out: *mut *mut Channel) -> i32 {
    new_into(role, out, Channel::new_random)
}

#[cfg(feature = "test-seeds")]
#[no_mangle]
pub unsafe extern "C" fn ec_ecs_new_seeded(role: i32, x25519_ephemeral32: *const u8, mlkem_seed64: *const u8,
                                           encaps_coins32: *const u8, out: *mut *mut Channel) -> i32 {
    new_into(role, out, |initiator| {
        if x25519_ephemeral32.is_null()
            || (initiator && mlkem_seed64.is_null())
            || (!initiator && encaps_coins32.is_null())
        {
            return Err(EcsErr::Invalid);
        }
        let mut x = [0u8; 32];
        let mut kem = [0u8; 64];
        let mut coins = [0u8; 32];
        x.copy_from_slice(std::slice::from_raw_parts(x25519_ephemeral32, 32));
        if initiator {
            kem.copy_from_slice(std::slice::from_raw_parts(mlkem_seed64, 64));
        } else {
            coins.copy_from_slice(std::slice::from_raw_parts(encaps_coins32, 32));
        }
        let r = Channel::new_seeded(initiator, &x, &kem, &coins);
        x.zeroize();
        kem.zeroize();
        coins.zeroize();
        r
    })
}

#[no_mangle]
pub unsafe extern "C" fn ec_ecs_free(ecs: *mut Channel) {
    if ecs.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| drop(Box::from_raw(ecs))));
}

#[no_mangle]
pub unsafe extern "C" fn ec_ecs_feed(ecs: *mut Channel, input: *const u8, in_len: usize, consumed: *mut usize) -> i32 {
    if !consumed.is_null() {
        *consumed = 0;
    }
    if consumed.is_null() || (input.is_null() && in_len > 0) {
        return EC_INVALID_ARGUMENT;
    }
    with(ecs, |ch| {
        let bytes: &[u8] = if in_len == 0 { &[] } else { std::slice::from_raw_parts(input, in_len) };
        let (n, r) = ch.feed(bytes);
        *consumed = n;
        match r {
            Err(EcsErr::Internal) => EC_INTERNAL_ERROR,
            other => code_of(other),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn ec_ecs_want(ecs: *const Channel) -> usize {
    if ecs.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| (*ecs).want())).unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn ec_ecs_pending(ecs: *const Channel) -> usize {
    if ecs.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| (*ecs).pending())).unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn ec_ecs_take_output(ecs: *mut Channel, out: *mut u8, out_cap: usize, out_len: *mut usize) -> i32 {
    if out_len.is_null() || (out.is_null() && out_cap > 0) {
        return EC_INVALID_ARGUMENT;
    }
    with(ecs, |ch| {
        let dst: &mut [u8] = if out_cap == 0 { &mut [] } else { std::slice::from_raw_parts_mut(out, out_cap) };
        *out_len = ch.take_output(dst);
        EC_OK
    })
}

#[no_mangle]
pub unsafe extern "C" fn ec_ecs_state(ecs: *const Channel) -> i32 {
    if ecs.is_null() {
        return EC_INVALID_ARGUMENT;
    }
    catch_unwind(AssertUnwindSafe(|| (*ecs).state())).unwrap_or(EC_INTERNAL_ERROR)
}

#[no_mangle]
pub unsafe extern "C" fn ec_ecs_binding(ecs: *const Channel, out32: *mut u8) -> i32 {
    if ecs.is_null() || out32.is_null() {
        return EC_INVALID_ARGUMENT;
    }
    catch_unwind(AssertUnwindSafe(|| match (*ecs).binding() {
        Ok(h) => {
            ptr::copy_nonoverlapping(h.as_ptr(), out32, 32);
            EC_OK
        }
        Err(e) => e.code(),
    }))
    .unwrap_or(EC_INTERNAL_ERROR)
}

#[no_mangle]
pub unsafe extern "C" fn ec_ecs_fed(ecs: *const Channel) -> u64 {
    if ecs.is_null() {
        return u64::MAX;
    }
    catch_unwind(AssertUnwindSafe(|| (*ecs).fed())).unwrap_or(u64::MAX)
}

#[no_mangle]
pub unsafe extern "C" fn ec_ecs_fed_whole(ecs: *const Channel) -> u64 {
    if ecs.is_null() {
        return u64::MAX;
    }
    catch_unwind(AssertUnwindSafe(|| (*ecs).fed_whole())).unwrap_or(u64::MAX)
}

#[no_mangle]
pub unsafe extern "C" fn ec_ecs_read_mark(ecs: *const Channel) -> u64 {
    if ecs.is_null() {
        return u64::MAX;
    }
    catch_unwind(AssertUnwindSafe(|| (*ecs).read_mark())).unwrap_or(u64::MAX)
}

#[no_mangle]
pub unsafe extern "C" fn ec_ecs_readable(ecs: *const Channel) -> usize {
    if ecs.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| (*ecs).readable())).unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn ec_ecs_read(ecs: *mut Channel, dst: *mut u8, cap: usize, got: *mut usize) -> i32 {
    if !got.is_null() {
        *got = 0;
    }
    if got.is_null() || (dst.is_null() && cap > 0) {
        return EC_INVALID_ARGUMENT;
    }
    with(ecs, |ch| {
        let d: &mut [u8] = if cap == 0 { &mut [] } else { std::slice::from_raw_parts_mut(dst, cap) };
        match ch.read(d) {
            Ok(k) => {
                *got = k;
                EC_OK
            }
            Err(e) => e.code(),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn ec_ecs_write(ecs: *mut Channel, data: *const u8, n: usize) -> i32 {
    if data.is_null() && n > 0 {
        return EC_INVALID_ARGUMENT;
    }
    with(ecs, |ch| {
        let d: &[u8] = if n == 0 { &[] } else { std::slice::from_raw_parts(data, n) };
        code_of(ch.write(d))
    })
}

#[no_mangle]
pub unsafe extern "C" fn ec_ecs_close(ecs: *mut Channel) -> i32 {
    with(ecs, |ch| code_of(ch.close()))
}
