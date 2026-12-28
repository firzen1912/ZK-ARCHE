//! A reliable, in-order message pipe over a lossy half-duplex packet radio (LoRa), for carrying ZK-ARCHE's
//! EDHOC messages unchanged (docs/future/lora-zigbee.md). Pure Rust; the radio is a trait, so the protocol is
//! tested on the host against a simulated lossy channel before any hardware exists.
//!
//! Frame: `kind u8 | seq u8 | flags u8 | message id u32 (LE) | payload`.
//!   kind 1 = DATA (flags bit 0 = last, bit 1 = first), kind 2 = ACK (echoes DATA sequence and message id).
//! Stop-and-wait per fragment, sequence restarts for each message. A duplicate DATA is re-acknowledged (its ACK was
//! lost). New DATA from the peer while we wait for an ACK proves our message arrived (the peer only answers a
//! complete message), so it counts as the missing ACK.

use std::collections::VecDeque;
use std::io;
use std::time::{Duration, Instant};

const KIND_DATA: u8 = 1;
const KIND_ACK: u8 = 2;
const FLAG_LAST: u8 = 1;
const FLAG_FIRST: u8 = 2;
const HEADER: usize = 7;

/// A packet radio: best-effort frames of at most `max_frame()` bytes.
pub trait Radio {
    fn max_frame(&self) -> usize;
    fn send(&mut self, frame: &[u8]) -> io::Result<()>;
    /// Waits up to `timeout` for one frame; `Ok(None)` on timeout.
    fn recv(&mut self, timeout: Duration) -> io::Result<Option<Vec<u8>>>;
}

#[derive(Clone, Copy, Debug)]
pub struct LinkConfig {
    /// How long to wait for an ACK before resending (set from the radio's airtime, e.g. 2-3x a frame's airtime).
    pub ack_timeout: Duration,
    /// Resends per fragment before giving up.
    pub max_retries: u32,
}

#[derive(Debug)]
pub enum LinkError {
    NoAck,
    Timeout,
    Io(io::Error),
}

impl From<io::Error> for LinkError {
    fn from(e: io::Error) -> Self {
        LinkError::Io(e)
    }
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for LinkError {}

/// Counters for the measurement harness.
#[derive(Default, Clone, Copy, Debug)]
pub struct LinkStats {
    pub frames_sent: u64,
    pub retransmissions: u64,
    pub frames_received: u64,
    pub duplicates: u64,
}

pub struct Link<R: Radio> {
    radio: R,
    cfg: LinkConfig,
    next_id: u32,
    rx_id: Option<u32>,
    rx_expected: u8,
    partial: Vec<u8>,
    ready: VecDeque<Vec<u8>>,
    pub stats: LinkStats,
}

impl<R: Radio> Link<R> {
    pub fn new(radio: R, cfg: LinkConfig) -> Self {
        use std::hash::BuildHasher;
        Self::with_seed(radio, cfg, std::collections::hash_map::RandomState::new().hash_one(()) as u32)
    }

    /// Firmware supplies a fresh hardware RNG sample on every boot.
    pub fn with_seed(radio: R, cfg: LinkConfig, next_id: u32) -> Self {
        Link { radio, cfg, next_id, rx_id: None, rx_expected: 0, partial: Vec::new(), ready: VecDeque::new(), stats: LinkStats::default() }
    }

    pub fn radio(&mut self) -> &mut R {
        &mut self.radio
    }

    fn ack(&mut self, frame: &[u8]) -> io::Result<()> {
        self.stats.frames_sent += 1;
        let mut ack = [0; HEADER];
        ack[0] = KIND_ACK;
        ack[1] = frame[1];
        ack[3..].copy_from_slice(&frame[3..HEADER]);
        self.radio.send(&ack)
    }

    fn on_data(&mut self, frame: &[u8]) -> io::Result<bool> {
        let (seq, flags) = (frame[1], frame[2]);
        let id = u32::from_le_bytes(frame[3..HEADER].try_into().unwrap());
        if self.rx_id != Some(id) {
            // Only the first fragment can start reassembly, including after a peer reboot.
            if seq != 0 || flags & FLAG_FIRST == 0 {
                return Ok(false);
            }
            self.rx_id = Some(id);
            self.rx_expected = 0;
            self.partial.clear();
        }
        if seq == self.rx_expected {
            self.partial.extend_from_slice(&frame[HEADER..]);
            if flags & FLAG_LAST != 0 {
                self.ready.push_back(std::mem::take(&mut self.partial));
            }
            self.rx_expected = self.rx_expected.wrapping_add(1);
            self.ack(frame)?;
            Ok(true)
        } else if seq == self.rx_expected.wrapping_sub(1) {
            self.stats.duplicates += 1;
            self.ack(frame)?;
            Ok(false)
        } else {
            Ok(false) // out of window: ignore
        }
    }

    /// Sends one message reliably (fragmented as needed).
    pub fn send_message(&mut self, msg: &[u8]) -> Result<(), LinkError> {
        // Reserve before sending so even an I/O error or NoAck consumes this id.
        let id = self.next_id;
        self.next_id = id.wrapping_add(1);
        let room = self.radio.max_frame() - HEADER;
        let chunks: Vec<&[u8]> = if msg.is_empty() { vec![&[][..]] } else { msg.chunks(room).collect() };
        for (i, chunk) in chunks.iter().enumerate() {
            let last = i + 1 == chunks.len();
            let seq = i as u8;
            let flags = if i == 0 { FLAG_FIRST } else { 0 } | if last { FLAG_LAST } else { 0 };
            let mut frame = Vec::with_capacity(HEADER + chunk.len());
            frame.extend_from_slice(&[KIND_DATA, seq, flags]);
            frame.extend_from_slice(&id.to_le_bytes());
            frame.extend_from_slice(chunk);
            let mut tries = 0;
            'resend: loop {
                if tries > self.cfg.max_retries {
                    return Err(LinkError::NoAck);
                }
                if tries > 0 {
                    self.stats.retransmissions += 1;
                }
                self.stats.frames_sent += 1;
                self.radio.send(&frame)?;
                tries += 1;
                let deadline = Instant::now() + self.cfg.ack_timeout;
                loop {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        continue 'resend;
                    }
                    let Some(f) = self.radio.recv(left)? else { continue 'resend };
                    self.stats.frames_received += 1;
                    if f.len() < HEADER {
                        continue;
                    }
                    match f[0] {
                        KIND_ACK if f[1] == seq && f[3..HEADER] == frame[3..HEADER] => break 'resend,
                        KIND_DATA => {
                            if self.on_data(&f)? && last {
                                break 'resend; // the peer is answering: our message arrived
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }

    /// Waits up to `timeout` for the next complete message.
    pub fn recv_message(&mut self, timeout: Duration) -> Result<Vec<u8>, LinkError> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(m) = self.ready.pop_front() {
                return Ok(m);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(LinkError::Timeout);
            }
            if let Some(f) = self.radio.recv(left)? {
                self.stats.frames_received += 1;
                if f.len() >= HEADER && f[0] == KIND_DATA {
                    self.on_data(&f)?;
                }
            }
        }
    }

    /// Keeps re-acknowledging duplicates for `dur` (call after the last message of a session, so a lost final ACK
    /// does not leave the peer resending).
    pub fn linger(&mut self, dur: Duration) -> io::Result<()> {
        let deadline = Instant::now() + dur;
        while let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) {
            if let Some(f) = self.radio.recv(left)? {
                if f.len() >= HEADER && f[0] == KIND_DATA {
                    self.on_data(&f)?;
                }
            }
        }
        Ok(())
    }
}
