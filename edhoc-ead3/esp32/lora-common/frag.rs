//! LoRa framing with simple fragmentation for the ZK-ARCHE login (device firmware side;
//! scripts/lora_bridge.py implements the same rules on the gateway side).
//!
//! A message of at most 253 bytes goes in ONE packet, byte-identical to the original framing:
//!   [0xA0 | msg_index, login_seq] + message
//! A longer message is split into n = ceil(len / 252) fragments (2 <= n <= 15) of near-equal size:
//!   [0xB0 | msg_index, login_seq, (k << 4) | n] + chunk k      (k = 0 .. n-1, sent in order)
//! The receiver keeps the fragments of the message it is waiting for (same index and login_seq),
//! in any order, and delivers the message once all n are present. There are no retransmissions:
//! a lost fragment fails the login (receive timeout). The sender waits FRAG_GAP_MS after each
//! fragment's TxDone so the receiver is back in receive mode before the next preamble.

pub const MAX_SINGLE: usize = 253;
pub const FRAG_CHUNK: usize = 252;
pub const FRAG_GAP_MS: u64 = 20;

/// The LoRa packets that carry `msg` (one packet if it fits, else fragments).
pub fn packets(idx: u8, seq: u8, msg: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if msg.len() <= MAX_SINGLE {
        let mut p = Vec::with_capacity(2 + msg.len());
        p.extend_from_slice(&[0xA0 | idx, seq]);
        p.extend_from_slice(msg);
        return Ok(vec![p]);
    }
    let n = msg.len().div_ceil(FRAG_CHUNK);
    if n > 15 {
        return Err(format!("message too large for 15 LoRa fragments ({} bytes)", msg.len()));
    }
    let size = msg.len().div_ceil(n);
    Ok(msg
        .chunks(size)
        .enumerate()
        .map(|(k, c)| {
            let mut p = Vec::with_capacity(3 + c.len());
            p.extend_from_slice(&[0xB0 | idx, seq, ((k as u8) << 4) | n as u8]);
            p.extend_from_slice(c);
            p
        })
        .collect())
}

pub enum Accept {
    /// The whole message (from one packet or from all fragments).
    Done(Vec<u8>),
    /// A fragment of the expected message; more are needed.
    Partial,
    /// Not for the expected message (other index or login_seq, or malformed).
    Foreign,
}

/// Reassembles the one message the receiver is waiting for.
pub struct Reassembly {
    idx: u8,
    seq: u8,
    parts: Vec<Option<Vec<u8>>>,
    pub fragments: u32,
}

impl Reassembly {
    pub fn new(idx: u8, seq: u8) -> Self {
        Reassembly { idx, seq, parts: Vec::new(), fragments: 0 }
    }

    pub fn accept(&mut self, p: &[u8]) -> Accept {
        if p.len() >= 2 && p[0] == 0xA0 | self.idx && p[1] == self.seq {
            self.fragments = 1;
            return Accept::Done(p[2..].to_vec());
        }
        if p.len() >= 4 && p[0] == 0xB0 | self.idx && p[1] == self.seq {
            let (k, n) = ((p[2] >> 4) as usize, (p[2] & 0x0F) as usize);
            if n < 2 || k >= n {
                return Accept::Foreign;
            }
            if self.parts.len() != n {
                self.parts = vec![None; n];
            }
            if self.parts[k].is_none() {
                self.fragments += 1;
            }
            self.parts[k] = Some(p[3..].to_vec());
            if self.parts.iter().all(Option::is_some) {
                return Accept::Done(self.parts.iter().flat_map(|c| c.as_ref().unwrap().iter().copied()).collect());
            }
            return Accept::Partial;
        }
        Accept::Foreign
    }
}
