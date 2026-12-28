//! Signed gossip between verifiers (design.md: "Gossip between verifiers", "Faulty verifier").
//!
//! Message encoding (big-endian): tag u8, then
//! 1 Sighting   { pseudonym [48], epoch u64, at u64 }
//! 2 Quarantine { pseudonym [48], epoch u64, at u64 }
//! 3 Revocation { len u32, wire }
//! 4 Alarm      { at u64, len u16, utf-8 text }
//! Signed: name_len u8 | name | body_len u32 | body | ed25519 signature [64] (verifier's gossip key).

use crate::nym::Pseudonym;
use crate::verifier_id::{verify_ed25519, VerifierIdentity, VerifierRecord};
use crate::MeshError;

const LABEL: &[u8] = b"zk-mesh/gossip/v1";
pub const MAX_SIGNED: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GossipMsg {
    Sighting { p: Pseudonym, epoch: u64, at: u64 },
    Quarantine { p: Pseudonym, epoch: u64, at: u64 },
    Revocation(Vec<u8>),
    Alarm { at: u64, text: String },
}

impl GossipMsg {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        match self {
            GossipMsg::Sighting { p, epoch, at } | GossipMsg::Quarantine { p, epoch, at } => {
                v.push(if matches!(self, GossipMsg::Sighting { .. }) {
                    1
                } else {
                    2
                });
                v.extend_from_slice(p);
                v.extend_from_slice(&epoch.to_be_bytes());
                v.extend_from_slice(&at.to_be_bytes());
            }
            GossipMsg::Revocation(w) => {
                v.push(3);
                v.extend_from_slice(&(w.len() as u32).to_be_bytes());
                v.extend_from_slice(w);
            }
            GossipMsg::Alarm { at, text } => {
                v.push(4);
                v.extend_from_slice(&at.to_be_bytes());
                let t = &text.as_bytes()[..text.len().min(1024)];
                v.extend_from_slice(&(t.len() as u16).to_be_bytes());
                v.extend_from_slice(t);
            }
        }
        v
    }

    pub fn decode(b: &[u8]) -> Result<Self, MeshError> {
        let bad = || MeshError::Encoding("gossip message".into());
        let tag = *b.first().ok_or_else(bad)?;
        let r = &b[1..];
        match tag {
            1 | 2 if r.len() == 64 => {
                let p: Pseudonym = r[..48].try_into().unwrap();
                let epoch = u64::from_be_bytes(r[48..56].try_into().unwrap());
                let at = u64::from_be_bytes(r[56..64].try_into().unwrap());
                Ok(if tag == 1 {
                    GossipMsg::Sighting { p, epoch, at }
                } else {
                    GossipMsg::Quarantine { p, epoch, at }
                })
            }
            3 if r.len() >= 4 => {
                let n = u32::from_be_bytes(r[..4].try_into().unwrap()) as usize;
                if r.len() != 4 + n {
                    return Err(bad());
                }
                Ok(GossipMsg::Revocation(r[4..].to_vec()))
            }
            4 if r.len() >= 10 => {
                let at = u64::from_be_bytes(r[..8].try_into().unwrap());
                let n = u16::from_be_bytes(r[8..10].try_into().unwrap()) as usize;
                if r.len() != 10 + n {
                    return Err(bad());
                }
                Ok(GossipMsg::Alarm {
                    at,
                    text: String::from_utf8(r[10..].to_vec()).map_err(|_| bad())?,
                })
            }
            _ => Err(bad()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Signed {
    pub verifier: String,
    pub body: Vec<u8>,
    pub sig: Vec<u8>,
}

impl Signed {
    pub fn new(id: &VerifierIdentity, msg: &GossipMsg) -> Self {
        let body = msg.encode();
        let sig = id.sign_gossip(LABEL, &signed_part(&id.name, &body));
        Signed {
            verifier: id.name.clone(),
            body,
            sig,
        }
    }

    /// Checks the signature against the named verifier's operator-signed record.
    pub fn open(&self, records: &[VerifierRecord]) -> Result<GossipMsg, MeshError> {
        let rec = records
            .iter()
            .find(|r| r.name == self.verifier)
            .ok_or_else(|| MeshError::Signature(format!("unknown verifier {}", self.verifier)))?;
        verify_ed25519(
            &rec.gossip_key,
            LABEL,
            &signed_part(&self.verifier, &self.body),
            &self.sig,
        )?;
        GossipMsg::decode(&self.body)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let name = &self.verifier.as_bytes()[..self.verifier.len().min(255)];
        let mut v = Vec::with_capacity(1 + name.len() + 4 + self.body.len() + 64);
        v.push(name.len() as u8);
        v.extend_from_slice(name);
        v.extend_from_slice(&(self.body.len() as u32).to_be_bytes());
        v.extend_from_slice(&self.body);
        v.extend_from_slice(&self.sig);
        v
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, MeshError> {
        let bad = || MeshError::Encoding("signed gossip".into());
        if b.len() > MAX_SIGNED || b.is_empty() {
            return Err(bad());
        }
        let n = b[0] as usize;
        if b.len() < 1 + n + 4 + 64 {
            return Err(bad());
        }
        let verifier = String::from_utf8(b[1..1 + n].to_vec()).map_err(|_| bad())?;
        let m = u32::from_be_bytes(b[1 + n..5 + n].try_into().unwrap()) as usize;
        if b.len() != 5 + n + m + 64 {
            return Err(bad());
        }
        Ok(Signed {
            verifier,
            body: b[5 + n..5 + n + m].to_vec(),
            sig: b[5 + n + m..].to_vec(),
        })
    }
}

fn signed_part(name: &str, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(2 + name.len() + body.len());
    v.extend_from_slice(&(name.len() as u16).to_be_bytes());
    v.extend_from_slice(name.as_bytes());
    v.extend_from_slice(body);
    v
}
