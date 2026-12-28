//! Operator-signed revocation lists, one per epoch, precomputed ahead (design.md: "Revocation",
//! "Revocation lists for future epochs"). A list names the revoked devices' pseudonyms for that epoch.
//!
//! Wire: `net [16] | epoch u64 | sequence u64 | n u32 | n * pseudonym [48] | ed25519 signature [64]`.

use crate::credential::{DeviceId, EscrowEntry, NetworkId, Period};
use crate::nym::{compute_pseudonym, Context, Pseudonym};
use crate::tracker::{Event, Reason};
use crate::verifier_id::{Operator, OperatorPublic};
use crate::MeshError;
use std::collections::{HashMap, HashSet};

const LABEL: &[u8] = b"zk-mesh/revocation/v1";
const MAX_REVOKED: usize = 100_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationList {
    pub net: NetworkId,
    pub epoch: u64,
    pub sequence: u64,
    pub revoked: Vec<Pseudonym>,
}

impl RevocationList {
    fn body(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(36 + 48 * self.revoked.len());
        v.extend_from_slice(&self.net.0);
        v.extend_from_slice(&self.epoch.to_be_bytes());
        v.extend_from_slice(&self.sequence.to_be_bytes());
        v.extend_from_slice(&(self.revoked.len() as u32).to_be_bytes());
        for p in &self.revoked {
            v.extend_from_slice(p);
        }
        v
    }

    pub fn sign(&self, op: &Operator) -> Vec<u8> {
        let mut v = self.body();
        v.extend_from_slice(&op.sign(LABEL, &self.body()));
        v
    }

    pub fn verify(op: &OperatorPublic, wire: &[u8]) -> Result<Self, MeshError> {
        let bad = |w: &str| MeshError::Encoding(format!("revocation list: {w}"));
        if wire.len() < 36 + 64 {
            return Err(bad("short"));
        }
        let n = u32::from_be_bytes(wire[32..36].try_into().unwrap()) as usize;
        if n > MAX_REVOKED || wire.len() != 36 + 48 * n + 64 {
            return Err(bad("length"));
        }
        let (body, sig) = wire.split_at(wire.len() - 64);
        op.verify(LABEL, body, sig)?;
        Ok(RevocationList {
            net: NetworkId(body[0..16].try_into().unwrap()),
            epoch: u64::from_be_bytes(body[16..24].try_into().unwrap()),
            sequence: u64::from_be_bytes(body[24..32].try_into().unwrap()),
            revoked: body[36..]
                .chunks_exact(48)
                .map(|c| c.try_into().unwrap())
                .collect(),
        })
    }
}

/// Signed lists for `count` epochs from `from_epoch`, revoking `revoked` (looked up in the escrow).
#[allow(clippy::too_many_arguments)]
pub fn precompute(
    op: &Operator,
    escrow: &[EscrowEntry],
    revoked: &[DeviceId],
    net: NetworkId,
    period: Period,
    from_epoch: u64,
    count: u64,
    sequence: u64,
) -> Result<Vec<Vec<u8>>, MeshError> {
    let entries: Vec<&EscrowEntry> = escrow
        .iter()
        .filter(|e| revoked.contains(&e.device))
        .collect();
    if entries.len() != revoked.len() {
        return Err(MeshError::Credential("revoked device not in escrow".into()));
    }
    (from_epoch..from_epoch + count)
        .map(|epoch| {
            let ctx = Context { net, period, epoch };
            let mut nyms = entries
                .iter()
                .map(|e| compute_pseudonym(&e.nym_secrets, &ctx))
                .collect::<Result<Vec<_>, _>>()?;
            nyms.sort();
            Ok(RevocationList {
                net,
                epoch,
                sequence,
                revoked: nyms,
            }
            .sign(op))
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coverage {
    Revoked,
    Clear,
    NotCovered,
}

/// A verifier's lists, newest sequence per epoch.
#[derive(Default, Debug)]
pub struct RevocationStore {
    by_epoch: HashMap<u64, (u64, HashSet<Pseudonym>)>,
    wires: HashMap<u64, Vec<u8>>,
}

impl RevocationStore {
    /// Verifies and stores a list. Returns false if an equal or newer sequence is already held.
    pub fn insert(&mut self, op: &OperatorPublic, wire: &[u8]) -> Result<bool, MeshError> {
        let l = RevocationList::verify(op, wire)?;
        if let Some((seq, _)) = self.by_epoch.get(&l.epoch) {
            if *seq >= l.sequence {
                return Ok(false);
            }
        }
        self.wires.insert(l.epoch, wire.to_vec());
        self.by_epoch
            .insert(l.epoch, (l.sequence, l.revoked.into_iter().collect()));
        Ok(true)
    }

    pub fn check(&self, epoch: u64, p: &Pseudonym) -> Coverage {
        match self.by_epoch.get(&epoch) {
            None => Coverage::NotCovered,
            Some((_, set)) if set.contains(p) => Coverage::Revoked,
            Some(_) => Coverage::Clear,
        }
    }

    pub fn sequence(&self, epoch: u64) -> Option<u64> {
        self.by_epoch.get(&epoch).map(|(s, _)| *s)
    }

    /// The stored signed lists (for gossip).
    pub fn wires(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.wires.values()
    }

    /// Last epoch covered, if any.
    pub fn last_epoch(&self) -> Option<u64> {
        self.by_epoch.keys().max().copied()
    }
}

/// Admits valid proofs when no list covers the epoch, raising one alarm per epoch (no lock-out, nothing silent).
#[derive(Default, Debug)]
pub struct CoverageGuard {
    alarmed: HashSet<u64>,
}

impl CoverageGuard {
    pub fn check(
        &mut self,
        store: &RevocationStore,
        epoch: u64,
        p: &Pseudonym,
    ) -> (Coverage, Option<Event>) {
        let c = store.check(epoch, p);
        let ev = (c == Coverage::NotCovered && self.alarmed.insert(epoch))
            .then_some(Event::Alarm(*p, Reason::RevocationCoverageExpired));
        (c, ev)
    }
}
