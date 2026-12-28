//! Network-wide view built only from signed gossip (design.md: "Faulty verifier"): a pseudonym is
//! **trusted** network-wide when at least k distinct verifiers saw a valid proof from it this epoch and fewer
//! than k sent quarantine notices; **quarantined** when at least k did. One verifier alone decides nothing.

use crate::gossip::{GossipMsg, Signed};
use crate::nym::Pseudonym;
use crate::verifier_id::VerifierRecord;
use crate::MeshError;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetStatus {
    Trusted,
    Quarantined,
    Insufficient,
}

#[derive(Default, Debug, Clone)]
pub struct View {
    /// (pseudonym, epoch) -> verifier -> latest time seen
    sightings: HashMap<(Pseudonym, u64), HashMap<String, u64>>,
    /// (pseudonym, epoch) -> verifier -> time of its latest quarantine notice
    quarantines: HashMap<(Pseudonym, u64), HashMap<String, u64>>,
    pub alarms: Vec<(String, u64, String)>,
    pub revocations: Vec<Vec<u8>>,
    /// Latest accepted message per (verifier, kind, subject), with a local sequence number for forwarding.
    latest: HashMap<(String, Vec<u8>), (u64, Signed)>,
    next_seq: u64,
}

/// What a message is about, so only the newest per verifier is kept: sightings and quarantines by
/// (pseudonym, epoch); alarms and revocation lists by their whole body.
fn subject(msg: &GossipMsg, body: &[u8]) -> Vec<u8> {
    match msg {
        GossipMsg::Sighting { p, epoch, .. } => [&[1u8][..], p, &epoch.to_be_bytes()].concat(),
        GossipMsg::Quarantine { p, epoch, .. } => [&[2u8][..], p, &epoch.to_be_bytes()].concat(),
        _ => body.to_vec(),
    }
}

fn at_of(msg: &GossipMsg) -> u64 {
    match msg {
        GossipMsg::Sighting { at, .. }
        | GossipMsg::Quarantine { at, .. }
        | GossipMsg::Alarm { at, .. } => *at,
        GossipMsg::Revocation(_) => 0,
    }
}

impl View {
    /// Verifies and applies one signed message. Returns Ok(false) if it is not newer than what is held.
    pub fn apply(&mut self, records: &[VerifierRecord], s: &Signed) -> Result<bool, MeshError> {
        let msg = s.open(records)?;
        let key = (s.verifier.clone(), subject(&msg, &s.body));
        if let Some((_, old)) = self.latest.get(&key) {
            let old_at = GossipMsg::decode(&old.body).map(|m| at_of(&m)).unwrap_or(0);
            if old == s || at_of(&msg) <= old_at {
                return Ok(false);
            }
        }
        match &msg {
            GossipMsg::Sighting { p, epoch, at } => {
                let e = self
                    .sightings
                    .entry((*p, *epoch))
                    .or_default()
                    .entry(s.verifier.clone())
                    .or_insert(0);
                *e = (*e).max(*at);
            }
            GossipMsg::Quarantine { p, epoch, at } => {
                let e = self
                    .quarantines
                    .entry((*p, *epoch))
                    .or_default()
                    .entry(s.verifier.clone())
                    .or_insert(0);
                *e = (*e).max(*at);
            }
            GossipMsg::Revocation(w) => self.revocations.push(w.clone()),
            GossipMsg::Alarm { at, text } => {
                self.alarms.push((s.verifier.clone(), *at, text.clone()))
            }
        }
        self.next_seq += 1;
        self.latest.insert(key, (self.next_seq, s.clone()));
        Ok(true)
    }

    /// Messages accepted after local sequence `seq`, oldest first, and the newest sequence number.
    pub fn since(&self, seq: u64) -> (Vec<Signed>, u64) {
        let mut v: Vec<&(u64, Signed)> = self.latest.values().filter(|(q, _)| *q > seq).collect();
        v.sort_by_key(|(q, _)| *q);
        (
            v.into_iter().map(|(_, s)| s.clone()).collect(),
            self.next_seq,
        )
    }

    /// Everything held (for the operator's check).
    pub fn all(&self) -> Vec<Signed> {
        self.since(0).0
    }

    /// Per-pseudonym status for `epoch`. A quarantine notice counts only if it is newer than that verifier's
    /// latest sighting (a readmitted device is no longer quarantined by it).
    pub fn status(&self, epoch: u64, k: usize) -> BTreeMap<Pseudonym, NetStatus> {
        let mut keys: HashSet<Pseudonym> = HashSet::new();
        keys.extend(
            self.sightings
                .keys()
                .filter(|(_, e)| *e == epoch)
                .map(|(p, _)| *p),
        );
        keys.extend(
            self.quarantines
                .keys()
                .filter(|(_, e)| *e == epoch)
                .map(|(p, _)| *p),
        );
        keys.into_iter()
            .map(|p| {
                let seen = self.sightings.get(&(p, epoch));
                let q = self
                    .quarantines
                    .get(&(p, epoch))
                    .map(|m| {
                        m.iter()
                            .filter(|(v, t)| seen.and_then(|s| s.get(*v)).is_none_or(|s| **t >= *s))
                            .count()
                    })
                    .unwrap_or(0);
                let s = seen
                    .map(|m| {
                        m.keys()
                            .filter(|v| {
                                let qt = self.quarantines.get(&(p, epoch)).and_then(|m| m.get(*v));
                                qt.is_none_or(|qt| m[*v] > *qt)
                            })
                            .count()
                    })
                    .unwrap_or(0);
                let st = if q >= k {
                    NetStatus::Quarantined
                } else if s >= k {
                    NetStatus::Trusted
                } else {
                    NetStatus::Insufficient
                };
                (p, st)
            })
            .collect()
    }

    /// Verifiers heard from (by signed message) at or after `since`.
    pub fn verifiers_heard(&self, since: u64) -> HashSet<String> {
        let mut out = HashSet::new();
        for m in self.sightings.values().chain(self.quarantines.values()) {
            for (v, t) in m {
                if *t >= since {
                    out.insert(v.clone());
                }
            }
        }
        out
    }
}
