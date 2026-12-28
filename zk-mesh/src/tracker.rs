//! Verifier-local state per pseudonym (design.md: "Continuous check and the re-proof window").
//! Pure and time-injected: `now` is seconds on any monotone clock the caller chooses.
//!
//! Trusted --(missed period, bad proof)--> Suspect --(window W runs out)--> Quarantined
//! Suspect --(valid proof)--> Trusted (Cleared); Quarantined --(valid proof)--> Trusted (Readmitted, logged)
//! Revoked: straight to Quarantined. A suspect device keeps its traffic during the window; a quarantined
//! one does not (fail closed for access); its local function is never touched (out of scope here).

use crate::nym::{Context, Pseudonym};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    /// Devices re-prove every `period` seconds.
    pub period: u64,
    /// Seconds a suspect device has to prove itself again.
    pub window: u64,
    /// Pseudonym epoch length in seconds.
    pub epoch_secs: u64,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            period: 20,
            window: 30,
            epoch_secs: 86_400,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Trusted,
    Suspect { since: u64 },
    Quarantined { since: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    BadProof,
    Missed,
    Revoked,
    RevocationCoverageExpired,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Admitted(Pseudonym),
    Alarm(Pseudonym, Reason),
    Cleared(Pseudonym),
    Quarantined(Pseudonym),
    Readmitted(Pseudonym),
    Clone(Pseudonym),
    /// A login that failed before any pseudonym was verified (unknown or fake device).
    Rejected(Reason),
}

#[derive(Clone, Debug)]
struct Entry {
    context: Option<Context>,
    state: State,
    last_valid: u64,
    last_link: u64,
    /// Quarantine episodes: (quarantined at, readmitted at).
    history: Vec<(u64, u64)>,
}

#[derive(Debug)]
pub struct Tracker {
    timing: Timing,
    map: HashMap<Pseudonym, Entry>,
}

impl Tracker {
    pub fn new(timing: Timing) -> Self {
        Tracker {
            timing,
            map: HashMap::new(),
        }
    }

    pub fn timing(&self) -> Timing {
        self.timing
    }

    /// A proof from `p` verified at `now`, received over link `link` (e.g. a connection's source).
    pub fn on_valid(&mut self, p: Pseudonym, now: u64, link: u64) -> Vec<Event> {
        let Some(e) = self.map.get_mut(&p) else {
            self.map.insert(
                p,
                Entry {
                    context: None,
                    state: State::Trusted,
                    last_valid: now,
                    last_link: link,
                    history: vec![],
                },
            );
            return vec![Event::Admitted(p)];
        };
        let mut ev = Vec::new();
        // A genuine device proves once per period from one address: two addresses within one period is a copy.
        if e.last_link != link && now.saturating_sub(e.last_valid) < self.timing.period {
            ev.push(Event::Clone(p));
        }
        match e.state {
            State::Trusted => {}
            State::Suspect { .. } => ev.push(Event::Cleared(p)),
            State::Quarantined { since } => {
                e.history.push((since, now));
                ev.push(Event::Readmitted(p));
            }
        }
        e.state = State::Trusted;
        e.last_valid = now;
        e.last_link = link;
        ev
    }

    /// A failed login. `p` is the pseudonym if one was verified (e.g. revoked), else `None`.
    pub fn on_invalid(&mut self, p: Option<Pseudonym>, now: u64, reason: Reason) -> Vec<Event> {
        let Some(p) = p else {
            return vec![Event::Rejected(reason)];
        };
        let e = self.map.entry(p).or_insert(Entry {
            context: None,
            state: State::Suspect { since: now },
            last_valid: 0,
            last_link: 0,
            history: vec![],
        });
        let mut ev = vec![Event::Alarm(p, reason)];
        if reason == Reason::Revoked {
            if !matches!(e.state, State::Quarantined { .. }) {
                e.state = State::Quarantined { since: now };
                ev.push(Event::Quarantined(p));
            }
            return ev;
        }
        if e.state == State::Trusted {
            e.state = State::Suspect { since: now };
        }
        ev
    }

    pub fn on_verified(
        &mut self,
        context: Context,
        p: Pseudonym,
        now: u64,
        link: u64,
        revoked: bool,
    ) -> Vec<Event> {
        let events = if revoked {
            self.on_invalid(Some(p), now, Reason::Revoked)
        } else {
            self.on_valid(p, now, link)
        };
        self.map.get_mut(&p).expect("verified entry").context = Some(context);
        events
    }

    pub fn context(&self, p: &Pseudonym) -> Option<Context> {
        self.map.get(p)?.context
    }

    /// Advances timers: missed re-proofs make devices suspect; expired windows quarantine them.
    pub fn tick(&mut self, now: u64) -> Vec<Event> {
        let mut ev = Vec::new();
        // Grace proofs are valid sightings but cannot start a new epoch's missed-proof timer.
        let epoch = crate::presentation::epoch_of(now, self.timing.epoch_secs);
        let grace = now - epoch * self.timing.epoch_secs <= crate::presentation::EPOCH_GRACE_SECS;
        self.map.retain(|_, e| {
            e.context
                .is_none_or(|ctx| ctx.epoch >= epoch || (grace && epoch - ctx.epoch == 1))
        });
        let mut keys: Vec<&Pseudonym> = self.map.keys().collect();
        keys.sort();
        let keys: Vec<Pseudonym> = keys.into_iter().copied().collect();
        for p in keys {
            let e = self.map.get_mut(&p).expect("key");
            if e.context.is_some_and(|ctx| ctx.epoch != epoch) {
                continue;
            }
            match e.state {
                State::Trusted if now.saturating_sub(e.last_valid) > self.timing.period => {
                    e.state = State::Suspect { since: now };
                    ev.push(Event::Alarm(p, Reason::Missed));
                }
                State::Suspect { since } if now.saturating_sub(since) > self.timing.window => {
                    e.state = State::Quarantined { since: now };
                    ev.push(Event::Quarantined(p));
                }
                _ => {}
            }
        }
        ev
    }

    pub fn state(&self, p: &Pseudonym) -> Option<State> {
        self.map.get(p).map(|e| e.state)
    }

    /// Fail closed: unknown and quarantined pseudonyms get no traffic.
    pub fn allows_traffic(&self, p: &Pseudonym) -> bool {
        matches!(
            self.state(p),
            Some(State::Trusted) | Some(State::Suspect { .. })
        )
    }

    pub fn history(&self, p: &Pseudonym) -> Vec<(u64, u64)> {
        self.map
            .get(p)
            .map(|e| e.history.clone())
            .unwrap_or_default()
    }

    pub fn count(&self, f: impl Fn(&State) -> bool) -> usize {
        self.map.values().filter(|e| f(&e.state)).count()
    }

    pub fn entries(&self) -> impl Iterator<Item = (&Pseudonym, State)> {
        self.map.iter().map(|(p, e)| (p, e.state))
    }

    /// Forget everything (new epoch: pseudonyms change).
    pub fn clear(&mut self) {
        self.map.clear();
    }
}
