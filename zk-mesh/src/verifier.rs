//! A verifier node (design.md: "Roles in the network", "Continuous check", "Safety requirements").
//! One TCP listener, one thread per connection, a 1 s ticker and a gossip pusher. The first frame of every
//! connection is one byte: 1 = device login, 2 = gossip push, 3 = status query.
//! Rate limiting (token bucket per source IP) happens before any EDHOC or pairing work.

use crate::credential::{IssuerPublic, NetworkId, Period};
use crate::gossip::{GossipMsg, Signed};
use crate::login::{send_admission, verify_login, VerifierSide};
use crate::nym::Pseudonym;
use crate::presentation::epoch_of;
use crate::revocation::{Coverage, CoverageGuard, RevocationStore};
use crate::tracker::{Event, Reason, Timing, Tracker};
use crate::verifier_id::{OperatorPublic, VerifierIdentity, VerifierRecord};
use crate::view::View;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zk_ead3::flow::{Channel, Framed};

pub const KIND_LOGIN: u8 = 1;
pub const KIND_GOSSIP: u8 = 2;
pub const KIND_STATUS: u8 = 3;

#[derive(Clone, Debug)]
pub struct VerifierConfig {
    pub listen: SocketAddr,
    pub peers: Vec<SocketAddr>,
    pub timing: Timing,
    pub k: usize,
    /// Sustained logins per second allowed from one source IP, and the burst size.
    pub rate_per_ip_per_s: f64,
    pub burst: f64,
    pub gossip_every: Duration,
    pub revocation_file: Option<std::path::PathBuf>,
}

impl VerifierConfig {
    pub fn new(listen: SocketAddr) -> Self {
        VerifierConfig {
            listen,
            peers: vec![],
            timing: Timing::default(),
            k: 2,
            rate_per_ip_per_s: 2.0,
            burst: 6.0,
            gossip_every: Duration::from_secs(5),
            revocation_file: None,
        }
    }
}

pub struct VerifierKeys {
    pub identity: VerifierIdentity,
    pub issuer: IssuerPublic,
    pub operator: OperatorPublic,
    pub net: NetworkId,
    pub periods: Vec<Period>,
    pub records: Vec<VerifierRecord>,
    pub revocations: Vec<Vec<u8>>,
}

/// One line of the node's event log (for the simulator's events.csv).
#[derive(Clone, Debug)]
pub struct NodeEvent {
    pub t_ms: u128,
    pub verifier: String,
    pub kind: String,
    pub pseudonym: String,
    pub detail: String,
}

#[derive(Default, Debug, Clone, Copy)]
pub struct Stats {
    pub logins_ok: u64,
    pub logins_failed: u64,
    pub rate_limited: u64,
    pub gossip_in: u64,
    pub gossip_bad: u64,
    pub verify_us_total: u64,
}

pub struct Shared {
    pub tracker: Tracker,
    pub view: View,
    pub store: RevocationStore,
    guard: CoverageGuard,
    pub stats: Stats,
    buckets: HashMap<IpAddr, (f64, Instant)>,
    epoch: u64,
}

pub struct VerifierHandle {
    pub addr: SocketAddr,
    pub name: String,
    pub shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    joins: Vec<JoinHandle<()>>,
}

impl VerifierHandle {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr); // wake the accept loop
        for j in self.joins.drain(..) {
            let _ = j.join();
        }
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

pub fn hex8(p: &Pseudonym) -> String {
    p[..8].iter().map(|b| format!("{b:02x}")).collect()
}

struct Node {
    cfg: VerifierConfig,
    keys: VerifierKeys,
    shared: Arc<Mutex<Shared>>,
    log: Option<Sender<NodeEvent>>,
}

impl Node {
    fn emit(&self, kind: &str, p: Option<&Pseudonym>, detail: &str) {
        if let Some(tx) = &self.log {
            let _ = tx.send(NodeEvent {
                t_ms: unix_ms(),
                verifier: self.keys.identity.name.clone(),
                kind: kind.into(),
                pseudonym: p.map(hex8).unwrap_or_default(),
                detail: detail.into(),
            });
        }
    }

    fn publish(&self, sh: &mut Shared, msg: GossipMsg) {
        let s = Signed::new(&self.keys.identity, &msg);
        let _ = sh.view.apply(&self.keys.records, &s);
    }

    fn handle_events(&self, sh: &mut Shared, events: Vec<Event>) {
        let now = unix_now();
        for ev in events {
            match &ev {
                Event::Admitted(p) => self.emit("admitted", Some(p), ""),
                Event::Cleared(p) => self.emit("cleared", Some(p), ""),
                Event::Readmitted(p) => self.emit("readmitted", Some(p), ""),
                Event::Alarm(p, r) => {
                    self.emit("alarm", Some(p), &format!("{r:?}"));
                    self.publish(
                        sh,
                        GossipMsg::Alarm {
                            at: now,
                            text: format!("{r:?} {}", hex8(p)),
                        },
                    );
                }
                Event::Quarantined(p) => {
                    self.emit("quarantined", Some(p), "");
                    let epoch = sh.tracker.context(p).map_or(sh.epoch, |c| c.epoch);
                    self.publish(
                        sh,
                        GossipMsg::Quarantine {
                            p: *p,
                            epoch,
                            at: now,
                        },
                    );
                }
                Event::Clone(p) => {
                    self.emit("clone", Some(p), "");
                    self.publish(
                        sh,
                        GossipMsg::Alarm {
                            at: now,
                            text: format!("Clone {}", hex8(p)),
                        },
                    );
                }
                Event::Rejected(r) => self.emit("rejected", None, &format!("{r:?}")),
            }
        }
    }

    fn allow(&self, ip: IpAddr) -> bool {
        let mut sh = self.shared.lock().unwrap();
        let now = Instant::now();
        let (rate, burst) = (self.cfg.rate_per_ip_per_s, self.cfg.burst);
        let b = sh.buckets.entry(ip).or_insert((burst, now));
        b.0 = (b.0 + now.duration_since(b.1).as_secs_f64() * rate).min(burst);
        b.1 = now;
        if b.0 >= 1.0 {
            b.0 -= 1.0;
            true
        } else {
            sh.stats.rate_limited += 1;
            false
        }
    }

    fn serve(&self, stream: TcpStream) -> io::Result<()> {
        let peer = stream.peer_addr()?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        stream.set_nodelay(true)?;
        let mut ch = Framed(stream);
        let kind = ch.recv()?;
        match kind.as_slice() {
            [KIND_LOGIN] => {
                if !self.allow(peer.ip()) {
                    self.emit("rate_limited", None, &peer.ip().to_string());
                    return Ok(());
                }
                self.login(&mut ch, peer)
            }
            [KIND_GOSSIP] => self.gossip_in(&mut ch),
            [KIND_STATUS] => self.status(&mut ch),
            _ => Ok(()),
        }
    }

    fn login(&self, ch: &mut impl Channel, peer: SocketAddr) -> io::Result<()> {
        let side = VerifierSide {
            identity: self.keys.identity.clone(),
            issuer: self.keys.issuer.clone(),
            net: self.keys.net,
            periods: self.keys.periods.clone(),
            epoch_secs: self.cfg.timing.epoch_secs,
        };
        let now = unix_now();
        let res = verify_login(ch, &side, now);
        let mut sh = self.shared.lock().unwrap();
        let link = match peer.ip() {
            IpAddr::V4(a) => u32::from(a) as u64,
            IpAddr::V6(a) => u128::from(a) as u64,
        };
        let accepted;
        let events = match res {
            Ok(o) => {
                sh.stats.verify_us_total += o.verify_us;
                let epoch = o.context.epoch;
                let (cov, alarm) = {
                    let Shared { store, guard, .. } = &mut *sh;
                    guard.check(store, epoch, &o.pseudonym)
                };
                let mut ev: Vec<Event> = alarm.into_iter().collect();
                accepted = cov != Coverage::Revoked;
                ev.extend(
                    sh.tracker
                        .on_verified(o.context, o.pseudonym, now, link, !accepted),
                );
                if !accepted {
                    sh.stats.logins_failed += 1;
                } else {
                    sh.stats.logins_ok += 1;
                    self.publish(
                        &mut sh,
                        GossipMsg::Sighting {
                            p: o.pseudonym,
                            epoch,
                            at: now,
                        },
                    );
                    self.emit("login_ok", Some(&o.pseudonym), &o.verify_us.to_string());
                }
                ev
            }
            Err(e) => {
                sh.stats.logins_failed += 1;
                self.emit("login_failed", None, &e.to_string());
                let events = sh.tracker.on_invalid(None, now, Reason::BadProof);
                self.handle_events(&mut sh, events);
                return Ok(());
            }
        };
        self.handle_events(&mut sh, events);
        drop(sh);
        send_admission(ch, accepted)
    }

    fn gossip_in(&self, ch: &mut impl Channel) -> io::Result<()> {
        loop {
            let f = ch.recv()?;
            if f.is_empty() {
                return Ok(());
            }
            let mut sh = self.shared.lock().unwrap();
            match Signed::from_bytes(&f).and_then(|s| {
                let fresh = sh.view.apply(&self.keys.records, &s)?;
                Ok((s, fresh))
            }) {
                Ok((s, fresh)) => {
                    sh.stats.gossip_in += 1;
                    if fresh {
                        if let Ok(GossipMsg::Revocation(w)) = GossipMsg::decode(&s.body) {
                            let _ = sh.store.insert(&self.keys.operator, &w);
                        }
                    }
                }
                Err(_) => sh.stats.gossip_bad += 1,
            }
        }
    }

    fn status(&self, ch: &mut impl Channel) -> io::Result<()> {
        let all = self.shared.lock().unwrap().view.all();
        for s in all {
            ch.send(&s.to_bytes())?;
        }
        ch.send(&[])
    }

    fn reload_revocations(&self, last: &mut Option<SystemTime>) -> io::Result<()> {
        let Some(path) = &self.cfg.revocation_file else {
            return Ok(());
        };
        let modified = match std::fs::metadata(path) {
            Ok(meta) => meta.modified()?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                *last = None;
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        if *last == Some(modified) {
            return Ok(());
        }
        let lists: Vec<Vec<u8>> = serde_json::from_slice(&std::fs::read(path)?)?;
        let mut sh = self.shared.lock().unwrap();
        for w in lists {
            if sh
                .store
                .insert(&self.keys.operator, &w)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
            {
                self.publish(&mut sh, GossipMsg::Revocation(w));
            }
        }
        *last = Some(modified);
        Ok(())
    }

    fn tick(&self) {
        let now = unix_now();
        let mut sh = self.shared.lock().unwrap();
        let epoch = epoch_of(now, self.cfg.timing.epoch_secs);
        if epoch != sh.epoch {
            sh.epoch = epoch;

            self.emit("epoch", None, &epoch.to_string());
        }
        let ev = sh.tracker.tick(now);
        self.handle_events(&mut sh, ev);
    }

    fn push(&self, peer: SocketAddr, since: u64) -> u64 {
        let (msgs, seq) = self.shared.lock().unwrap().view.since(since);
        if msgs.is_empty() {
            return seq;
        }
        let r = (|| -> io::Result<()> {
            let s = TcpStream::connect_timeout(&peer, Duration::from_secs(2))?;
            s.set_write_timeout(Some(Duration::from_secs(5)))?;
            let mut ch = Framed(s);
            ch.send(&[KIND_GOSSIP])?;
            for m in &msgs {
                ch.send(&m.to_bytes())?;
            }
            ch.send(&[])
        })();
        if r.is_ok() {
            seq
        } else {
            since
        }
    }
}

/// Starts a verifier. Returns once it is listening.
pub fn run_verifier(
    cfg: VerifierConfig,
    keys: VerifierKeys,
    log: Option<Sender<NodeEvent>>,
) -> io::Result<VerifierHandle> {
    let listener = TcpListener::bind(cfg.listen)?;
    let addr = listener.local_addr()?;
    let mut store = RevocationStore::default();
    for w in &keys.revocations {
        let _ = store.insert(&keys.operator, w);
    }
    let shared = Arc::new(Mutex::new(Shared {
        tracker: Tracker::new(cfg.timing),
        view: View::default(),
        store,
        guard: CoverageGuard::default(),
        stats: Stats::default(),
        buckets: HashMap::new(),
        epoch: epoch_of(unix_now(), cfg.timing.epoch_secs),
    }));
    let name = keys.identity.name.clone();
    let node = Arc::new(Node {
        cfg,
        keys,
        shared: shared.clone(),
        log,
    });
    {
        let mut sh = shared.lock().unwrap();
        for w in node.keys.revocations.clone() {
            node.publish(&mut sh, GossipMsg::Revocation(w));
        }
    }
    let mut modified = None;
    node.reload_revocations(&mut modified)?;
    let stop = Arc::new(AtomicBool::new(false));
    let mut joins = Vec::new();

    let (n, st) = (node.clone(), stop.clone());
    joins.push(thread::spawn(move || {
        for conn in listener.incoming() {
            if st.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(c) = conn {
                let n = n.clone();
                thread::spawn(move || {
                    let _ = n.serve(c);
                });
            }
        }
    }));
    let (n, st) = (node.clone(), stop.clone());
    joins.push(thread::spawn(move || {
        while !st.load(Ordering::SeqCst) {
            let start = Instant::now();
            if let Err(e) = n.reload_revocations(&mut modified) {
                n.emit("revocation_reload_failed", None, &e.to_string());
            }
            n.tick();
            let interval = n
                .cfg
                .gossip_every
                .clamp(Duration::from_millis(1), Duration::from_millis(250));
            thread::sleep(interval.saturating_sub(start.elapsed()));
        }
    }));
    let (n, st) = (node.clone(), stop.clone());
    joins.push(thread::spawn(move || {
        let mut sent: HashMap<SocketAddr, u64> = HashMap::new();
        let mut last = Instant::now() - n.cfg.gossip_every;
        while !st.load(Ordering::SeqCst) {
            if last.elapsed() >= n.cfg.gossip_every {
                for p in n.cfg.peers.clone() {
                    let since = *sent.get(&p).unwrap_or(&0);
                    sent.insert(p, n.push(p, since));
                }
                last = Instant::now();
            }
            thread::sleep(Duration::from_millis(100));
        }
    }));
    Ok(VerifierHandle {
        addr,
        name,
        shared,
        stop,
        joins,
    })
}

/// Client side of the status query: every signed message a verifier holds.
pub fn fetch_status(addr: SocketAddr) -> io::Result<Vec<Signed>> {
    let s = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut ch = Framed(s);
    ch.send(&[KIND_STATUS])?;
    let mut out = Vec::new();
    loop {
        let f = ch.recv()?;
        if f.is_empty() {
            return Ok(out);
        }
        if let Ok(s) = Signed::from_bytes(&f) {
            out.push(s);
        }
    }
}
