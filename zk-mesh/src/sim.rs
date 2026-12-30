//! In-process simulation: V verifiers on 127.0.0.1, N device threads, each with its own loopback source
//! address (127.1.x.y), re-proving each period (design.md goal 6). Scenarios inject the
//! attacks and failures of Task 9. Everything observed is returned and, with `out`, written as raw CSV.

use crate::credential::{
    DeviceCredential, DeviceId, DeviceType, EscrowEntry, Issuer, NetworkId, Period,
};
use crate::device::{connect_from, login_to};
use crate::gossip::GossipMsg;
use crate::login::DeviceSide;
use crate::nym::{compute_pseudonym, Context};
use crate::presentation::epoch_of;
use crate::relay::{device_login_over_link, run_relay_from};
use crate::revocation::precompute;
use crate::simradio::{self, AirStats, SimRadio};
use crate::tracker::Timing;
use crate::verifier::{
    fetch_status, hex8, run_verifier, unix_now, NodeEvent, VerifierConfig, VerifierHandle,
    VerifierKeys, KIND_LOGIN,
};
use crate::verifier_id::{Operator, VerifierIdentity};
use crate::view::{NetStatus, View};
use lora_link::{Link, LinkConfig};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zk_ead3::flow::{Channel, Framed};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scenario {
    Baseline,
    Fake,
    Replay,
    Revoked,
    Clone,
    Silent,
    Flood,
    VerifierDown,
    CrossNet,
}

impl std::str::FromStr for Scenario {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Ok(match s {
            "cross-net" => Scenario::CrossNet,
            "baseline" => Scenario::Baseline,
            "fake" => Scenario::Fake,
            "replay" => Scenario::Replay,
            "revoked" => Scenario::Revoked,
            "clone" => Scenario::Clone,
            "silent" => Scenario::Silent,
            "flood" => Scenario::Flood,
            "verifier-down" => Scenario::VerifierDown,
            o => return Err(format!("unknown scenario {o}")),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    None,
    Revoked,
    Silent,
    Clone,
    RelayDown,
}

impl std::str::FromStr for Fault {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "none" => Ok(Self::None),
            "revoked" => Ok(Self::Revoked),
            "silent" => Ok(Self::Silent),
            "clone" => Ok(Self::Clone),
            "relay-down" => Ok(Self::RelayDown),
            _ => Err(format!("unknown cross-net fault {s}")),
        }
    }
}

#[derive(Clone, Debug)]
pub struct SimConfig {
    pub devices: usize,
    pub verifiers: usize,
    pub duration: Duration,
    pub timing: Timing,
    pub k: usize,
    pub scenario: Scenario,
    pub fault: Fault,
    pub relays_per_radio: usize,
    /// When the scenario's fault starts, from the start of the run.
    pub fault_at: Duration,
    pub gossip_every: Duration,
    pub rate_per_ip: f64,
    pub out: Option<PathBuf>,
}

impl SimConfig {
    fn fault_offset(&self) -> Duration {
        if self.scenario == Scenario::Revoked {
            Duration::ZERO
        } else {
            self.fault_at
        }
    }

    pub fn new(devices: usize, verifiers: usize, duration: Duration, scenario: Scenario) -> Self {
        SimConfig {
            devices,
            verifiers,
            duration,
            timing: Timing::default(),
            k: 2,
            scenario,
            fault: Fault::None,
            relays_per_radio: 1,
            fault_at: duration / 3,
            gossip_every: Duration::from_secs(5),
            rate_per_ip: 2.0,
            out: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct LoginRow {
    pub t_ms: u128,
    pub device: usize,
    pub verifier: usize,
    pub ok: bool,
    pub prove_us: u64,
    pub total_us: u64,
    pub bytes: usize,
    pub transport: &'static str,
    pub relay: Option<usize>,
    pub air: AirStats,
    pub started_ms: u128,
    pub role: &'static str,
}

#[derive(Debug, Default)]
pub struct SimResult {
    pub observer: usize,
    pub start_ms: u128,
    pub observation_ms: u128,
    pub events: Vec<NodeEvent>,
    pub logins: Vec<LoginRow>,
    /// Network-wide status from the operator's check at the end.
    pub status: BTreeMap<String, usize>,
    pub coverage: (usize, usize),
    /// Time (ms) from the fault to its first detection, and to network-wide quarantine where it applies.
    pub detected_ms: Option<u128>,
    pub quarantined_ms: Option<u128>,
    pub fault_t_ms: u128,
    /// Logins the attacker got accepted (must stay 0 for fake / replay / revoked).
    pub attacker_accepted: usize,
    pub rate_limited: u64,
    pub genuine_ok: usize,
    pub genuine_failed: usize,
    pub verify_us_mean: f64,
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn device_ip(i: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 1, (i / 250) as u8, (i % 250 + 1) as u8))
}

fn free_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
}

struct World {
    issuer: Issuer,
    op: Operator,
    ids: Vec<VerifierIdentity>,
    addrs: Vec<SocketAddr>,
    creds: Vec<DeviceCredential>,
    escrow: Vec<EscrowEntry>,
    net: NetworkId,
}

fn side(w: &World, v: usize, epoch_secs: u64) -> DeviceSide {
    DeviceSide {
        issuer: w.issuer.public(),
        net: w.net,
        verifier: w.ids[v].record.clone(),
        operator: w.op.public(),
        epoch_secs,
    }
}

struct DeviceSchedule {
    cfg: SimConfig,
    world: Arc<World>,
    links: Vec<Vec<Mutex<Link<SimRadio>>>>,
    profiles: [simradio::Profile; 3],
    start: Instant,
    t0: u128,
    installed: AtomicBool,
    logins: Arc<Mutex<Vec<LoginRow>>>,
}

impl DeviceSchedule {
    fn run_device(&self, t: usize, lane: usize) {
        let Self {
            cfg,
            world: w,
            links,
            profiles,
            installed,
            logins,
            ..
        } = self;
        let (start, t0) = (self.start, self.t0);
        let cross = cfg.scenario == Scenario::CrossNet;
        let n = cfg.relays_per_radio;
        let (dev, ip, is_clone) = if t == cfg.devices {
            (usize::from(!cross), device_ip(cfg.devices + 1), true)
        } else {
            (t, device_ip(t), false)
        };
        let phase = Duration::from_millis((t as u64 * 7919) % (cfg.timing.period * 1000).max(1));
        let mut last_lora: Option<Instant> = None;
        let period = Duration::from_secs(cfg.timing.period);
        let first = if cross && is_clone {
            start + cfg.fault_at
        } else if cross {
            start
        } else {
            start + phase
        };
        thread::sleep(
            first
                .min(start + cfg.duration)
                .saturating_duration_since(Instant::now()),
        );
        for round in 1.. {
            let elapsed = start.elapsed();
            if elapsed >= cfg.duration {
                return;
            }
            let faulted = elapsed >= cfg.fault_at;
            let skip =
                (cfg.scenario == Scenario::Silent && dev == 2 && faulted) || (is_clone && !faulted);
            if !skip {
                let range = if cross {
                    lane..lane + 1
                } else {
                    0..cfg.verifiers
                };
                for v in range {
                    let s = side(w, v, cfg.timing.epoch_secs);
                    let relay_index = (dev / 4) % n;
                    let mut path = if cross { (dev + v) % 4 } else { 0 };
                    // Clone uses BLE to v1, genuine uses Wi-Fi.
                    if cross && is_clone {
                        path = 1;
                    }
                    let failed =
                        cfg.fault == Fault::RelayDown && v == 1 && path == 2 && relay_index == 0;
                    if failed && start.elapsed() >= cfg.fault_at {
                        // Use the device's surviving BLE transport to both verifiers.
                        // Wait a full period since the previous path to avoid a clone alarm.
                        if let Some(last) = last_lora {
                            thread::sleep(
                                (last + period)
                                    .min(start + cfg.duration)
                                    .saturating_duration_since(Instant::now()),
                            );
                        }
                        path = 1;
                    }
                    let relay = (path != 0).then_some(relay_index);
                    let mut guard = relay.map(|i| links[v][(path - 1) * n + i].lock().unwrap());
                    let elapsed = start.elapsed();
                    let affected = dev == 0 && elapsed >= cfg.fault_at;
                    if cross
                        && (elapsed >= cfg.duration || (affected && cfg.fault == Fault::Silent))
                    {
                        return;
                    }
                    if failed && path == 2 && elapsed >= cfg.fault_at {
                        continue;
                    }
                    if affected && cfg.fault == Fault::Revoked {
                        while !installed.load(Ordering::Acquire) {
                            if start.elapsed() >= cfg.duration {
                                return;
                            }
                            thread::sleep(Duration::from_millis(1));
                        }
                    }
                    let started = start.elapsed();
                    if cross && started >= cfg.duration {
                        return;
                    }
                    let started_ms = t0 + started.as_millis();
                    let (transport, r, air) = if let Some(link) = guard.as_mut() {
                        let result = device_login_over_link(link, &w.creds[dev], &s, unix_now());
                        if failed && path == 2 {
                            last_lora = Some(Instant::now());
                        }
                        (
                            profiles[path - 1].name,
                            result,
                            link.radio().take_air_stats(),
                        )
                    } else {
                        (
                            "wifi",
                            login_to(w.addrs[v], Some(ip), &w.creds[dev], &s, unix_now()),
                            AirStats::default(),
                        )
                    };
                    let role = if is_clone {
                        "clone"
                    } else if (cfg.scenario == Scenario::Revoked && dev == 0)
                        || (affected && cfg.fault == Fault::Revoked)
                    {
                        "revoked"
                    } else {
                        "genuine"
                    };
                    let (prove_us, total_us, bytes) = match &r {
                        Ok(o) => (o.prove_us, o.total_us, o.msg_len.iter().sum()),
                        Err(_) => (0, 0, 0),
                    };
                    let row = LoginRow {
                        t_ms: now_ms(),
                        device: dev,
                        verifier: v,
                        ok: r.is_ok(),
                        prove_us,
                        total_us,
                        bytes,
                        transport,
                        relay,
                        air,
                        started_ms,
                        role,
                    };
                    logins.lock().unwrap().push(row);
                }
            }
            let delay = crate::device::proof_delay(period, round, first.elapsed());
            thread::sleep(delay.min(cfg.duration.saturating_sub(start.elapsed())));
        }
    }
}

pub fn run(cfg: &SimConfig) -> std::io::Result<SimResult> {
    let cross = cfg.scenario == Scenario::CrossNet;
    assert!(
        !cross || cfg.verifiers >= 2,
        "cross-net requires at least two verifiers"
    );
    let n = cfg.relays_per_radio;
    if n == 0 || (cfg.fault != Fault::None && (!cross || cfg.devices == 0)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "need positive relay count and a populated cross-net for faults",
        ));
    }
    let net = NetworkId([0x4E; 16]);
    let issuer = Issuer::generate();
    let op = Operator::generate();
    let ids: Vec<VerifierIdentity> = (0..cfg.verifiers)
        .map(|i| VerifierIdentity::generate(&format!("v{}", i + 1), &op))
        .collect();
    let addrs: Vec<SocketAddr> = (0..cfg.verifiers).map(|_| free_addr()).collect();
    let mut creds = Vec::with_capacity(cfg.devices);
    let mut escrow = Vec::with_capacity(cfg.devices);
    for i in 0..cfg.devices {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let (c, e) = issuer
            .issue(DeviceId(id), DeviceType((i % 7) as u16), net, Period(1))
            .expect("issue");
        creds.push(c);
        escrow.push(e);
    }
    let w = Arc::new(World {
        issuer,
        op,
        ids,
        addrs,
        creds,
        escrow,
        net,
    });
    let epoch_secs = cfg.timing.epoch_secs;
    let epoch = epoch_of(unix_now(), epoch_secs);
    let target = |i: usize| {
        compute_pseudonym(
            &w.escrow[i].nym_secrets,
            &Context {
                net,
                period: Period(1),
                epoch,
            },
        )
        .expect("nym")
    };

    // Revocation lists: device 0 revoked in the Revoked scenario, nobody otherwise.
    let revoked: Vec<DeviceId> = if cfg.scenario == Scenario::Revoked {
        vec![w.escrow[0].device]
    } else {
        vec![]
    };
    let lists =
        precompute(&w.op, &w.escrow, &revoked, net, Period(1), epoch, 30, 1).expect("lists");

    let update = if cfg.fault == Fault::Revoked {
        precompute(
            &w.op,
            &w.escrow,
            &[w.escrow[0].device],
            net,
            Period(1),
            epoch,
            1,
            2,
        )
        .expect("revocation")
    } else {
        vec![]
    };
    let (tx, rx) = channel::<NodeEvent>();
    let records: Vec<_> = w.ids.iter().map(|x| x.record.clone()).collect();
    let mut handles: Vec<Option<VerifierHandle>> = (0..cfg.verifiers)
        .map(|i| {
            let mut vc = VerifierConfig::new(w.addrs[i]);
            vc.peers = w
                .addrs
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, a)| *a)
                .collect();
            vc.timing = cfg.timing;
            vc.k = cfg.k;
            vc.gossip_every = cfg.gossip_every;
            vc.rate_per_ip_per_s = cfg.rate_per_ip;
            vc.burst = (cfg.rate_per_ip * 3.0).max(3.0);
            let keys = VerifierKeys {
                identity: w.ids[i].clone(),
                issuer: w.issuer.public(),
                operator: w.op.public(),
                net,
                periods: vec![Period(1)],
                records: records.clone(),
                revocations: lists.clone(),
            };
            Some(run_verifier(vc, keys, Some(tx.clone())).expect("verifier"))
        })
        .collect();
    drop(tx);

    // Index zero is direct TCP. Each other path serializes complete OPEN..CLOSE sessions.
    let profiles = [simradio::ble(), simradio::lora(), simradio::ieee802154()];
    let relay_stop = Arc::new(AtomicBool::new(false));
    let failed_relay = Arc::new(AtomicBool::new(false));
    let mut workers = Vec::new();
    let mut links = Vec::<Vec<Mutex<Link<SimRadio>>>>::new();
    if cross {
        for (v, &addr) in w.addrs.iter().enumerate() {
            let mut radios = Vec::new();
            for (i, profile) in profiles.iter().copied().enumerate() {
                for relay in 0..n {
                    let id = (v * profiles.len() + i) * n + relay;
                    let source = IpAddr::V4(Ipv4Addr::new(
                        127,
                        3,
                        (id / 250) as u8,
                        (id % 250 + 1) as u8,
                    ));
                    let (device, radio) = simradio::pair(profile, 41 + id as u64);
                    let config = LinkConfig {
                        ack_timeout: profile.one_way_delay * 2 + Duration::from_millis(60),
                        max_retries: 6,
                    };
                    let flag = if v == 1 && profile.name == "lora" && relay == 0 {
                        failed_relay.clone()
                    } else {
                        relay_stop.clone()
                    };
                    workers.push(thread::spawn(move || {
                        run_relay_from(Link::new(radio, config), addr, flag, Some(source))
                    }));
                    radios.push(Mutex::new(Link::new(device, config)));
                }
            }
            links.push(radios);
        }
    }
    let start = Instant::now();
    let t0 = now_ms();
    let fault_t = t0 + cfg.fault_offset().as_millis();
    let stop = Arc::new(AtomicBool::new(false));
    let logins = Arc::new(Mutex::new(Vec::<LoginRow>::new()));
    let mut joins = Vec::new();

    // Poll through the final gossip round, including while device threads finish.
    let observing = Arc::new(AtomicBool::new(true));
    let monitored = match cfg.scenario {
        Scenario::CrossNet if matches!(cfg.fault, Fault::Revoked | Fault::Silent) => {
            Some(target(0))
        }
        Scenario::Revoked => Some(target(0)),
        Scenario::Silent => Some(target(2)),
        _ => None,
    };
    // Device zero uses Wi-Fi to v1 and BLE to v2. Observe cross-net
    // revocation and silence through the BLE destination.
    let observer = usize::from(cross && monitored.is_some());
    let monitor = monitored.map(|p| {
        let nodes: Vec<_> = handles
            .iter()
            .flatten()
            .map(|h| (h.name.clone(), h.shared.clone()))
            .collect();
        let observing = observing.clone();
        let k = cfg.k;
        thread::spawn(move || loop {
            if now_ms() >= fault_t {
                let witnesses: std::collections::HashSet<_> = nodes
                    .iter()
                    .filter(|(_, node)| {
                        matches!(
                            node.lock().unwrap().tracker.state(&p),
                            Some(crate::tracker::State::Quarantined { .. })
                        )
                    })
                    .map(|(name, _)| name)
                    .collect();
                if witnesses.len() >= k
                    && nodes[observer]
                        .1
                        .lock()
                        .unwrap()
                        .view
                        .status(epoch, k)
                        .get(&p)
                        == Some(&NetStatus::Quarantined)
                {
                    return Some(NodeEvent {
                        t_ms: now_ms(),
                        verifier: nodes[observer].0.clone(),
                        kind: "network_quarantined".into(),
                        pseudonym: hex8(&p),
                        detail: witnesses.len().to_string(),
                    });
                }
            }
            if !observing.load(Ordering::SeqCst) {
                return None;
            }
            thread::sleep(Duration::from_millis(20));
        })
    });

    let schedule = Arc::new(DeviceSchedule {
        cfg: cfg.clone(),
        world: w.clone(),
        links,
        profiles,
        start,
        t0,
        installed: AtomicBool::new(false),
        logins: logins.clone(),
    });
    let devices =
        cfg.devices + usize::from(cfg.scenario == Scenario::Clone || cfg.fault == Fault::Clone);
    for t in 0..devices {
        // Independent paths prevent LoRa queueing from delaying the other radio.
        let lanes = if cross && t != cfg.devices { 2 } else { 1 };
        for lane in 0..lanes {
            let schedule = schedule.clone();
            joins.push(thread::spawn(move || schedule.run_device(t, lane)));
        }
    }
    // Attackers.
    let attacker_ok = Arc::new(Mutex::new(0usize));
    if matches!(
        cfg.scenario,
        Scenario::Fake | Scenario::Replay | Scenario::Flood
    ) {
        let (w, stop, cfg, acc, logins) = (
            w.clone(),
            stop.clone(),
            cfg.clone(),
            attacker_ok.clone(),
            logins.clone(),
        );
        joins.push(thread::spawn(move || {
            while start.elapsed() < cfg.fault_at {
                thread::sleep(Duration::from_millis(100));
            }
            let ip = Some(IpAddr::V4(Ipv4Addr::new(127, 2, 0, 66)));
            let rogue = Issuer::generate();
            let (fake, _) = rogue
                .issue(DeviceId([0xEE; 16]), DeviceType(1), w.net, Period(1))
                .expect("issue");
            // A recorded genuine message_1/message_3 pair for the replay attack.
            let recorded = record_login(&w, cfg.timing.epoch_secs);
            while !stop.load(Ordering::SeqCst) && start.elapsed() < cfg.duration {
                for v in 0..cfg.verifiers {
                    let started_ms = now_ms();
                    let ok = match cfg.scenario {
                        Scenario::Fake => {
                            let mut s = side(&w, v, cfg.timing.epoch_secs);
                            s.issuer = rogue.public();
                            login_to(w.addrs[v], ip, &fake, &s, unix_now()).is_ok()
                        }
                        Scenario::Replay => replay(w.addrs[v], ip, &recorded),
                        _ => {
                            for _ in 0..50 {
                                if let Ok(s) = connect_from(w.addrs[v], ip) {
                                    let mut ch = Framed(s);
                                    let _ = ch.send(&[KIND_LOGIN]);
                                    let _ = ch
                                        .send(&crate::login::fresh_message_1().unwrap_or_default());
                                }
                            }
                            false
                        }
                    };
                    if ok {
                        *acc.lock().unwrap() += 1;
                    }
                    logins.lock().unwrap().push(LoginRow {
                        t_ms: now_ms(),
                        device: usize::MAX,
                        verifier: v,
                        ok,
                        prove_us: 0,
                        total_us: 0,
                        bytes: 0,
                        transport: "wifi",
                        relay: None,
                        air: AirStats::default(),
                        started_ms,
                        role: "attacker",
                    });
                }
                thread::sleep(Duration::from_secs(if cfg.scenario == Scenario::Flood {
                    1
                } else {
                    cfg.timing.period
                }));
            }
        }));
    }

    if cfg.fault_at < cfg.duration && matches!(cfg.fault, Fault::Revoked | Fault::RelayDown) {
        thread::sleep(cfg.fault_at.saturating_sub(start.elapsed()));
        if cfg.fault == Fault::RelayDown {
            failed_relay.store(true, Ordering::Relaxed);
        } else {
            for h in handles.iter().flatten() {
                let mut node = h.shared.lock().unwrap();
                for wire in &update {
                    node.store
                        .insert(&w.op.public(), wire)
                        .expect("signed revocation");
                }
            }
            schedule.installed.store(true, Ordering::Release);
        }
    }
    // Verifier failure.
    if cfg.scenario == Scenario::VerifierDown {
        while start.elapsed() < cfg.fault_at {
            thread::sleep(Duration::from_millis(100));
        }
        if let Some(h) = handles.last_mut().and_then(Option::take) {
            h.stop();
        }
    }

    while start.elapsed() < cfg.duration {
        thread::sleep(Duration::from_millis(200));
    }
    stop.store(true, Ordering::SeqCst);
    for j in joins {
        j.join().expect("device thread");
    }
    failed_relay.store(true, Ordering::Relaxed);
    relay_stop.store(true, Ordering::Relaxed);
    for worker in workers {
        if let Err(err) = worker.join().expect("relay thread") {
            eprintln!("relay stopped: {err}");
        }
    }
    // Let the last gossip round land, then the operator checks through the same observer.
    thread::sleep(cfg.gossip_every + Duration::from_millis(500));
    observing.store(false, Ordering::SeqCst);
    let observed = monitor.and_then(|j| j.join().expect("quarantine monitor"));
    let mut res = SimResult {
        observer: observer + 1,
        start_ms: t0,
        observation_ms: start.elapsed().as_millis(),
        fault_t_ms: fault_t,
        ..Default::default()
    };
    if let Ok(msgs) = fetch_status(w.addrs[observer]) {
        let mut view = View::default();
        for m in &msgs {
            let _ = view.apply(&records, m);
        }
        for (_, s) in view.status(epoch, cfg.k) {
            *res.status.entry(format!("{s:?}")).or_insert(0) += 1;
        }
        let since = unix_now().saturating_sub(cfg.timing.period * 2);
        res.coverage = (view.verifiers_heard(since).len(), cfg.verifiers);
        let _ = msgs
            .iter()
            .filter_map(|m| GossipMsg::decode(&m.body).ok())
            .count();
    }
    let mut verify_total = 0u64;
    let mut ok_total = 0u64;
    for h in handles.iter().flatten() {
        let st = h.shared.lock().unwrap().stats;
        res.rate_limited += st.rate_limited;
        verify_total += st.verify_us_total;
        ok_total += st.logins_ok;
    }
    res.verify_us_mean = if ok_total > 0 {
        verify_total as f64 / ok_total as f64
    } else {
        0.0
    };
    for h in handles.into_iter().flatten() {
        h.stop();
    }
    res.events = collect(rx);
    if let Some(event) = observed {
        res.quarantined_ms = Some(event.t_ms - fault_t);
        res.events.push(event);
        res.events.sort_by_key(|e| e.t_ms);
    }
    res.logins = std::mem::take(&mut *logins.lock().unwrap());
    res.attacker_accepted = *attacker_ok.lock().unwrap()
        + res
            .logins
            .iter()
            .filter(|r| r.role == "revoked" && r.ok)
            .count();
    let genuine: Vec<&LoginRow> = res.logins.iter().filter(|r| r.role == "genuine").collect();
    res.genuine_ok = genuine.iter().filter(|r| r.ok).count();
    res.genuine_failed = genuine.len() - res.genuine_ok;

    // Detection times for the scenario's target pseudonym.
    let first = |kind: &str, p: Option<&str>| {
        res.events
            .iter()
            .filter(|e| e.kind == kind && e.t_ms >= fault_t && p.is_none_or(|p| e.pseudonym == p))
            .map(|e| e.t_ms - fault_t)
            .min()
    };
    match cfg.scenario {
        Scenario::CrossNet => {
            res.detected_ms = match cfg.fault {
                Fault::Silent => first("alarm", Some(&hex8(&target(0)))),
                Fault::Revoked => first("quarantined", Some(&hex8(&target(0)))),
                Fault::Clone => first("clone", Some(&hex8(&target(0)))),
                _ => None,
            }
        }
        Scenario::Silent => res.detected_ms = first("alarm", Some(&hex8(&target(2)))),
        Scenario::Revoked => res.detected_ms = first("quarantined", Some(&hex8(&target(0)))),
        Scenario::Clone => res.detected_ms = first("clone", Some(&hex8(&target(1)))),
        Scenario::Fake | Scenario::Replay => res.detected_ms = first("login_failed", None),
        _ => {}
    }
    if let Some(dir) = &cfg.out {
        write_out(dir, cfg, &res)?;
    }
    Ok(res)
}

fn collect(rx: Receiver<NodeEvent>) -> Vec<NodeEvent> {
    rx.try_iter().collect()
}

/// message_1 and message_3 of one genuine login of device 0 with verifier 0.
fn record_login(w: &World, epoch_secs: u64) -> (Vec<u8>, Vec<u8>) {
    struct Tap<C: Channel> {
        inner: C,
        sent: Vec<Vec<u8>>,
    }
    impl<C: Channel> Channel for Tap<C> {
        fn send(&mut self, m: &[u8]) -> std::io::Result<()> {
            self.sent.push(m.to_vec());
            self.inner.send(m)
        }
        fn recv(&mut self) -> std::io::Result<Vec<u8>> {
            self.inner.recv()
        }
    }
    let ip = Some(IpAddr::V4(Ipv4Addr::new(127, 2, 0, 67)));
    let mut tap = Tap {
        inner: Framed(connect_from(w.addrs[0], ip).expect("connect")),
        sent: vec![],
    };
    let _ = tap.send(&[KIND_LOGIN]);
    let _ = crate::login::device_login(&mut tap, &w.creds[0], &side(w, 0, epoch_secs), unix_now());
    (
        tap.sent.get(1).cloned().unwrap_or_default(),
        tap.sent.get(2).cloned().unwrap_or_default(),
    )
}

fn replay(addr: SocketAddr, ip: Option<IpAddr>, rec: &(Vec<u8>, Vec<u8>)) -> bool {
    let Ok(s) = connect_from(addr, ip) else {
        return false;
    };
    let mut ch = Framed(s);
    if ch.send(&[KIND_LOGIN]).is_err()
        || ch.send(&rec.0).is_err()
        || ch.recv().is_err()
        || ch.send(&rec.1).is_err()
    {
        return false;
    }
    ch.recv().is_ok() && crate::login::receive_admission(&mut ch).is_ok()
}

fn write_out(dir: &PathBuf, cfg: &SimConfig, r: &SimResult) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut f = std::fs::File::create(dir.join("events.csv"))?;
    writeln!(f, "t_ms,verifier,kind,pseudonym,detail")?;
    for e in &r.events {
        writeln!(
            f,
            "{},{},{},{},\"{}\"",
            e.t_ms,
            e.verifier,
            e.kind,
            e.pseudonym,
            e.detail.replace('"', "'")
        )?;
    }
    let mut f = std::fs::File::create(dir.join("logins.csv"))?;
    writeln!(
        f,
        "t_ms,device,verifier,role,ok,prove_us,total_us,bytes,started_ms,air_bytes,resends,relay,transport"
    )?;
    for l in &r.logins {
        let dev = if l.device == usize::MAX {
            "-1".to_string()
        } else {
            l.device.to_string()
        };
        writeln!(
            f,
            "{},{},{},{},{},{},{},{},{},{},{},{},{}",
            l.t_ms,
            dev,
            l.verifier,
            l.role,
            u8::from(l.ok),
            l.prove_us,
            l.total_us,
            l.bytes,
            l.started_ms,
            l.air.bytes,
            l.air.resends,
            l.relay.map(|i| i.to_string()).unwrap_or_default(),
            l.transport
        )?;
    }
    let mut f = std::fs::File::create(dir.join("summary.txt"))?;
    writeln!(f, "scenario={:?}\ndevices={}\nverifiers={}\nduration_s={}\nperiod_s={}\nwindow_s={}\nk={}\nfault_at_s={}",
        cfg.scenario, cfg.devices, cfg.verifiers, cfg.duration.as_secs(), cfg.timing.period, cfg.timing.window, cfg.k, cfg.fault_offset().as_secs())?;
    writeln!(f, "status={:?}\ncoverage={}/{}\ndetected_ms={:?}\nnetwork_quarantined_ms={:?}\nattacker_accepted={}\nrate_limited={}\ngenuine_ok={}\ngenuine_failed={}\nverify_us_mean={:.0}",
        r.status, r.coverage.0, r.coverage.1, r.detected_ms, r.quarantined_ms, r.attacker_accepted, r.rate_limited, r.genuine_ok, r.genuine_failed, r.verify_us_mean)?;
    if cfg.scenario == Scenario::CrossNet {
        writeln!(
            f,
            "observer=v{}\nstart_ms={}\nfault={:?}\nfault_t_ms={}\nrelays_per_radio={}\nobservation_ms={}",
            r.observer, r.start_ms, cfg.fault, r.fault_t_ms, cfg.relays_per_radio, r.observation_ms
        )?;
        for (path, name) in [
            "wifi",
            simradio::ble().name,
            simradio::lora().name,
            simradio::ieee802154().name,
        ]
        .into_iter()
        .enumerate()
        {
            let assigned = (0..cfg.devices)
                .filter(|d| d % 4 == path || (d + 1) % 4 == path)
                .count();
            let mut covered = std::collections::BTreeSet::new();
            let mut air = AirStats::default();
            let mut attempts = 0;
            let mut times = Vec::new();
            for row in r.logins.iter().filter(|row| row.transport == name) {
                attempts += 1;
                air.bytes += row.air.bytes;
                air.resends += row.air.resends;
                if row.ok
                    && row.role == "genuine"
                    && (cfg.fault == Fault::None || row.started_ms >= r.fault_t_ms)
                {
                    covered.insert(row.device);
                }
                if row.ok {
                    times.push(row.total_us);
                }
            }
            times.sort_unstable();
            let n = times.len();
            let median = if n == 0 {
                "N/A".to_string()
            } else {
                ((times[(n - 1) / 2] as f64 + times[n / 2] as f64) / 2.0).to_string()
            };
            let rate = if attempts == 0 {
                "N/A".to_string()
            } else {
                format!("{:.4}", n as f64 / attempts as f64)
            };
            let p95 = if n == 0 {
                "N/A".to_string()
            } else {
                times[(95 * n).div_ceil(100) - 1].to_string()
            };
            let bytes = if attempts == 0 || path == 0 {
                "N/A".to_string()
            } else {
                format!("{:.2}", air.bytes as f64 / attempts as f64)
            };
            writeln!(f, "transport={name} median_login_us={median} success_rate={rate} successes={n} attempts={attempts} p95_login_us={p95} air_bytes_per_login={bytes} resends={} coverage={}/{assigned}",air.resends,covered.len())?;
        }
    }
    Ok(())
}
