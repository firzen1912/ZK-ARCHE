use lora_link::{Link, LinkConfig, Radio};
use std::{
    io,
    net::{SocketAddr, TcpListener},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
use zk_ead3::flow::{Channel, Framed};
use zk_mesh::{
    credential::{DeviceCredential, DeviceId, DeviceType, Issuer, NetworkId, Period},
    device::connect_from,
    login::DeviceSide,
    nym::Pseudonym,
    relay::{device_login_over_link, run_relay},
    simradio::{self, ble, ieee802154, lora, Profile, SimRadio},
    tracker::{State, Timing},
    verifier::{
        fetch_status, run_verifier, unix_now, VerifierConfig, VerifierHandle, VerifierKeys,
        KIND_LOGIN,
    },
    verifier_id::{Operator, VerifierIdentity},
    view::{NetStatus, View},
};

struct Net {
    cred: DeviceCredential,
    sides: Vec<DeviceSide>,
    nodes: Vec<VerifierHandle>,
}
impl Drop for Net {
    fn drop(&mut self) {
        for node in self.nodes.drain(..) {
            node.stop()
        }
    }
}

fn network(n: usize, timing: Timing, gossip: Duration, revoked: bool) -> Net {
    let issuer = Issuer::generate();
    let op = Operator::generate();
    let net = NetworkId([7; 16]);
    let (cred, escrow) = issuer
        .issue(DeviceId([1; 16]), DeviceType(1), net, Period(1))
        .unwrap();
    let revocations = if revoked {
        zk_mesh::revocation::precompute(
            &op,
            &[escrow],
            &[DeviceId([1; 16])],
            net,
            Period(1),
            0,
            1,
            1,
        )
        .unwrap()
    } else {
        vec![]
    };
    let ids: Vec<_> = (0..n)
        .map(|i| VerifierIdentity::generate(&format!("v{i}"), &op))
        .collect();
    let sides = ids
        .iter()
        .map(|id| DeviceSide {
            issuer: issuer.public(),
            net,
            verifier: id.record.clone(),
            operator: op.public(),
            epoch_secs: timing.epoch_secs,
        })
        .collect();
    let listeners: Vec<_> = (0..n)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: Vec<_> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut nodes = vec![];
    for (id, listener) in ids.iter().zip(listeners) {
        let addr = listener.local_addr().unwrap();
        let mut cfg = VerifierConfig::new(addr);
        cfg.peers = addrs.iter().copied().filter(|a| *a != addr).collect();
        cfg.timing = timing;
        cfg.gossip_every = gossip;
        let keys = VerifierKeys {
            identity: id.clone(),
            issuer: issuer.public(),
            operator: op.public(),
            net,
            periods: vec![Period(1)],
            records: ids.iter().map(|id| id.record.clone()).collect(),
            revocations: revocations.clone(),
        };
        drop(listener);
        nodes.push(run_verifier(cfg, keys, None).unwrap());
    }
    Net { cred, sides, nodes }
}

// Keep all test sessions in epoch zero, even across UTC midnight.
const TIMING: Timing = Timing {
    period: 20,
    window: 30,
    epoch_secs: u64::MAX,
};
const GOSSIP: Duration = Duration::from_millis(200);

struct RelayRadio {
    radio: SimRadio,
    dropping: Arc<AtomicBool>,
}
impl Radio for RelayRadio {
    fn max_frame(&self) -> usize {
        self.radio.max_frame()
    }
    fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        if self.dropping.load(Ordering::Relaxed) {
            Ok(())
        } else {
            self.radio.send(frame)
        }
    }
    fn recv(&mut self, timeout: Duration) -> io::Result<Option<Vec<u8>>> {
        let frame = self.radio.recv(timeout)?;
        Ok(frame.filter(|_| !self.dropping.load(Ordering::Relaxed)))
    }
}

fn with_relay<T>(
    profile: Profile,
    addr: SocketAddr,
    test: impl FnOnce(&mut Link<SimRadio>, &AtomicBool) -> T,
) -> T {
    let (device, radio) = simradio::pair(profile, 42);
    let cfg = LinkConfig {
        ack_timeout: profile.one_way_delay * 2 + Duration::from_millis(60),
        max_retries: 6,
    };
    let dropping = Arc::new(AtomicBool::new(false));
    let relay = Link::new(
        RelayRadio {
            radio,
            dropping: dropping.clone(),
        },
        cfg,
    );
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let worker = thread::spawn(move || run_relay(relay, addr, flag));
    let mut link = Link::new(device, cfg);
    let result = test(&mut link, &dropping);
    stop.store(true, Ordering::Relaxed);
    worker.join().unwrap().unwrap();
    result
}

fn login(net: &Net, i: usize, profile: Profile) -> Pseudonym {
    let node = &net.nodes[i];
    let p = with_relay(profile, node.addr, |link, _| {
        device_login_over_link(link, &net.cred, &net.sides[i], unix_now())
            .unwrap()
            .pseudonym
    });
    assert_eq!(
        node.shared.lock().unwrap().tracker.state(&p),
        Some(State::Trusted),
        "{}",
        profile.name
    );
    p
}

#[test]
fn all_profiles_reach_live_verifier() {
    let net = network(1, TIMING, GOSSIP, false);
    for profile in [ble(), lora(), ieee802154()] {
        login(&net, 0, profile);
    }
    assert_eq!(net.nodes[0].shared.lock().unwrap().stats.logins_ok, 3);
}

fn until(deadline: Instant, mut check: impl FnMut() -> bool) {
    while Instant::now() < deadline {
        if check() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("state did not converge in time");
}

#[test]
fn same_device_is_trusted_from_either_verifier() {
    let net = network(2, TIMING, GOSSIP, false);
    let p = login(&net, 0, ble());
    assert_eq!(login(&net, 1, lora()), p);
    let records: Vec<_> = net.sides.iter().map(|s| s.verifier.clone()).collect();
    until(Instant::now() + Duration::from_secs(3), || {
        net.nodes.iter().all(|node| {
            let mut view = View::default();
            for signed in fetch_status(node.addr).unwrap() {
                view.apply(&records, &signed).unwrap();
            }
            view.status(0, 2).get(&p) == Some(&NetStatus::Trusted)
        })
    });
}

#[test]
fn relay_corrupting_message_3_admits_nobody() {
    let net = network(1, TIMING, GOSSIP, false);
    let addr = net.nodes[0].addr;
    // Interpose on the relay's TCP leg, after radio reassembly.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = listener.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let mut radio = Framed(listener.accept().unwrap().0);
        let mut verifier = Framed(connect_from(addr, None).unwrap());
        assert_eq!(radio.recv().unwrap(), [KIND_LOGIN]);
        verifier.send(&[KIND_LOGIN]).unwrap();
        verifier.send(&radio.recv().unwrap()).unwrap();
        radio.send(&verifier.recv().unwrap()).unwrap();
        let mut m3 = radio.recv().unwrap();
        *m3.last_mut().unwrap() ^= 1;
        verifier.send(&m3).unwrap();
        assert!(verifier.recv().is_err());
    });
    with_relay(ble(), proxy, |link, _| {
        assert!(device_login_over_link(link, &net.cred, &net.sides[0], unix_now()).is_err())
    });
    worker.join().unwrap();
    let shared = net.nodes[0].shared.lock().unwrap();
    assert_eq!(shared.stats.logins_failed, 1);
    assert_eq!(shared.tracker.entries().count(), 0);
    assert!(shared.view.status(0, 1).is_empty());
}

#[test]
fn silent_relay_leads_to_suspicion_then_quarantine() {
    // Both tracker transitions use strict > on whole seconds, plus a 250 ms tick.
    let timing = Timing {
        period: 1,
        window: 1,
        ..TIMING
    };
    let gossip = Duration::from_secs(3);
    let net = network(1, timing, gossip, false);
    let node = &net.nodes[0];
    with_relay(ble(), node.addr, |link, dropping| {
        let mut login = || device_login_over_link(link, &net.cred, &net.sides[0], unix_now());
        let p = login().unwrap().pseudonym;
        let state = || node.shared.lock().unwrap().tracker.state(&p).unwrap();
        assert_eq!(state(), State::Trusted);
        let deadline = Instant::now() + Duration::from_secs(timing.period + timing.window) + gossip;
        dropping.store(true, Ordering::Relaxed);
        assert!(login().is_err());
        until(deadline, || matches!(state(), State::Suspect { .. }));
        until(deadline, || matches!(state(), State::Quarantined { .. }));
        assert_eq!(node.shared.lock().unwrap().stats.logins_ok, 1);
    });
}

#[test]
fn relay_reports_revoked_login_as_refused() {
    let net = network(1, TIMING, GOSSIP, true);
    with_relay(ble(), net.nodes[0].addr, |link, _| {
        assert!(matches!(
            device_login_over_link(link, &net.cred, &net.sides[0], unix_now()),
            Err(zk_mesh::MeshError::Refused)
        ));
    });
}
