use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::thread;
use std::time::Duration;
use zk_ead3::flow::{Channel, Framed};
use zk_mesh::credential::{DeviceId, DeviceType, Issuer, NetworkId, Period};
use zk_mesh::device::{connect_from, login_to};
use zk_mesh::login::DeviceSide;
use zk_mesh::presentation::epoch_of;
use zk_mesh::tracker::Timing;
use zk_mesh::verifier::{
    fetch_status, run_verifier, unix_now, VerifierConfig, VerifierHandle, VerifierKeys,
    KIND_GOSSIP, KIND_LOGIN,
};
use zk_mesh::verifier_id::{Operator, VerifierIdentity};
use zk_mesh::view::{NetStatus, View};

const NET: NetworkId = NetworkId([7; 16]);

fn free_port() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

struct Net {
    issuer: Issuer,
    op: Operator,
    ids: Vec<VerifierIdentity>,
    handles: Vec<VerifierHandle>,
}

fn start(n: usize, rate: f64) -> Net {
    configured(n, rate, |_| {})
}
fn configured(n: usize, rate: f64, configure: impl Fn(&mut VerifierConfig)) -> Net {
    let issuer = Issuer::generate();
    let op = Operator::generate();
    let ids: Vec<VerifierIdentity> = (0..n)
        .map(|i| VerifierIdentity::generate(&format!("v{}", i + 1), &op))
        .collect();
    let addrs: Vec<SocketAddr> = (0..n).map(|_| free_port()).collect();
    let records: Vec<_> = ids.iter().map(|x| x.record.clone()).collect();
    let handles = (0..n)
        .map(|i| {
            let mut cfg = VerifierConfig::new(addrs[i]);
            cfg.peers = addrs
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, a)| *a)
                .collect();
            cfg.timing = Timing {
                period: 5,
                window: 10,
                epoch_secs: 86_400,
            };
            cfg.gossip_every = Duration::from_millis(300);
            cfg.rate_per_ip_per_s = rate;
            cfg.burst = rate * 3.0;
            configure(&mut cfg);
            let keys = VerifierKeys {
                identity: ids[i].clone(),
                issuer: issuer.public(),
                operator: op.public(),
                net: NET,
                periods: vec![Period(1)],
                records: records.clone(),
                revocations: vec![],
            };
            run_verifier(cfg, keys, None).unwrap()
        })
        .collect();
    Net {
        issuer,
        op,
        ids,
        handles,
    }
}

fn side(net: &Net, i: usize) -> DeviceSide {
    DeviceSide {
        issuer: net.issuer.public(),
        net: NET,
        verifier: net.ids[i].record.clone(),
        operator: net.op.public(),
        epoch_secs: 86_400,
    }
}

fn ip(n: u8) -> Option<IpAddr> {
    Some(IpAddr::V4(Ipv4Addr::new(127, 0, 1, n)))
}

#[test]
fn devices_seen_by_two_verifiers_are_trusted_and_status_checks_out() {
    let net = start(3, 50.0);
    let creds: Vec<_> = (0..5u8)
        .map(|i| {
            net.issuer
                .issue(DeviceId([i; 16]), DeviceType(1), NET, Period(1))
                .unwrap()
                .0
        })
        .collect();
    for (d, c) in creds.iter().enumerate() {
        for v in 0..3 {
            login_to(
                net.handles[v].addr,
                ip(10 + d as u8),
                c,
                &side(&net, v),
                unix_now(),
            )
            .unwrap();
        }
    }
    thread::sleep(Duration::from_millis(1200));
    // The operator asks ONE verifier and checks every signature itself.
    let msgs = fetch_status(net.handles[0].addr).unwrap();
    let records: Vec<_> = net.ids.iter().map(|x| x.record.clone()).collect();
    let mut view = View::default();
    for m in &msgs {
        view.apply(&records, m).unwrap();
    }
    let st = view.status(epoch_of(unix_now(), 86_400), 2);
    assert_eq!(st.len(), 5);
    assert!(st.values().all(|s| *s == NetStatus::Trusted));
    for h in net.handles {
        h.stop();
    }
}

#[test]
fn flood_from_one_ip_is_rate_limited_others_still_served() {
    let net = start(1, 2.0);
    let addr = net.handles[0].addr;
    let flood = thread::spawn(move || {
        for _ in 0..200 {
            if let Ok(s) = connect_from(addr, ip(66)) {
                let mut ch = Framed(s);
                let _ = ch.send(&[KIND_LOGIN]);
                let _ = ch.send(&zk_mesh::login::fresh_message_1().unwrap());
            }
        }
    });
    let (cred, _) = net
        .issuer
        .issue(DeviceId([1; 16]), DeviceType(1), NET, Period(1))
        .unwrap();
    thread::sleep(Duration::from_millis(100));
    let ok = login_to(addr, ip(20), &cred, &side(&net, 0), unix_now());
    flood.join().unwrap();
    assert!(
        ok.is_ok(),
        "a legitimate device keeps getting service: {ok:?}"
    );
    let st = net.handles[0].shared.lock().unwrap().stats;
    assert!(
        st.rate_limited >= 150,
        "flood connections refused before any crypto: {st:?}"
    );
    for h in net.handles {
        h.stop();
    }
}

#[test]
fn bad_gossip_frames_are_dropped_and_server_keeps_serving() {
    let net = start(1, 50.0);
    let addr = net.handles[0].addr;
    let mut ch = Framed(connect_from(addr, None).unwrap());
    ch.send(&[KIND_GOSSIP]).unwrap();
    ch.send(&vec![0xEE; 4000]).unwrap();
    ch.send(&[]).unwrap();
    drop(ch);
    thread::sleep(Duration::from_millis(200));
    assert_eq!(net.handles[0].shared.lock().unwrap().stats.gossip_bad, 1);
    let (cred, _) = net
        .issuer
        .issue(DeviceId([2; 16]), DeviceType(1), NET, Period(1))
        .unwrap();
    assert!(login_to(addr, ip(30), &cred, &side(&net, 0), unix_now()).is_ok());
    for h in net.handles {
        h.stop();
    }
}

#[test]
fn fake_device_rejected_by_live_verifier() {
    let net = start(1, 50.0);
    let other = Issuer::generate();
    let (cred, _) = other
        .issue(DeviceId([3; 16]), DeviceType(1), NET, Period(1))
        .unwrap();
    let mut s = side(&net, 0);
    s.issuer = other.public();
    let _ = login_to(net.handles[0].addr, ip(40), &cred, &s, unix_now());
    thread::sleep(Duration::from_millis(100));
    let sh = net.handles[0].shared.lock().unwrap();
    assert_eq!(sh.stats.logins_ok, 0);
    assert_eq!(sh.stats.logins_failed, 1);
    drop(sh);
    for h in net.handles {
        h.stop();
    }
}

#[test]
fn running_verifier_reloads_revocations() {
    let path = std::env::current_dir()
        .unwrap()
        .join(format!("revocations-{}.json", std::process::id()));
    let net = configured(1, 20., |cfg| cfg.revocation_file = Some(path.clone()));
    let (cred, e) = net
        .issuer
        .issue(DeviceId([4; 16]), DeviceType(2), NET, Period(1))
        .unwrap();
    let h = &net.handles[0];
    let login = || login_to(h.addr, None, &cred, &side(&net, 0), unix_now());
    login().unwrap();
    let epoch = epoch_of(unix_now(), 86400);
    let lists = zk_mesh::revocation::precompute(
        &net.op,
        &[e],
        &[DeviceId([4; 16])],
        NET,
        Period(1),
        epoch,
        2,
        2,
    )
    .unwrap();
    std::fs::write(&path, serde_json::to_vec(&lists).unwrap()).unwrap();
    for _ in 0..50 {
        if h.shared.lock().unwrap().store.sequence(epoch) == Some(2) {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    std::fs::remove_file(path).unwrap();
    let result = login();
    assert_eq!(h.shared.lock().unwrap().store.sequence(epoch), Some(2));
    assert!(result.unwrap_err().to_string().contains("refused"));
    net.handles.into_iter().next().unwrap().stop();
}

#[test]
fn grace_login_uses_verified_epoch() {
    // Put the first boundary at test startup, independent of wall-clock phase.
    let boundary = unix_now();
    let net = configured(1, 20., |cfg| cfg.timing.epoch_secs = boundary);
    let (cred, _) = net
        .issuer
        .issue(DeviceId([4; 16]), DeviceType(2), NET, Period(1))
        .unwrap();
    let mut ds = side(&net, 0);
    ds.epoch_secs = boundary;
    let h = &net.handles[0];
    let now = unix_now();
    let epoch = 0;
    let p = login_to(h.addr, None, &cred, &ds, boundary - 1)
        .unwrap()
        .pseudonym;
    let mut sh = h.shared.lock().unwrap();
    assert_eq!(sh.view.status(epoch, 1).get(&p), Some(&NetStatus::Trusted));
    assert_eq!(
        sh.tracker.context(&p),
        Some(zk_mesh::nym::Context {
            net: NET,
            period: Period(1),
            epoch
        })
    );
    assert!(sh.tracker.tick(now + 10).is_empty());
    assert!(sh.tracker.tick(boundary + 61).is_empty());
    assert_eq!(sh.tracker.state(&p), None);
    drop(sh);
    net.handles.into_iter().next().unwrap().stop();
}
