use std::time::Duration;
use zk_mesh::sim::{run, Scenario, SimConfig};

fn cfg(s: Scenario, secs: u64) -> SimConfig {
    let mut c = SimConfig::new(8, 3, Duration::from_secs(secs), s);
    c.timing.period = 3;
    c.timing.window = 6;
    c.gossip_every = Duration::from_millis(500);
    c.rate_per_ip = 20.0;
    c.fault_at = Duration::from_secs(secs / 3);
    c
}

#[test]
fn baseline_all_trusted_full_coverage() {
    let r = run(&cfg(Scenario::Baseline, 12)).unwrap();
    assert_eq!(r.status.get("Trusted"), Some(&8), "{r:?}");
    assert_eq!(r.coverage, (3, 3));
    assert_eq!(r.genuine_failed, 0);
}

#[test]
#[ignore]
fn fake_device_never_admitted() {
    let r = run(&cfg(Scenario::Fake, 15)).unwrap();
    assert_eq!(r.attacker_accepted, 0);
    assert!(r.detected_ms.is_some());
    assert_eq!(r.status.get("Trusted"), Some(&8));
}

#[test]
#[ignore]
fn replay_rejected() {
    let r = run(&cfg(Scenario::Replay, 15)).unwrap();
    assert_eq!(r.attacker_accepted, 0);
}

#[test]
#[ignore]
fn revoked_device_quarantined_never_trusted() {
    let r = run(&cfg(Scenario::Revoked, 15)).unwrap();
    check_network(&r, 2);
    assert!(r
        .logins
        .iter()
        .filter(|l| l.role == "revoked")
        .all(|l| !l.ok));
    assert!(r.detected_ms.is_some(), "{r:?}");
    assert_eq!(r.status.get("Trusted"), Some(&7));
}

#[test]
#[ignore]
fn clone_alarm_raised() {
    let r = run(&cfg(Scenario::Clone, 18)).unwrap();
    assert!(r.detected_ms.is_some(), "{r:?}");
}

#[test]
#[ignore]
fn silent_device_quarantined_within_bound() {
    let c = cfg(Scenario::Silent, 30);
    let r = run(&c).unwrap();
    let bound =
        (c.timing.period + c.timing.window) * 1000 + 2 * c.gossip_every.as_millis() as u64 + 2000;
    check_network(&r, c.k);
    let q = r.quarantined_ms.expect("network-wide quarantine") as u64;
    assert!(q <= bound, "quarantined after {q} ms, bound {bound} ms");
}

#[test]
#[ignore]
fn verifier_down_degraded_coverage_no_lockout() {
    let r = run(&cfg(Scenario::VerifierDown, 18)).unwrap();
    assert_eq!(r.coverage, (2, 3));
    assert_eq!(r.status.get("Trusted"), Some(&8));
}

#[test]
#[ignore]
fn flood_contained() {
    let mut c = cfg(Scenario::Flood, 15);
    c.rate_per_ip = 2.0;
    let r = run(&c).unwrap();
    assert!(r.rate_limited > 0);
    assert_eq!(r.status.get("Trusted"), Some(&8), "{r:?}");
}

#[test]
#[ignore]
fn cross_net_all_trusted_without_clone_alarms() {
    let mut c = cfg("cross-net".parse().unwrap(), 2);
    c.devices = 4;
    c.verifiers = 2;
    c.k = 2;
    c.timing.period = 30;
    c.timing.epoch_secs = u64::MAX;
    let dir = std::env::temp_dir().join(format!("zkmesh-cross-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    c.out = Some(dir.clone());
    let r = run(&c).unwrap();
    let csv = std::fs::read_to_string(dir.join("logins.csv")).unwrap();
    let summary = std::fs::read_to_string(dir.join("summary.txt")).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    assert!(csv.lines().next().unwrap().ends_with(",transport"));
    assert_eq!(csv.lines().count(), 1 + c.devices * 2);
    assert_eq!(r.status.get("Trusted"), Some(&c.devices), "{r:?}");
    assert!(!r.events.iter().any(|e| e.kind == "clone"));
    let paths = ["wifi", "ble", "lora", "ieee802154"];
    for path in paths {
        let times: Vec<_> = r
            .logins
            .iter()
            .filter(|l| l.transport == path && l.ok)
            .map(|l| l.total_us)
            .collect();
        assert_eq!(times.len(), 2);
        let median = (times[0] + times[1]) as f64 / 2.0;
        assert!(summary.contains(&format!(
            "transport={path} median_login_us={median} success_rate=1.0000"
        )));
    }
    for d in 0..c.devices {
        for v in 0..2 {
            assert!(r.logins.iter().any(|l| l.device == d
                && l.verifier == v
                && l.ok
                && l.transport == paths[(d + v) % 4]));
        }
    }
}

#[test]
fn output_error_reaches_caller() {
    let mut c = SimConfig::new(0, 1, Duration::ZERO, Scenario::Baseline);
    c.gossip_every = Duration::from_millis(50);
    c.out = Some("Cargo.toml".into());
    assert!(run(&c).is_err());
}

#[test]
fn revoked_logins_observe_refusal() {
    let mut c = cfg(Scenario::Revoked, 1);
    c.devices = 1;
    let r = run(&c).unwrap();
    assert_eq!(r.logins.len(), 3);
    assert!(r.logins.iter().all(|l| !l.ok));
    assert_eq!(r.attacker_accepted, 0);
}

fn check_network(r: &zk_mesh::sim::SimResult, k: usize) {
    let at = r.fault_t_ms + r.quarantined_ms.unwrap();
    let poll = r
        .events
        .iter()
        .find(|e| e.kind == "network_quarantined")
        .expect("observed view");
    assert_eq!(poll.t_ms, at);
    let witnesses: std::collections::HashSet<_> = r
        .events
        .iter()
        .filter(|e| e.kind == "quarantined" && e.pseudonym == poll.pseudonym && e.t_ms <= at)
        .map(|e| &e.verifier)
        .collect();
    assert!(witnesses.len() >= k);
    assert_eq!(r.status.get("Quarantined"), Some(&1));
}

#[test]
fn network_quarantine_waits_for_gossip() {
    let mut c = cfg(Scenario::Revoked, 2);
    c.devices = 1;
    c.gossip_every = Duration::from_millis(800);
    let r = run(&c).unwrap();
    assert!(r.quarantined_ms.unwrap() >= 600);
    check_network(&r, c.k);
}

fn cross(fault: zk_mesh::sim::Fault, duration: u64) -> SimConfig {
    let mut c = cfg(Scenario::CrossNet, duration);
    c.devices = 1;
    c.verifiers = 2;
    c.timing.epoch_secs = u64::MAX;
    c.timing.window = 3;
    c.fault_at = Duration::from_secs(2);
    c.fault = fault;
    c
}

#[test]
#[ignore]
fn cross_revoked_ble_observer() {
    let c = cross(zk_mesh::sim::Fault::Revoked, 7);
    let r = run(&c).unwrap();
    check_network(&r, c.k);
    assert!(r.detected_ms.unwrap() <= r.quarantined_ms.unwrap());
    assert_eq!(r.attacker_accepted, 0);
    assert_eq!(r.genuine_ok, 2);
    assert!(r
        .events
        .iter()
        .any(|e| e.kind == "network_quarantined" && e.verifier == "v2"));
}

#[test]
#[ignore]
fn cross_silent_both_paths() {
    let c = cross(zk_mesh::sim::Fault::Silent, 10);
    let r = run(&c).unwrap();
    check_network(&r, c.k);
    assert!(r.detected_ms.unwrap() < r.quarantined_ms.unwrap());
    assert_eq!(r.logins.len(), 2);
    assert!(r.logins.iter().all(|l| l.started_ms < r.fault_t_ms));
}

#[test]
#[ignore]
fn cross_clone_two_paths_same_verifier() {
    let r = run(&cross(zk_mesh::sim::Fault::Clone, 7)).unwrap();
    assert!(r.detected_ms.is_some());
    for (role, transport) in [("genuine", "wifi"), ("clone", "ble")] {
        assert!(r
            .logins
            .iter()
            .any(|l| l.verifier == 0 && l.role == role && l.transport == transport && l.ok));
    }
}

#[test]
#[ignore]
fn cross_relay_down_ble_failover() {
    let mut c = cross(zk_mesh::sim::Fault::RelayDown, 24);
    c.devices = 2;
    c.timing.period = 10;
    c.timing.window = 14;
    c.fault_at = Duration::from_secs(9);
    let r = run(&c).unwrap();
    assert_eq!(r.status.get("Trusted"), Some(&2));
    assert!(!r.events.iter().any(|e| e.kind == "clone"));
    assert!(r
        .logins
        .iter()
        .any(|l| l.device == 1 && l.transport == "lora" && l.ok && l.air.bytes > l.bytes as u64));
    for v in 0..2 {
        assert!(r.logins.iter().any(|l| l.started_ms >= r.fault_t_ms
            && l.device == 1
            && l.verifier == v
            && l.transport == "ble"
            && l.ok));
    }
}

#[test]
#[ignore]
fn cross_queued_lora_logins_respect_deadline() {
    let mut c = cross(zk_mesh::sim::Fault::None, 2);
    c.devices = 12;
    c.relays_per_radio = 2;
    c.timing.period = 30;
    let r = run(&c).unwrap();
    // Three devices contend for two LoRa relays at each verifier.
    // Only the first session on each relay can start within two seconds.
    for v in 0..2 {
        let rows: Vec<_> = r
            .logins
            .iter()
            .filter(|l| l.transport == "lora" && l.verifier == v)
            .collect();
        assert_eq!(rows.len(), 2);
        assert_ne!(rows[0].relay, rows[1].relay);
        assert!(rows.iter().all(|l| l.relay == Some((l.device / 4) % 2)));
    }
    assert!(r.observation_ms > c.duration.as_millis());
    assert!(r
        .logins
        .iter()
        .all(|l| l.started_ms < r.start_ms + c.duration.as_millis()));
}
