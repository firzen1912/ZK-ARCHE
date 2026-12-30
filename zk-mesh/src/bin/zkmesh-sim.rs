//! zkmesh-sim --devices N --verifiers V --duration S [--period P --window W --k K --fault-at S]
//!            [--rate R --gossip-ms G] --scenario {baseline,fake,replay,revoked,clone,silent,flood,verifier-down,cross-net} --out DIR
//! Cross-net options: --relays-per-radio N --fault {none,revoked,silent,clone,relay-down}
use std::time::Duration;
use zk_mesh::sim::{run, Scenario, SimConfig};

fn main() -> std::io::Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let get = |k: &str| {
        a.iter()
            .position(|x| x == k)
            .and_then(|i| a.get(i + 1))
            .cloned()
    };
    let num = |k: &str, d: u64| get(k).map(|v| v.parse().expect(k)).unwrap_or(d);
    let scenario: Scenario = get("--scenario")
        .unwrap_or_else(|| "baseline".into())
        .parse()
        .expect("scenario");
    let mut cfg = SimConfig::new(
        num("--devices", 100) as usize,
        num("--verifiers", 3) as usize,
        Duration::from_secs(num("--duration", 120)),
        scenario,
    );
    cfg.relays_per_radio = num("--relays-per-radio", 1) as usize;
    if let Some(fault) = get("--fault") {
        cfg.fault = fault.parse().expect("fault");
    }
    cfg.timing.period = num("--period", 20);
    cfg.timing.window = num("--window", 30);
    cfg.k = num("--k", 2) as usize;
    cfg.fault_at = Duration::from_secs(num("--fault-at", cfg.duration.as_secs() / 3));
    cfg.gossip_every = Duration::from_millis(num("--gossip-ms", 5000));
    cfg.rate_per_ip = get("--rate")
        .map(|v| v.parse().expect("rate"))
        .unwrap_or(2.0);
    cfg.out = get("--out").map(Into::into);
    let r = run(&cfg)?;
    println!("scenario={:?} devices={} verifiers={} status={:?} coverage={}/{} detected_ms={:?} network_quarantined_ms={:?} attacker_accepted={} rate_limited={} genuine_ok={} genuine_failed={} verify_us_mean={:.0}",
        cfg.scenario, cfg.devices, cfg.verifiers, r.status, r.coverage.0, r.coverage.1, r.detected_ms, r.quarantined_ms,
        r.attacker_accepted, r.rate_limited, r.genuine_ok, r.genuine_failed, r.verify_us_mean);
    Ok(())
}
