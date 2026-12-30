//! Device- and verifier-side cost of one Mesh re-proof presentation (the BBS proof with pseudonym that a device
//! sends in EAD_3), on the machine it runs on. Prints one CSV row per round:
//!   cargo run --release --example present_bench -- [rounds] > present.csv
use std::time::Instant;
use zk_mesh::credential::{DeviceId, DeviceType, Issuer, NetworkId, Period};
use zk_mesh::nym::Context;
use zk_mesh::presentation::{epoch_of, prove, verify_at};

fn main() {
    let rounds: usize = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(300);
    const NET: NetworkId = NetworkId([7; 16]);
    const EPOCH: u64 = 86_400;
    let issuer = Issuer::generate();
    let (cred, _) = issuer.issue(DeviceId([1; 16]), DeviceType(2), NET, Period(1)).unwrap();
    let now = 10 * EPOCH + 5;
    let ctx = Context { net: NET, period: Period(1), epoch: epoch_of(now, EPOCH) };
    println!("round,prove_us,verify_us,proof_bytes");
    for i in 0..rounds + 10 {
        let ph = [(i % 251) as u8; 32];
        let t = Instant::now();
        let p = prove(&cred, &issuer.public(), &ctx, &ph).unwrap();
        let prove_us = t.elapsed().as_micros();
        let t = Instant::now();
        let ok = verify_at(&issuer.public(), NET, &[Period(1)], now, EPOCH, &ph, &p).is_ok();
        let verify_us = t.elapsed().as_micros();
        assert!(ok);
        if i >= 10 {
            println!("{},{prove_us},{verify_us},{}", i - 10, p.proof.len());
        }
    }
}
