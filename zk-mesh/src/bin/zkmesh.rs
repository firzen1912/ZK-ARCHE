//! Operator and node tool (design.md goal 5). Everything lives in one directory `--dir D`:
//!   zkmesh init     --dir D [--net HEX32] [--period N]           operator + issuer keys, network.json
//!   zkmesh enroll   --dir D --devices N                          devices/<i>.json credentials, escrow.json
//!   zkmesh verifiers --dir D --names v1,v2,v3                    verifiers/<name>.json, records.json
//!   zkmesh revoke   --dir D --device I [--device J] [--seq S]    revocations.json (30 epochs from now)
//!   zkmesh verifier --dir D --name v1 --listen ADDR [--peers A,B] [--period P --window W]
//!   zkmesh device   --dir D --index I --verifier v1=ADDR[,v2=ADDR] [--period P]
//!   zkmesh status   --dir D --via ADDR [--k 2]                   checks every signature itself
//!   zkmesh unmask   --dir D --pseudonym HEX8_OR_FULL [--epoch E]
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zk_mesh::credential::{
    DeviceCredential, DeviceId, DeviceType, EscrowEntry, Issuer, NetworkId, Period,
};
use zk_mesh::device::login_to;
use zk_mesh::login::DeviceSide;
use zk_mesh::nym::{compute_pseudonym, Context};
use zk_mesh::presentation::epoch_of;
use zk_mesh::revocation::{precompute, RevocationList};
use zk_mesh::verifier::{fetch_status, hex8, run_verifier, unix_now, VerifierConfig, VerifierKeys};
use zk_mesh::verifier_id::{Operator, VerifierIdentity, VerifierRecord};
use zk_mesh::view::View;

const EPOCH: u64 = 86_400;

#[derive(serde::Serialize, serde::Deserialize)]
struct Network {
    net: NetworkId,
    period: Period,
}

fn arg(a: &[String], k: &str) -> Option<String> {
    a.iter()
        .position(|x| x == k)
        .and_then(|i| a.get(i + 1))
        .cloned()
}
fn args(a: &[String], k: &str) -> Vec<String> {
    a.windows(2)
        .filter(|w| w[0] == k)
        .map(|w| w[1].clone())
        .collect()
}
fn load<T: serde::de::DeserializeOwned>(p: &Path) -> T {
    serde_json::from_str(
        &std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display())),
    )
    .expect("json")
}
fn save<T: serde::Serialize>(p: &Path, v: &T) {
    std::fs::create_dir_all(p.parent().unwrap()).expect("mkdir");
    std::fs::write(p, serde_json::to_string_pretty(v).expect("json")).expect("write");
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let dir = PathBuf::from(arg(&a, "--dir").unwrap_or_else(|| ".".into()));
    let cmd = a.get(1).map(String::as_str).unwrap_or("help");
    match cmd {
        "init" => {
            let mut net = [0u8; 16];
            if let Some(h) = arg(&a, "--net") {
                for (i, c) in h.as_bytes().chunks(2).take(16).enumerate() {
                    net[i] = u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).expect("hex");
                }
            } else {
                use rand::RngCore;
                rand::rngs::OsRng.fill_bytes(&mut net);
            }
            let period: u32 = arg(&a, "--period").map(|v| v.parse().unwrap()).unwrap_or(1);
            save(&dir.join("operator.json"), &Operator::generate());
            save(&dir.join("issuer.json"), &Issuer::generate());
            save(
                &dir.join("network.json"),
                &Network {
                    net: NetworkId(net),
                    period: Period(period),
                },
            );
            println!("initialised {} (network {})", dir.display(), hex(&net));
        }
        "enroll" => {
            let n: usize = arg(&a, "--devices").expect("--devices").parse().unwrap();
            let issuer: Issuer = load(&dir.join("issuer.json"));
            let nw: Network = load(&dir.join("network.json"));
            let mut escrow: Vec<EscrowEntry> = Vec::new();
            for i in 0..n {
                let mut id = [0u8; 16];
                id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                let (c, e) = issuer
                    .issue(DeviceId(id), DeviceType((i % 7) as u16), nw.net, nw.period)
                    .expect("issue");
                save(&dir.join(format!("devices/{i}.json")), &c);
                escrow.push(e);
            }
            save(&dir.join("escrow.json"), &escrow);
            println!("enrolled {n} devices; escrow.json must stay with the operator, offline");
        }
        "verifiers" => {
            let op: Operator = load(&dir.join("operator.json"));
            let names = arg(&a, "--names").expect("--names");
            let ids: Vec<VerifierIdentity> = names
                .split(',')
                .map(|n| VerifierIdentity::generate(n, &op))
                .collect();
            for v in &ids {
                save(&dir.join(format!("verifiers/{}.json", v.name)), v);
            }
            let recs: Vec<VerifierRecord> = ids.iter().map(|v| v.record.clone()).collect();
            save(&dir.join("records.json"), &recs);
            println!("{} verifier identities written", ids.len());
        }
        "revoke" => {
            let op: Operator = load(&dir.join("operator.json"));
            let nw: Network = load(&dir.join("network.json"));
            let escrow: Vec<EscrowEntry> = load(&dir.join("escrow.json"));
            let devs: Vec<DeviceId> = args(&a, "--device")
                .iter()
                .map(|i| escrow[i.parse::<usize>().unwrap()].device)
                .collect();
            let seq: u64 = arg(&a, "--seq")
                .map(|v| v.parse().unwrap())
                .unwrap_or(unix_now());
            let lists = precompute(
                &op,
                &escrow,
                &devs,
                nw.net,
                nw.period,
                epoch_of(unix_now(), EPOCH),
                30,
                seq,
            )
            .expect("lists");
            save(&dir.join("revocations.json"), &lists);
            println!(
                "{} devices revoked for 30 epochs (sequence {seq})",
                devs.len()
            );
        }
        "verifier" => {
            let name = arg(&a, "--name").expect("--name");
            let identity: VerifierIdentity = load(&dir.join(format!("verifiers/{name}.json")));
            let op: Operator = load(&dir.join("operator.json"));
            let issuer: Issuer = load(&dir.join("issuer.json"));
            let nw: Network = load(&dir.join("network.json"));
            let mut cfg = VerifierConfig::new(
                arg(&a, "--listen")
                    .expect("--listen")
                    .parse()
                    .expect("addr"),
            );
            cfg.revocation_file = Some(dir.join("revocations.json"));
            cfg.peers = arg(&a, "--peers")
                .map(|p| p.split(',').map(|x| x.parse().expect("peer")).collect())
                .unwrap_or_default();
            cfg.timing.period = arg(&a, "--period")
                .map(|v| v.parse().unwrap())
                .unwrap_or(20);
            cfg.timing.window = arg(&a, "--window")
                .map(|v| v.parse().unwrap())
                .unwrap_or(30);
            // Verifiers need the issuer's PUBLIC key only.
            let keys = VerifierKeys {
                identity,
                issuer: issuer.public(),
                operator: op.public(),
                net: nw.net,
                periods: vec![nw.period],
                records: load(&dir.join("records.json")),
                revocations: vec![],
            };
            let (tx, rx) = std::sync::mpsc::channel();
            let h = run_verifier(cfg, keys, Some(tx)).expect("listen");
            println!("verifier {} listening on {}", h.name, h.addr);
            for e in rx {
                println!(
                    "{} {} {} {} {}",
                    e.t_ms, e.verifier, e.kind, e.pseudonym, e.detail
                );
            }
        }
        "device" => {
            let i: usize = arg(&a, "--index").expect("--index").parse().unwrap();
            let cred: DeviceCredential = load(&dir.join(format!("devices/{i}.json")));
            let issuer: Issuer = load(&dir.join("issuer.json"));
            let op: Operator = load(&dir.join("operator.json"));
            let nw: Network = load(&dir.join("network.json"));
            let recs: Vec<VerifierRecord> = load(&dir.join("records.json"));
            let period: u64 = arg(&a, "--period")
                .map(|v| v.parse().unwrap())
                .unwrap_or(20);
            let targets: Vec<(VerifierRecord, SocketAddr)> = arg(&a, "--verifier")
                .expect("--verifier v1=ADDR")
                .split(',')
                .map(|kv| {
                    let (n, addr) = kv.split_once('=').expect("name=addr");
                    (
                        recs.iter()
                            .find(|r| r.name == n)
                            .expect("known verifier")
                            .clone(),
                        addr.parse().expect("addr"),
                    )
                })
                .collect();
            let start = std::time::Instant::now();
            for round in 1.. {
                for (rec, addr) in &targets {
                    let side = DeviceSide {
                        issuer: issuer.public(),
                        net: nw.net,
                        verifier: rec.clone(),
                        operator: op.public(),
                        epoch_secs: EPOCH,
                    };
                    match login_to(*addr, None, &cred, &side, unix_now()) {
                        Ok(o) => println!(
                            "{} ok pseudonym={} bytes={} prove_us={} total_us={}",
                            rec.name,
                            hex8(&o.pseudonym),
                            o.msg_len.iter().sum::<usize>(),
                            o.prove_us,
                            o.total_us
                        ),
                        Err(e) => println!("{} failed: {e}", rec.name),
                    }
                }
                std::thread::sleep(zk_mesh::device::proof_delay(
                    Duration::from_secs(period),
                    round,
                    start.elapsed(),
                ));
            }
        }
        "status" => {
            let via: SocketAddr = arg(&a, "--via").expect("--via").parse().expect("addr");
            let k: usize = arg(&a, "--k").map(|v| v.parse().unwrap()).unwrap_or(2);
            let recs: Vec<VerifierRecord> = load(&dir.join("records.json"));
            let op: Operator = load(&dir.join("operator.json"));
            let msgs = fetch_status(via).expect("status query");
            let mut view = View::default();
            let (mut ok, mut bad) = (0, 0);
            for m in &msgs {
                if view.apply(&recs, m).is_ok() {
                    ok += 1
                } else {
                    bad += 1
                }
            }
            let epoch = epoch_of(unix_now(), EPOCH);
            let st = view.status(epoch, k);
            let heard = view.verifiers_heard(unix_now().saturating_sub(60));
            println!("checked {ok} signed messages ({bad} rejected) from {via}; coverage {}/{} verifiers", heard.len(), recs.len());
            let newest = view
                .revocations
                .iter()
                .filter_map(|w| RevocationList::verify(&op.public(), w).ok())
                .filter(|l| l.epoch == epoch)
                .map(|l| l.sequence)
                .max();
            println!(
                "revocation list for this epoch: {}",
                newest
                    .map(|s| format!("sequence {s}"))
                    .unwrap_or("NONE (coverage expired)".into())
            );
            for (p, s) in &st {
                println!("{}  {:?}", hex8(p), s);
            }
            for (v, at, text) in &view.alarms {
                println!("alarm {v} {at} {text}");
            }
        }
        "unmask" => {
            let target = arg(&a, "--pseudonym").expect("--pseudonym");
            let nw: Network = load(&dir.join("network.json"));
            let escrow: Vec<EscrowEntry> = load(&dir.join("escrow.json"));
            let epoch: u64 = arg(&a, "--epoch")
                .map(|v| v.parse().unwrap())
                .unwrap_or(epoch_of(unix_now(), EPOCH));
            let ctx = Context {
                net: nw.net,
                period: nw.period,
                epoch,
            };
            let hit = escrow.iter().position(|e| {
                compute_pseudonym(&e.nym_secrets, &ctx)
                    .map(|p| hex(&p).starts_with(&target))
                    .unwrap_or(false)
            });
            match hit {
                Some(i) => println!(
                    "pseudonym {target} in epoch {epoch} is device index {i} (id {})",
                    hex(&escrow[i].device.0)
                ),
                None => println!("no enrolled device has pseudonym {target} in epoch {epoch}"),
            }
        }
        _ => eprintln!("usage: see the header of src/bin/zkmesh.rs"),
    }
}
