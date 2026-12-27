//! zkead: experiment driver. Every subcommand prints raw CSV rows (one per run) on stdout and
//! nothing derived, so every number in the paper can be traced to a saved file.
//!
//!   zkead owner   --key FILE --pub FILE                   owner Ed25519 key pair (raw 32 B each)
//!   zkead enroll  --role R --secret FILE [--owner-key FILE --record FILE
//!                 [--not-after T] [--version V]]          device secret (+ owner-signed record),
//!                                                         prints C (hex)
//!   zkead policy  --owner-key FILE --out FILE (--roles N | --role-list 1,2,3)
//!                 [--network ID] [--version V] [--not-after T]
//!                                                         owner-signed policy for the test CRED_R
//!   zkead revoke  --owner-key FILE --out FILE --sequence S [--kids HEX,HEX] [--issued-at T]
//!   zkead serve   ADDR [--owner-pub F --policy F --record F [--revocations F]
//!                 [--max-revocation-age S] [--send-cred kid|value]] [--count K]
//!                 [--reprove K --reprove-csv FILE]
//!   zkead connect ADDR [--owner-pub F --secret F [--k-min K] [--versions F]
//!                 [--cred-r known|none]] [--runs K] [--pause-ms MS]
//!                 [--reprove K --reprove-csv FILE]
//!   zkead bench   [--roles 1,2,4,8,16] [--runs K]          prove/verify/policy check, in-process
//!   zkead reprove-bench [--roles 1,2,4,8,16] [--runs K] [--warmup W]
//!                                                         one re-proof round trip, in-process
//!   zkead sizes                                           message sizes, in-process
//!
//! --reprove K (design §4.4b): after each successful login the gateway asks the device for K
//! fresh role proofs over the same connection. Give the same K to serve and connect. Their rows
//! go to --reprove-csv, so the login CSV on stdout keeps its columns.
//!
//! Without --policy (serve) or --secret (connect), plain EDHOC (the baseline) runs through the
//! same code. Times (T) are unix seconds; the default not-after is one year from now.
//! The EDHOC credentials are the public RFC 9529 test keys.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use rand::rngs::OsRng;
use std::collections::HashMap;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};
use zk_ead3::flow::*;
use zk_ead3::owner::{gateway_id, DeviceRecord, OwnerKey, OwnerPublic, Policy, RevocationList};
use zk_ead3::role_proof::{self, ProofContext, RolePolicy, RoleSecret};
use zk_ead3::testkeys::*;

type Res<T> = Result<T, Box<dyn std::error::Error>>;

const YEAR: u64 = 365 * 86_400;

struct Args {
    pos: Vec<String>,
    opt: HashMap<String, String>,
}

fn parse_args() -> Args {
    let mut pos = Vec::new();
    let mut opt = HashMap::new();
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        if let Some(k) = a.strip_prefix("--") {
            opt.insert(k.to_string(), it.next().unwrap_or_default());
        } else {
            pos.push(a);
        }
    }
    Args { pos, opt }
}

impl Args {
    fn get<T: std::str::FromStr>(&self, k: &str, default: T) -> Res<T> {
        match self.opt.get(k) {
            None => Ok(default),
            Some(v) => v
                .parse()
                .map_err(|_| format!("bad value for --{k}: {v}").into()),
        }
    }

    fn req(&self, k: &str) -> Res<&str> {
        self.opt
            .get(k)
            .map(String::as_str)
            .ok_or_else(|| format!("--{k} required").into())
    }
}

fn read_secret(path: &str) -> Res<(RoleSecret, RistrettoPoint)> {
    let data = std::fs::read(path)?;
    if data.len() != 40 {
        return Err("secret file must be 40 bytes".into());
    }
    let role = u64::from_be_bytes(data[..8].try_into()?);
    let blind = Option::<Scalar>::from(Scalar::from_canonical_bytes(data[8..].try_into()?))
        .ok_or("secret blind not canonical")?;
    let c = role_proof::commit(role, &blind);
    Ok((RoleSecret { role, blind }, c))
}

/// Creates `path` (never overwrites) with mode 0600.
fn write_private(path: &str, data: &[u8]) -> Res<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    Ok(())
}

fn write_secret(path: &str, s: &RoleSecret) -> Res<()> {
    let mut data = s.role.to_be_bytes().to_vec();
    data.extend_from_slice(s.blind.as_bytes());
    write_private(path, &data)
}

fn read_owner_key(path: &str) -> Res<OwnerKey> {
    let b: [u8; 32] = std::fs::read(path)?
        .try_into()
        .map_err(|_| "owner key file must be 32 bytes")?;
    Ok(OwnerKey::from_bytes(&b))
}

fn read_owner_pub(path: &str) -> Res<OwnerPublic> {
    let b: [u8; 32] = std::fs::read(path)?
        .try_into()
        .map_err(|_| "owner public key file must be 32 bytes")?;
    Ok(OwnerPublic::from_bytes(&b)?)
}

fn us(d: Duration) -> u128 {
    d.as_micros()
}

/// `--reprove K` and its CSV file (created, never overwritten), with `header` written.
fn reprove_out(args: &Args, header: &str) -> Res<(u64, Option<std::fs::File>)> {
    let k: u64 = args.get("reprove", 0)?;
    if k == 0 {
        return Ok((0, None));
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(args.req("reprove-csv")?)?;
    writeln!(f, "{header}")?;
    Ok((k, Some(f)))
}

fn owner(args: &Args) -> Res<()> {
    let k = OwnerKey::generate(&mut OsRng);
    write_private(args.req("key")?, &k.to_bytes())?;
    std::fs::write(args.req("pub")?, k.public().to_bytes())?;
    println!("owner_pub,owner_id");
    println!(
        "{},{}",
        hex::encode(k.public().to_bytes()),
        hex::encode(k.id())
    );
    Ok(())
}

fn enroll(args: &Args) -> Res<()> {
    let role: u64 = args.req("role")?.parse()?;
    let (secret, c) = role_proof::enroll(&mut OsRng, role);
    if let Some(key) = args.opt.get("owner-key") {
        let k = read_owner_key(key)?;
        let rec = DeviceRecord {
            owner_id: k.id(),
            cred_i: bytes(CRED_I),
            commitment: c,
            not_after: args.get("not-after", unix_now() + YEAR)?,
            version: args.get("version", 1)?,
        };
        std::fs::write(args.req("record")?, rec.sign(&k)?)?;
    }
    // The owner keeps only the signed record; (r, b) go to the device.
    write_secret(args.req("secret")?, &secret)?;
    println!("{}", hex::encode(c.compress().as_bytes()));
    Ok(())
}

fn policy(args: &Args) -> Res<()> {
    let k = read_owner_key(args.req("owner-key")?)?;
    let roles = match (args.opt.get("roles"), args.opt.get("role-list")) {
        (Some(n), None) => RolePolicy::first_n(n.parse()?),
        (None, Some(l)) => RolePolicy::new(
            l.split(',')
                .map(|s| s.trim().parse())
                .collect::<Result<_, _>>()?,
        ),
        _ => return Err("give exactly one of --roles N or --role-list".into()),
    }
    .map_err(|e| format!("roles: {e}"))?;
    let p = Policy {
        owner_id: k.id(),
        network_id: args.get("network", 1)?,
        gateway: gateway_id(&bytes(CRED_R)),
        version: args.get("version", 1)?,
        not_after: args.get("not-after", unix_now() + YEAR)?,
        roles,
    };
    let wire = p.sign(&k)?;
    std::fs::write(args.req("out")?, &wire)?;
    println!("n_roles,network,version,policy_bytes");
    println!(
        "{},{},{},{}",
        p.roles.len(),
        p.network_id,
        p.version,
        wire.len()
    );
    Ok(())
}

fn revoke(args: &Args) -> Res<()> {
    let k = read_owner_key(args.req("owner-key")?)?;
    let kids = match args.opt.get("kids") {
        None => Vec::new(),
        Some(l) if l.is_empty() => Vec::new(),
        Some(l) => l
            .split(',')
            .map(|s| hex::decode(s.trim()))
            .collect::<Result<_, _>>()?,
    };
    let list = RevocationList::new(
        k.id(),
        args.req("sequence")?.parse()?,
        args.get("issued-at", unix_now())?,
        kids,
    );
    std::fs::write(args.req("out")?, list.sign(&k)?)?;
    println!("sequence,n_revoked");
    println!("{},{}", list.sequence, list.revoked.len());
    Ok(())
}

fn serve(args: &Args) -> Res<()> {
    let addr = args
        .pos
        .get(1)
        .cloned()
        .unwrap_or_else(|| "0.0.0.0:5690".into());
    let count: u64 = args.get("count", u64::MAX)?;
    let now = unix_now();
    let mut registry = Registry::default();
    let policy = match args.opt.get("policy") {
        None => {
            registry.insert_plain(bytes(CRED_I))?;
            None
        }
        Some(path) => {
            let owner = read_owner_pub(args.req("owner-pub")?)?;
            registry.insert_signed(&owner, &std::fs::read(args.req("record")?)?, now)?;
            if let Some(rl) = args.opt.get("revocations") {
                registry.set_revocation_list(&owner, &std::fs::read(rl)?, now)?;
            }
            Some(GatewayPolicy::new(
                &owner,
                std::fs::read(path)?,
                &bytes(CRED_R),
                now,
            )?)
        }
    };
    let n = policy.as_ref().map_or(0, |p| p.policy().roles.len());
    let cfg = ResponderConfig {
        policy,
        cred_r_by_value: match args.get("send-cred", "kid".to_string())?.as_str() {
            "kid" => false,
            "value" => true,
            v => return Err(format!("--send-cred kid|value, not {v}").into()),
        },
        max_revocation_age: args
            .opt
            .get("max-revocation-age")
            .map(|v| v.parse())
            .transpose()?,
        ..ResponderConfig::plain(key(R), bytes(CRED_R), registry)
    };

    let (reprove, mut reprove_csv) = reprove_out(
        args,
        "side,run,reprove,n_roles,ok,error,req,resp,verify_ns,rtt_ns",
    )?;
    if reprove > 0 && n == 0 {
        return Err("--reprove needs --policy (plain EDHOC has no role to re-prove)".into());
    }

    let listener = TcpListener::bind(&addr)?;
    eprintln!("serving on {addr}, roles={n}");
    println!("side,run,mode,n_roles,ok,error,m1,m2,m3,m4,ead2,ead3,verify_us,total_us");
    let mode = if n == 0 { "edhoc" } else { "edhoc+policy+role" };
    // One connection at a time, so runs don't share the CPU.
    for run in 0..count {
        let (stream, _) = listener.accept()?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut ch = Framed(stream);
        // A panic inside a library while handling one client must not take the gateway down.
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_responder_session(&mut ch, &cfg)
        }))
        .unwrap_or_else(|_| {
            Err(FlowError::Rejected(
                "internal panic while handling this connection",
            ))
        });
        let session = match outcome {
            Ok((r, session)) => {
                println!(
                    "server,{run},{mode},{n},1,,{},{},{},{},{},{},{},{}",
                    r.msg_len[0],
                    r.msg_len[1],
                    r.msg_len[2],
                    r.msg_len[3],
                    r.ead2_len,
                    r.ead3_len,
                    us(r.verify),
                    us(r.total)
                );
                Some(session)
            }
            Err(e) => {
                println!("server,{run},{mode},{n},0,\"{e}\",,,,,,,,");
                None
            }
        };
        std::io::stdout().flush()?;
        if let (Some(mut session), Some(f)) = (session, reprove_csv.as_mut()) {
            // Stops at the first failure: the device is no longer trusted on this session.
            for k in 0..reprove {
                match gateway_reprove(&mut ch, &mut session) {
                    Ok(r) => writeln!(
                        f,
                        "server,{run},{k},{n},1,,{},{},{},{}",
                        r.req_len,
                        r.resp_len,
                        r.crypto.as_nanos(),
                        r.total.as_nanos()
                    )?,
                    Err(e) => {
                        writeln!(f, "server,{run},{k},{n},0,\"{e}\",,,,")?;
                        break;
                    }
                }
            }
            f.flush()?;
        }
    }
    Ok(())
}

fn connect(args: &Args) -> Res<()> {
    let addr = args
        .pos
        .get(1)
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:5690".into());
    let role = match args.opt.get("secret") {
        None => None,
        Some(path) => {
            let (secret, commitment) = read_secret(path)?;
            Some(RoleClaim {
                secret,
                commitment,
                owner: read_owner_pub(args.req("owner-pub")?)?,
                k_min: args.get("k-min", DEFAULT_K_MIN)?,
            })
        }
    };
    let cred_r = match args.get("cred-r", "known".to_string())?.as_str() {
        "known" => Some(bytes(CRED_R)),
        "none" => None,
        v => return Err(format!("--cred-r known|none, not {v}").into()),
    };
    let versions_path = args.opt.get("versions");
    let mut versions = match versions_path {
        Some(p) if std::path::Path::new(p).exists() => {
            VersionStore::from_bytes(&std::fs::read(p)?)?
        }
        _ => VersionStore::default(),
    };
    let runs: u64 = args.get("runs", 1)?;
    let pause = Duration::from_millis(args.get("pause-ms", 0)?);
    let mode = if role.is_none() {
        "edhoc"
    } else {
        "edhoc+policy+role"
    };
    let (reprove, mut reprove_csv) = reprove_out(
        args,
        "side,run,reprove,n_roles,ok,error,req,resp,prove_ns,total_ns",
    )?;
    if reprove > 0 && role.is_none() {
        return Err("--reprove needs --secret (plain EDHOC has no role to re-prove)".into());
    }
    let cfg = InitiatorConfig {
        i: key(I),
        cred_i: bytes(CRED_I),
        cred_r,
        role,
    };

    println!(
        "side,run,mode,n_roles,ok,error,m1,m2,m3,m4,ead2,ead3,policy_us,prove_us,total_us,connect_us"
    );
    for run in 0..runs {
        // TCP connect is timed separately: it is transport, not EDHOC.
        let t = Instant::now();
        let stream = TcpStream::connect(&addr)?;
        let connect_us = us(t.elapsed());
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut ch = Framed(stream);
        let session = match run_initiator_session(&mut ch, &cfg, &mut versions) {
            Ok((r, session)) => {
                println!(
                    "client,{run},{mode},{},1,,{},{},{},{},{},{},{},{},{},{connect_us}",
                    r.n_roles,
                    r.msg_len[0],
                    r.msg_len[1],
                    r.msg_len[2],
                    r.msg_len[3],
                    r.ead2_len,
                    r.ead3_len,
                    us(r.policy_check),
                    us(r.prove),
                    us(r.total)
                );
                Some((session, r.n_roles))
            }
            Err(e) => {
                println!("client,{run},{mode},,0,\"{e}\",,,,,,,,,,{connect_us}");
                None
            }
        };
        std::io::stdout().flush()?;
        if let (Some((mut session, n)), Some(f), Some(claim)) =
            (session, reprove_csv.as_mut(), cfg.role.as_ref())
        {
            for k in 0..reprove {
                match device_answer_reprove(&mut ch, &mut session, claim) {
                    Ok(r) => writeln!(
                        f,
                        "client,{run},{k},{n},1,,{},{},{},{}",
                        r.req_len,
                        r.resp_len,
                        r.crypto.as_nanos(),
                        r.total.as_nanos()
                    )?,
                    Err(e) => {
                        writeln!(f, "client,{run},{k},{n},0,\"{e}\",,,,")?;
                        break;
                    }
                }
            }
            f.flush()?;
        }
        if let Some(p) = versions_path {
            std::fs::write(p, versions.to_bytes())?;
        }
        if !pause.is_zero() {
            std::thread::sleep(pause);
        }
    }
    Ok(())
}

/// Prove, verify and the device's policy check alone, nanoseconds, for each set size and each
/// role in it. Order of (n, role) pairs is shuffled per round so drift (heat, frequency) doesn't
/// line up with n. Policy columns are empty above 16 roles (no owner signs such a policy).
fn bench(args: &Args) -> Res<()> {
    use rand::seq::SliceRandom;
    let sizes: Vec<usize> = args
        .opt
        .get("roles")
        .map(String::as_str)
        .unwrap_or("1,2,4,8,16")
        .split(',')
        .map(|s| s.trim().parse())
        .collect::<Result<_, _>>()?;
    let runs: usize = args.get("runs", 200)?;
    let warmup: usize = args.get("warmup", 20)?;
    let sid = [0x5a; 32];
    let cred = bytes(CRED_I);
    let ctx = ProofContext {
        session_id: &sid,
        device_cred: &cred,
    };
    let owner = OwnerKey::generate(&mut OsRng);
    let owner_pub = owner.public();

    let mut cases = Vec::new();
    for &n in &sizes {
        let p = RolePolicy::first_n(n).map_err(|e| format!("{e}"))?;
        let wire = Policy {
            owner_id: owner.id(),
            network_id: 1,
            gateway: gateway_id(&bytes(CRED_R)),
            version: 1,
            not_after: u64::MAX,
            roles: p.clone(),
        }
        .sign(&owner)
        .ok();
        for &role in p.roles() {
            let (s, c) = role_proof::enroll(&mut OsRng, role);
            cases.push((p.clone(), s, c, wire.clone()));
        }
    }
    println!("round,n_roles,role,prove_ns,verify_ns,proof_bytes,policy_check_ns,policy_bytes");
    for round in 0..(warmup + runs) {
        cases.shuffle(&mut OsRng);
        for (p, s, c, wire) in &cases {
            let (policy_ns, policy_bytes) = match wire {
                Some(w) => {
                    let t = Instant::now();
                    let back = Policy::verify(&owner_pub, w)?;
                    let ns = t.elapsed().as_nanos();
                    assert_eq!(back.roles, *p);
                    (ns.to_string(), w.len().to_string())
                }
                None => (String::new(), String::new()),
            };
            let t = Instant::now();
            let proof = role_proof::prove(&mut OsRng, p, s, c, &ctx)?;
            let prove_ns = t.elapsed().as_nanos();
            let t = Instant::now();
            role_proof::verify(p, c, &ctx, &proof)?;
            let verify_ns = t.elapsed().as_nanos();
            if round >= warmup {
                println!(
                    "{},{},{},{prove_ns},{verify_ns},{},{policy_ns},{policy_bytes}",
                    round - warmup,
                    p.len(),
                    s.role,
                    proof.len()
                );
            }
        }
    }
    Ok(())
}

/// In-process message channel (two threads), for reprove-bench.
struct Mem {
    tx: std::sync::mpsc::Sender<Vec<u8>>,
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
}

impl Channel for Mem {
    fn send(&mut self, msg: &[u8]) -> std::io::Result<()> {
        self.tx
            .send(msg.to_vec())
            .map_err(|_| std::io::ErrorKind::BrokenPipe.into())
    }
    fn recv(&mut self) -> std::io::Result<Vec<u8>> {
        self.rx
            .recv()
            .map_err(|_| std::io::ErrorKind::UnexpectedEof.into())
    }
}

fn mem_pair() -> (Mem, Mem) {
    let (a_tx, b_rx) = std::sync::mpsc::channel();
    let (b_tx, a_rx) = std::sync::mpsc::channel();
    (Mem { tx: a_tx, rx: a_rx }, Mem { tx: b_tx, rx: b_rx })
}

/// One re-proof round trip after a real login, per set size, in-process (device on a second
/// thread, messages over an in-memory channel: no network). One login per set size; then each
/// round re-proves once on every session, in shuffled order. Device role: 1. Raw rows, ns.
fn reprove_bench(args: &Args) -> Res<()> {
    use rand::seq::SliceRandom;
    let sizes: Vec<usize> = args
        .opt
        .get("roles")
        .map(String::as_str)
        .unwrap_or("1,2,4,8,16")
        .split(',')
        .map(|s| s.trim().parse())
        .collect::<Result<_, _>>()?;
    let runs: u64 = args.get("runs", 200)?;
    let warmup: u64 = args.get("warmup", 20)?;
    let owner = OwnerKey::generate(&mut OsRng);
    let now = unix_now();

    struct Gw {
        n: usize,
        ch: Mem,
        session: GatewaySession,
        device: std::thread::JoinHandle<Vec<(u64, u128, u128)>>,
    }
    let mut gws = Vec::new();
    for &n in &sizes {
        let roles = RolePolicy::first_n(n).map_err(|e| format!("{e}"))?;
        let wire = Policy {
            owner_id: owner.id(),
            network_id: 1,
            gateway: gateway_id(&bytes(CRED_R)),
            version: 1,
            not_after: now + YEAR,
            roles,
        }
        .sign(&owner)?;
        let (secret, c) = role_proof::enroll(&mut OsRng, 1);
        let rec = DeviceRecord {
            owner_id: owner.id(),
            cred_i: bytes(CRED_I),
            commitment: c,
            not_after: now + YEAR,
            version: 1,
        };
        let mut registry = Registry::default();
        registry.insert_signed(&owner.public(), &rec.sign(&owner)?, now)?;
        let rcfg = ResponderConfig {
            policy: Some(GatewayPolicy::new(
                &owner.public(),
                wire,
                &bytes(CRED_R),
                now,
            )?),
            ..ResponderConfig::plain(key(R), bytes(CRED_R), registry)
        };
        let claim = RoleClaim {
            secret,
            commitment: c,
            owner: owner.public(),
            k_min: 1,
        };
        let icfg = InitiatorConfig {
            i: key(I),
            cred_i: bytes(CRED_I),
            cred_r: Some(bytes(CRED_R)),
            role: Some(claim.clone()),
        };
        let (mut dev_ch, mut gw_ch) = mem_pair();
        // The device logs in, then answers requests until the gateway closes the channel.
        let device = std::thread::spawn(move || {
            let (_, mut s) =
                run_initiator_session(&mut dev_ch, &icfg, &mut VersionStore::default())
                    .expect("device login");
            let mut rows = Vec::new();
            while let Ok(r) = device_answer_reprove(&mut dev_ch, &mut s, &claim) {
                rows.push((r.counter, r.crypto.as_nanos(), r.total.as_nanos()));
            }
            rows
        });
        let (_, session) = run_responder_session(&mut gw_ch, &rcfg)?;
        gws.push(Gw {
            n,
            ch: gw_ch,
            session,
            device,
        });
    }

    // (round, n, counter, req, resp, verify_ns, rtt_ns)
    let mut rows = Vec::new();
    let mut order: Vec<usize> = (0..gws.len()).collect();
    for round in 0..(warmup + runs) {
        order.shuffle(&mut OsRng);
        for &i in &order {
            let g = &mut gws[i];
            let r = gateway_reprove(&mut g.ch, &mut g.session)?;
            if round >= warmup {
                rows.push((
                    round - warmup,
                    g.n,
                    r.counter,
                    r.req_len,
                    r.resp_len,
                    r.crypto.as_nanos(),
                    r.total.as_nanos(),
                ));
            }
        }
    }
    let mut device_rows = HashMap::new();
    for g in gws {
        drop(g.ch); // the device thread sees EOF and returns
        for (counter, prove, total) in g.device.join().map_err(|_| "device thread panicked")? {
            device_rows.insert((g.n, counter), (prove, total));
        }
    }
    println!(
        "round,n_roles,counter,req_bytes,resp_bytes,rtt_ns,gw_verify_ns,dev_prove_ns,dev_total_ns"
    );
    for (round, n, counter, req, resp, verify, rtt) in rows {
        let (prove, dtotal) = device_rows.get(&(n, counter)).copied().unwrap_or_default();
        println!("{round},{n},{counter},{req},{resp},{rtt},{verify},{prove},{dtotal}");
    }
    Ok(())
}

/// Message sizes for plain EDHOC and each set size (owner-signed policy in EAD_2, role proof in
/// EAD_3), from real in-process handshakes. 32 roles is past what an owner signs: recorded as
/// not fitting.
fn sizes(_args: &Args) -> Res<()> {
    println!("mode,n_roles,m1,m2,m3,m4,total,ead2,ead3,error");
    let owner = OwnerKey::generate(&mut OsRng);
    let now = unix_now();
    for n in [0usize, 1, 2, 4, 8, 16, 32] {
        let mode = if n == 0 { "edhoc" } else { "edhoc+policy+role" };
        let mut registry = Registry::default();
        let (role, policy) = if n == 0 {
            registry.insert_plain(bytes(CRED_I))?;
            (None, None)
        } else {
            let roles = RolePolicy::first_n(n).map_err(|e| format!("{e}"))?;
            let wire = match (Policy {
                owner_id: owner.id(),
                network_id: 1,
                gateway: gateway_id(&bytes(CRED_R)),
                version: 1,
                not_after: now + YEAR,
                roles,
            })
            .sign(&owner)
            {
                Ok(w) => w,
                Err(e) => {
                    println!("{mode},{n},,,,,,,,\"does not fit: {e}\"");
                    continue;
                }
            };
            let (secret, c) = role_proof::enroll(&mut OsRng, 1);
            let rec = DeviceRecord {
                owner_id: owner.id(),
                cred_i: bytes(CRED_I),
                commitment: c,
                not_after: now + YEAR,
                version: 1,
            };
            registry.insert_signed(&owner.public(), &rec.sign(&owner)?, now)?;
            (
                Some(RoleClaim {
                    secret,
                    commitment: c,
                    owner: owner.public(),
                    k_min: 1,
                }),
                Some(GatewayPolicy::new(
                    &owner.public(),
                    wire,
                    &bytes(CRED_R),
                    now,
                )?),
            )
        };
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let rcfg = ResponderConfig {
            policy,
            ..ResponderConfig::plain(key(R), bytes(CRED_R), registry)
        };
        let server = std::thread::spawn(move || -> Result<ResponderReport, String> {
            let (s, _) = listener.accept().map_err(|e| e.to_string())?;
            s.set_read_timeout(Some(Duration::from_secs(10)))
                .map_err(|e| e.to_string())?;
            run_responder(&mut Framed(s), &rcfg).map_err(|e| e.to_string())
        });
        let icfg = InitiatorConfig {
            i: key(I),
            cred_i: bytes(CRED_I),
            cred_r: Some(bytes(CRED_R)),
            role,
        };
        let stream = TcpStream::connect(addr)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut ch = Framed(stream);
        let result = run_initiator(&mut ch, &icfg, &mut VersionStore::default());
        drop(ch); // close before joining, so a waiting server sees EOF instead of hanging
        let r = match result {
            Ok(r) => r,
            Err(e) => {
                let _ = server.join();
                println!("{mode},{n},,,,,,,,\"does not fit: {e}\"");
                continue;
            }
        };
        server.join().map_err(|_| "server thread panicked")??;
        let m = r.msg_len;
        println!(
            "{mode},{n},{},{},{},{},{},{},{},",
            m[0],
            m[1],
            m[2],
            m[3],
            m.iter().sum::<usize>(),
            r.ead2_len,
            r.ead3_len
        );
    }
    Ok(())
}

fn main() {
    let args = parse_args();
    let res = match args.pos.first().map(String::as_str) {
        Some("owner") => owner(&args),
        Some("enroll") => enroll(&args),
        Some("policy") => policy(&args),
        Some("revoke") => revoke(&args),
        Some("serve") => serve(&args),
        Some("connect") => connect(&args),
        Some("bench") => bench(&args),
        Some("reprove-bench") => reprove_bench(&args),
        Some("sizes") => sizes(&args),
        _ => Err(
            "usage: zkead owner|enroll|policy|revoke|serve|connect|bench|reprove-bench|sizes (see src/bin/zkead.rs)"
                .into(),
        ),
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
