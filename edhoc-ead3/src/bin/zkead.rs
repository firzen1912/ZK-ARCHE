//! zkead: experiment driver. Every subcommand prints raw CSV rows (one per run) on stdout and
//! nothing derived, so every number in the paper can be traced to a saved file.
//!
//!   zkead enroll  --role R --secret FILE              writes the device secret, prints C (hex)
//!   zkead serve   ADDR [--roles N --commitment HEX] [--count K]
//!   zkead connect ADDR [--roles N --secret FILE] [--runs K] [--pause-ms MS]
//!   zkead bench   [--roles 1,2,4,8,16] [--runs K]      prove/verify only, in-process
//!   zkead sizes                                        message sizes, in-process
//!
//! Without --roles, serve/connect run plain EDHOC (the baseline) through the same code.

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use rand::rngs::OsRng;
use std::collections::HashMap;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};
use zk_ead3::flow::*;
use zk_ead3::role_proof::{self, ProofContext, RolePolicy, RoleSecret};
use zk_ead3::testkeys::*;

type Res<T> = Result<T, Box<dyn std::error::Error>>;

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
}

fn policy_from(args: &Args) -> Res<Option<RolePolicy>> {
    match args.opt.get("roles") {
        None => Ok(None),
        Some(v) => Ok(Some(
            RolePolicy::first_n(v.parse()?).map_err(|e| format!("--roles: {e}"))?,
        )),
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

fn write_secret(path: &str, s: &RoleSecret) -> Res<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(&s.role.to_be_bytes())?;
    f.write_all(s.blind.as_bytes())?;
    Ok(())
}

fn parse_point(hex_str: &str) -> Res<RistrettoPoint> {
    let b: [u8; 32] = hex::decode(hex_str)?
        .try_into()
        .map_err(|_| "commitment must be 32 bytes")?;
    CompressedRistretto(b)
        .decompress()
        .ok_or_else(|| "invalid commitment".into())
}

fn us(d: Duration) -> u128 {
    d.as_micros()
}

fn enroll(args: &Args) -> Res<()> {
    let role: u64 = args.opt.get("role").ok_or("--role required")?.parse()?;
    let path = args.opt.get("secret").ok_or("--secret required")?;
    let (secret, c) = role_proof::enroll(&mut OsRng, role);
    write_secret(path, &secret)?;
    println!("{}", hex::encode(c.compress().as_bytes()));
    Ok(())
}

fn serve(args: &Args) -> Res<()> {
    let addr = args
        .pos
        .get(1)
        .cloned()
        .unwrap_or_else(|| "0.0.0.0:5690".into());
    let policy = policy_from(args)?;
    let commitment = match (&policy, args.opt.get("commitment")) {
        (Some(_), Some(h)) => Some(parse_point(h)?),
        (Some(_), None) => return Err("--commitment required with --roles".into()),
        (None, _) => None,
    };
    let count: u64 = args.get("count", u64::MAX)?;
    let mut registry = Registry::default();
    registry.insert(DeviceRecord {
        cred_i: bytes(CRED_I),
        commitment,
    })?;
    let cfg = ResponderConfig {
        r: key(R),
        cred_r: bytes(CRED_R),
        registry,
        policy: policy.clone(),
    };
    let n = policy.as_ref().map_or(0, |p| p.len());

    let listener = TcpListener::bind(&addr)?;
    eprintln!("serving on {addr}, roles={n}");
    println!("side,run,mode,n_roles,ok,error,m1,m2,m3,m4,ead3,verify_us,total_us");
    let mode = if n == 0 { "edhoc" } else { "edhoc+role" };
    // One connection at a time, so runs don't share the CPU.
    for run in 0..count {
        let (stream, _) = listener.accept()?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut ch = Framed(stream);
        match run_responder(&mut ch, &cfg) {
            Ok(r) => println!(
                "server,{run},{mode},{n},1,,{},{},{},{},{},{},{}",
                r.msg_len[0],
                r.msg_len[1],
                r.msg_len[2],
                r.msg_len[3],
                r.ead3_len,
                us(r.verify),
                us(r.total)
            ),
            Err(e) => println!("server,{run},{mode},{n},0,\"{e}\",,,,,,,"),
        }
        std::io::stdout().flush()?;
    }
    Ok(())
}

fn connect(args: &Args) -> Res<()> {
    let addr = args
        .pos
        .get(1)
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:5690".into());
    let policy = policy_from(args)?;
    let role = match &policy {
        None => None,
        Some(p) => {
            let (secret, commitment) = read_secret(
                args.opt
                    .get("secret")
                    .ok_or("--secret required with --roles")?,
            )?;
            Some(RoleClaim {
                policy: p.clone(),
                secret,
                commitment,
            })
        }
    };
    let runs: u64 = args.get("runs", 1)?;
    let pause = Duration::from_millis(args.get("pause-ms", 0)?);
    let n = policy.as_ref().map_or(0, |p| p.len());
    let mode = if n == 0 { "edhoc" } else { "edhoc+role" };
    let cfg = InitiatorConfig {
        i: key(I),
        cred_i: bytes(CRED_I),
        cred_r: bytes(CRED_R),
        role,
    };

    println!("side,run,mode,n_roles,ok,error,m1,m2,m3,m4,ead3,prove_us,total_us,connect_us");
    for run in 0..runs {
        // TCP connect is timed separately: it is transport, not EDHOC.
        let t = Instant::now();
        let stream = TcpStream::connect(&addr)?;
        let connect_us = us(t.elapsed());
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut ch = Framed(stream);
        match run_initiator(&mut ch, &cfg) {
            Ok(r) => println!(
                "client,{run},{mode},{n},1,,{},{},{},{},{},{},{},{connect_us}",
                r.msg_len[0],
                r.msg_len[1],
                r.msg_len[2],
                r.msg_len[3],
                r.ead3_len,
                us(r.prove),
                us(r.total)
            ),
            Err(e) => println!("client,{run},{mode},{n},0,\"{e}\",,,,,,,,{connect_us}"),
        }
        std::io::stdout().flush()?;
        if !pause.is_zero() {
            std::thread::sleep(pause);
        }
    }
    Ok(())
}

/// Prove and verify alone, nanoseconds, for each set size and each role in it. Order of
/// (n, role) pairs is shuffled per round so drift (heat, frequency) doesn't line up with n.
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

    let mut cases = Vec::new();
    for &n in &sizes {
        let p = RolePolicy::first_n(n).map_err(|e| format!("{e}"))?;
        for &role in p.roles() {
            let (s, c) = role_proof::enroll(&mut OsRng, role);
            cases.push((p.clone(), s, c));
        }
    }
    println!("round,n_roles,role,prove_ns,verify_ns,proof_bytes");
    for round in 0..(warmup + runs) {
        cases.shuffle(&mut OsRng);
        for (p, s, c) in &cases {
            let t = Instant::now();
            let proof = role_proof::prove(&mut OsRng, p, s, c, &ctx)?;
            let prove_ns = t.elapsed().as_nanos();
            let t = Instant::now();
            role_proof::verify(p, c, &ctx, &proof)?;
            let verify_ns = t.elapsed().as_nanos();
            if round >= warmup {
                println!(
                    "{},{},{},{prove_ns},{verify_ns},{}",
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

/// Message sizes for plain EDHOC and each set size, from real in-process handshakes.
fn sizes(_args: &Args) -> Res<()> {
    println!("mode,n_roles,m1,m2,m3,m4,total,ead3");
    for n in [0usize, 1, 2, 4, 8, 16, 32] {
        let (role, policy) = if n == 0 {
            (None, None)
        } else {
            let p = RolePolicy::first_n(n).map_err(|e| format!("{e}"))?;
            let (secret, c) = role_proof::enroll(&mut OsRng, 1);
            (
                Some(RoleClaim {
                    policy: p.clone(),
                    secret,
                    commitment: c,
                }),
                Some((p, c)),
            )
        };
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let mut registry = Registry::default();
        registry.insert(DeviceRecord {
            cred_i: bytes(CRED_I),
            commitment: policy.as_ref().map(|p| p.1),
        })?;
        let rcfg = ResponderConfig {
            r: key(R),
            cred_r: bytes(CRED_R),
            registry,
            policy: policy.map(|p| p.0),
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
            cred_r: bytes(CRED_R),
            role,
        };
        let mode = if n == 0 { "edhoc" } else { "edhoc+role" };
        let stream = TcpStream::connect(addr)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut ch = Framed(stream);
        let result = run_initiator(&mut ch, &icfg);
        drop(ch); // close before joining, so a waiting server sees EOF instead of hanging
        let r = match result {
            Ok(r) => r,
            Err(e) => {
                // Larger than the patched lakers buffers (2048 B): recorded, not hidden.
                let _ = server.join();
                println!("{mode},{n},,,,,,\"does not fit: {e}\"");
                continue;
            }
        };
        server.join().map_err(|_| "server thread panicked")??;
        let m = r.msg_len;
        println!(
            "{mode},{n},{},{},{},{},{},{}",
            m[0],
            m[1],
            m[2],
            m[3],
            m.iter().sum::<usize>(),
            r.ead3_len
        );
    }
    Ok(())
}

fn main() {
    let args = parse_args();
    let res = match args.pos.first().map(String::as_str) {
        Some("enroll") => enroll(&args),
        Some("serve") => serve(&args),
        Some("connect") => connect(&args),
        Some("bench") => bench(&args),
        Some("sizes") => sizes(&args),
        _ => Err("usage: zkead enroll|serve|connect|bench|sizes (see src/bin/zkead.rs)".into()),
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
