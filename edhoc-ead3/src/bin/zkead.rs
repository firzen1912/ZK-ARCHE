//! zkead: experiment driver. Every subcommand prints raw CSV rows (one per run) on stdout and
//! nothing derived, so every number in the paper can be traced to a saved file.
//!
//!   zkead owner   --key FILE --pub FILE                   owner Ed25519 key pair (raw 32 B each)
//!   zkead enroll  --role R --secret FILE [--owner-key FILE --record FILE
//!                 [--not-after T] [--version V]]          device secret (+ owner-signed record),
//!                                                         prints C (hex)
//!   zkead policy  --owner-key FILE --out FILE (--roles N | --role-list 1,2,3)
//!                 [--network ID] [--version V] [--not-after T] [--gateway-cred F]
//!                                                         owner-signed policy for the test CRED_R
//!                                                         (or for the responder credential in F)
//!   zkead revoke  --owner-key FILE --out FILE --sequence S [--kids HEX,HEX] [--issued-at T]
//!   zkead serve   ADDR [--owner-pub F --policy F --record F [--revocations F]
//!                 [--max-revocation-age S] [--send-cred kid|value]] [--count K]
//!                 [--workers N] [--timing-csv FILE] [--reprove K --reprove-csv FILE]
//!   zkead connect ADDR [--owner-pub F --secret F [--k-min K] [--versions F]
//!                 [--cred-r known|none]] [--runs K] [--pause-ms MS]
//!                 [--reprove K --reprove-csv FILE]
//!   zkead peer-serve ADDR --owner-pub F --policy F --record F[,F] --secret F [--count K]
//!                 [--forge none|wrong-secret|role-outside|role-swap]  device-to-device login, responder side
//!                 (RFC 9529 R key as its EDHOC identity; also proves its own role in EAD_4)
//!   zkead peer-connect ADDR --owner-pub F --secret F --peer-record F [--cred-i F --key F] [--runs K]
//!                                                         device-to-device login, initiator side
//!   zkead bench   [--roles 1,2,4,8,16] [--runs K]          prove/verify/policy check, in-process
//!   zkead reprove-bench [--roles 1,2,4,8,16] [--runs K] [--warmup W]
//!                                                         one re-proof round trip, in-process
//!   zkead sizes                                           message sizes, in-process
//!   zkead gateway-bench --out DIR [--sizes 10,100,1000,10000] [--roles 2,4] [--revoked-pct 1]
//!                 [--runs K] [--hs-runs K] [--sync-runs K]  gateway load (E5): sync, per-login
//!                                                         steps, full handshakes; CSVs in DIR
//!
//! --reprove K (design §4.4b): after each successful login the gateway asks the device for K
//! fresh role proofs over the same connection. Give the same K to serve and connect. Their rows
//! go to --reprove-csv, so the login CSV on stdout keeps its columns.
//!
//! Without --policy (serve) or --secret (connect), plain EDHOC (the baseline) runs through the
//! same code. Times (T) are unix seconds; the default not-after is one year from now.
//! EDHOC defaults to public RFC 9529 keys. Use keygen --cred FILE --key FILE [--kid HEX],
//! enroll --cred-i FILE and connect --cred-i FILE --key FILE for individual devices.
//! serve accepts --record FILE[,FILE...] and optional --timing-csv FILE.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use rand::rngs::OsRng;
use std::collections::HashMap;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::{mpsc, Arc, Mutex};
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

fn initiator_credential(args: &Args) -> Res<Vec<u8>> {
    match args.opt.get("cred-i") {
        Some(path) => Ok(std::fs::read(path)?),
        None => Ok(bytes(CRED_I)),
    }
}

fn keygen(args: &Args) -> Res<()> {
    let kid = match args.opt.get("kid") {
        Some(h) => hex::decode(h)?,
        None => vec![rand::random()],
    };
    let (sk, cred) = fresh_device(&kid, b"42-50-31-FF-EF-37-32-39")?;
    Registry::default().insert_plain(cred.clone())?;
    let path = args.req("cred")?;
    if path == args.req("key")? {
        return Err("use separate credential and key paths".into());
    }
    write_private(args.req("key")?, &sk)?;
    std::fs::write(path, cred)?;
    Ok(())
}

fn enroll(args: &Args) -> Res<()> {
    let role: u64 = args.req("role")?.parse()?;
    let (secret, c) = role_proof::enroll(&mut OsRng, role);
    if let Some(key) = args.opt.get("owner-key") {
        let k = read_owner_key(key)?;
        let rec = DeviceRecord {
            owner_id: k.id(),
            cred_i: initiator_credential(args)?,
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
        // --gateway-cred FILE: a responder with its own credential (thread-lora d2d); default the test CRED_R.
        gateway: gateway_id(&match args.opt.get("gateway-cred") {
            Some(path) => std::fs::read(path)?,
            None => bytes(CRED_R),
        }),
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
    let workers = args.get("workers", 1usize)?;
    if workers == 0 {
        return Err("--workers must be positive".into());
    }
    let now = unix_now();
    let mut registry = Registry::default();
    let policy = match args.opt.get("policy") {
        None => {
            registry.insert_plain(bytes(CRED_I))?;
            None
        }
        Some(path) => {
            let owner = read_owner_pub(args.req("owner-pub")?)?;
            for file in args.req("record")?.split(',') {
                registry.insert_signed(&owner, &std::fs::read(file)?, now)?;
            }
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

    let (reprove, reprove_csv) = reprove_out(
        args,
        "side,run,reprove,n_roles,ok,error,req,resp,verify_ns,rtt_ns",
    )?;
    if reprove > 0 && n == 0 {
        return Err("--reprove needs --policy (plain EDHOC has no role to re-prove)".into());
    }
    // Experimental ML-KEM-768 login (src/pq.rs): needs a policy, has no re-proof session.
    let pq = args.get("pq", 0u8)? == 1;
    if pq && (n == 0 || reprove > 0) {
        return Err("--pq needs --policy and no --reprove".into());
    }

    let listener = TcpListener::bind(&addr)?;
    let epoch = Instant::now();
    let timing = if let Some(path) = args.opt.get("timing-csv") {
        let mut file = std::fs::File::create(path)?;
        writeln!(file, "run,peer,accepted_us,start_us,end_us,queue_us,kid")?;
        Some(Mutex::new(file))
    } else {
        None
    };
    let reprove_csv = reprove_csv.map(Mutex::new);
    // Preserve accept-ahead queue measurements for serial campaigns.
    let ahead = if workers == 1 && timing.is_some() {
        let incoming = listener.try_clone()?;
        let (tx, rx) = std::sync::mpsc::sync_channel(256);
        std::thread::spawn(move || {
            for _ in 0..count {
                let conn = incoming.accept();
                if tx.send((conn, epoch.elapsed())).is_err() {
                    break;
                }
            }
        });
        Some(rx)
    } else {
        None
    };
    eprintln!("serving on {addr}, roles={n}");
    if pq {
        println!("side,run,mode,n_roles,ok,error,m1,m2,m3,m4,ead2,ead3,verify_us,total_us,keygen_us,decap_us");
    } else {
        // kid (hex) of the enrolled record a login matched; appended last so older parsers still work.
        println!("side,run,mode,n_roles,ok,error,m1,m2,m3,m4,ead2,ead3,verify_us,total_us,kid");
    }
    let mode = if pq {
        "edhoc+policy+role+mlkem768"
    } else if n == 0 {
        "edhoc"
    } else {
        "edhoc+policy+role"
    };
    let cfg = Arc::new(cfg);
    let handle = |run: u64,
                  (stream, peer): (TcpStream, std::net::SocketAddr),
                  accepted: Duration|
     -> std::io::Result<()> {
        let start = epoch.elapsed();
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut ch = Framed(stream);
        if pq {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                zk_ead3::pq::run_responder(&mut ch, &cfg)
            }))
            .unwrap_or(Err(FlowError::Rejected(
                "internal panic while handling this connection",
            )));
            if let Some(file) = &timing {
                let end = epoch.elapsed();
                let mut file = file.lock().unwrap();
                writeln!(
                    file,
                    "{run},{peer},{},{},{},{},",
                    us(accepted),
                    us(start),
                    us(end),
                    us(start - accepted)
                )?;
            }
            match outcome {
                Ok(r) => println!(
                    "server,{run},{mode},{n},1,,{},{},{},{},,,,{},{},{}",
                    r.msg_len[0],
                    r.msg_len[1],
                    r.msg_len[2],
                    r.msg_len[3],
                    us(r.total),
                    us(r.keygen),
                    us(r.decapsulate)
                ),
                Err(e) => println!("server,{run},{mode},{n},0,\"{e}\",,,,,,,,,,"),
            }
            std::io::stdout().flush()?;
            return Ok(());
        }
        // A panic inside a library while handling one client must not take the gateway down.
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_responder_session(&mut ch, &cfg)
        }))
        .unwrap_or(Err(FlowError::Rejected(
            "internal panic while handling this connection",
        )));
        if let Some(file) = &timing {
            let end = epoch.elapsed();
            let mut file = file.lock().unwrap();
            let kid = outcome
                .as_ref()
                .map(|(r, _)| hex::encode(&r.kid))
                .unwrap_or_default();
            writeln!(
                file,
                "{run},{peer},{},{},{},{},{kid}",
                us(accepted),
                us(start),
                us(end),
                us(start - accepted)
            )?;
        }
        let session = match outcome {
            Ok((r, session)) => {
                println!(
                    "server,{run},{mode},{n},1,,{},{},{},{},{},{},{},{},{}",
                    r.msg_len[0],
                    r.msg_len[1],
                    r.msg_len[2],
                    r.msg_len[3],
                    r.ead2_len,
                    r.ead3_len,
                    us(r.verify),
                    us(r.total),
                    hex::encode(&r.kid)
                );
                Some(session)
            }
            Err(e) => {
                println!("server,{run},{mode},{n},0,\"{e}\",,,,,,,,,");
                None
            }
        };
        std::io::stdout().flush()?;
        if let (Some(mut session), Some(f)) = (session, &reprove_csv) {
            // Stops at the first failure: the device is no longer trusted on this session.
            for k in 0..reprove {
                let result = gateway_reprove(&mut ch, &mut session);
                let mut f = f.lock().unwrap();
                match result {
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
            f.lock().unwrap().flush()?;
        }
        Ok(())
    };

    if workers == 1 {
        for run in 0..count {
            let (conn, accepted) = match &ahead {
                Some(rx) => rx.recv()?,
                None => (listener.accept(), Duration::ZERO),
            };
            handle(run, conn?, accepted)?;
        }
        return Ok(());
    }

    std::thread::scope(|scope| -> Res<()> {
        // Each idle worker advertises its own rendezvous channel. Reserve one
        // before accepting so excess connections stay in the kernel backlog.
        let (ready, idle) = mpsc::sync_channel(workers);
        let mut pool = Vec::new();
        let handle = &handle;
        for _ in 0..workers {
            let ready = ready.clone();
            pool.push(std::thread::Builder::new().spawn_scoped(
                scope,
                move || -> std::io::Result<()> {
                    loop {
                        let (tx, rx) = mpsc::sync_channel(0);
                        if ready.send(tx).is_err() {
                            break;
                        }
                        let Ok((run, conn, accepted)) = rx.recv() else {
                            break;
                        };
                        handle(run, conn, accepted)?;
                    }
                    Ok(())
                },
            )?);
        }
        drop(ready);
        for run in 0..count {
            let worker = idle.recv()?;
            let conn = listener.accept()?;
            worker.send((run, conn, epoch.elapsed()))?;
        }
        drop(idle);
        for worker in pool {
            worker.join().map_err(|_| "gateway worker panicked")??;
        }
        Ok(())
    })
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
    let pq = args.get("pq", 0u8)? == 1;
    if pq && (role.is_none() || reprove > 0) {
        return Err("--pq needs --secret and no --reprove".into());
    }
    let cfg = InitiatorConfig {
        i: match (args.opt.get("cred-i"), args.opt.get("key")) {
            (None, None) => key(I),
            (Some(_), Some(path)) => std::fs::read(path)?
                .try_into()
                .map_err(|_| "expected 32-byte initiator key")?,
            _ => return Err("give --cred-i and --key together".into()),
        },
        cred_i: initiator_credential(args)?,
        cred_r,
        role,
    };

    // In --pq rows the prove_us column holds encap_us (ML-KEM-768 encapsulation).
    println!(
        "side,run,mode,n_roles,ok,error,m1,m2,m3,m4,ead2,ead3,policy_us,{},total_us,connect_us,cpu_us,peak_rss_kb",
        if pq { "encap_us" } else { "prove_us" }
    );
    for run in 0..runs {
        // TCP connect is timed separately: it is transport, not EDHOC.
        let t = Instant::now();
        let stream = TcpStream::connect(&addr)?;
        let connect_us = us(t.elapsed());
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut ch = Framed(stream);
        let cpu0 = thread_cpu_us();
        if pq {
            let result = zk_ead3::pq::run_initiator(&mut ch, &cfg, &mut versions);
            let cpu_us = thread_cpu_us().saturating_sub(cpu0);
            let rss_kb = peak_rss_kb();
            let pqmode = "edhoc+policy+role+mlkem768";
            match result {
                Ok(r) => println!(
                    "client,{run},{pqmode},,1,,{},{},{},{},,,,{},{},{connect_us},{cpu_us},{rss_kb}",
                    r.msg_len[0],
                    r.msg_len[1],
                    r.msg_len[2],
                    r.msg_len[3],
                    us(r.encapsulate),
                    us(r.total)
                ),
                Err(e) => println!(
                    "client,{run},{pqmode},,0,\"{e}\",,,,,,,,,,{connect_us},{cpu_us},{rss_kb}"
                ),
            }
            std::io::stdout().flush()?;
            if let Some(p) = versions_path {
                std::fs::write(p, versions.to_bytes())?;
            }
            if !pause.is_zero() {
                std::thread::sleep(pause);
            }
            continue;
        }
        let result = run_initiator_session(&mut ch, &cfg, &mut versions);
        let cpu_us = thread_cpu_us().saturating_sub(cpu0);
        let rss_kb = peak_rss_kb();
        let session = match result {
            Ok((r, session)) => {
                println!(
                    "client,{run},{mode},{},1,,{},{},{},{},{},{},{},{},{},{connect_us},{cpu_us},{rss_kb}",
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
                println!("client,{run},{mode},,0,\"{e}\",,,,,,,,,,{connect_us},{cpu_us},{rss_kb}");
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

/// Device-to-device login, responder side (Task C, results/interop/d2d): like `serve` with a policy, plus
/// this peer's own role proof in EAD_4. --forge (negative tests only): wrong-secret = prove with a secret
/// whose commitment is NOT the one in this peer's owner-signed record; role-outside = this peer's role is
/// not in the policy, so it proves membership in (policy roles + its role) instead (n+1 branches, so verifiers
/// stop at the proof length); role-swap = this peer's role is not in the policy, so it proves membership in the
/// policy list with the LAST policy role replaced by its own role: exactly n branches, the policy's proof length,
/// so verifiers must reject it on the challenge equation (ProofError::Invalid), not on its length.
fn peer_serve(args: &Args) -> Res<()> {
    let addr = args
        .pos
        .get(1)
        .cloned()
        .unwrap_or_else(|| "0.0.0.0:5690".into());
    let count: u64 = args.get("count", u64::MAX)?;
    let now = unix_now();
    let owner = read_owner_pub(args.req("owner-pub")?)?;
    let mut registry = Registry::default();
    for file in args.req("record")?.split(',') {
        registry.insert_signed(&owner, &std::fs::read(file)?, now)?;
    }
    let policy = GatewayPolicy::new(
        &owner,
        std::fs::read(args.req("policy")?)?,
        &bytes(CRED_R),
        now,
    )?;
    let n = policy.policy().roles.len();
    let cfg = ResponderConfig {
        policy: Some(policy),
        ..ResponderConfig::plain(key(R), bytes(CRED_R), registry)
    };
    let (secret, commitment) = read_secret(args.req("secret")?)?;
    let claim = RoleClaim {
        secret,
        commitment,
        owner,
        k_min: DEFAULT_K_MIN,
    };
    let forge = args.get("forge", "none".to_string())?;
    let honest = honest_peer_prover(&claim);
    let outside =
        |sid: &[u8; 32], cred_r: &[u8], roles: &RolePolicy| -> Result<Vec<u8>, FlowError> {
            let mut list = roles.roles().to_vec();
            list.push(claim.secret.role);
            let wider = RolePolicy::new(list).map_err(FlowError::Proof)?;
            let ctx = ProofContext {
                session_id: sid,
                device_cred: cred_r,
            };
            Ok(role_proof::prove(
                &mut OsRng,
                &wider,
                &claim.secret,
                &claim.commitment,
                &ctx,
            )?)
        };
    let swap = |sid: &[u8; 32], cred_r: &[u8], roles: &RolePolicy| -> Result<Vec<u8>, FlowError> {
        let mut list = roles.roles().to_vec();
        if list.contains(&claim.secret.role) {
            return Err(FlowError::Proof(role_proof::ProofError::BadPolicy));
        }
        *list.last_mut().expect("policy is never empty") = claim.secret.role;
        let swapped = RolePolicy::new(list).map_err(FlowError::Proof)?;
        let ctx = ProofContext {
            session_id: sid,
            device_cred: cred_r,
        };
        Ok(role_proof::prove(
            &mut OsRng,
            &swapped,
            &claim.secret,
            &claim.commitment,
            &ctx,
        )?)
    };
    let prover: PeerProver = match forge.as_str() {
        "none" | "wrong-secret" => &honest,
        "role-outside" => &outside,
        "role-swap" => &swap,
        v => {
            return Err(format!("--forge none|wrong-secret|role-outside|role-swap, not {v}").into())
        }
    };
    let listener = TcpListener::bind(&addr)?;
    eprintln!(
        "peer serving on {addr}, roles={n}, own_role={} forge={forge}",
        claim.secret.role
    );
    println!("side,run,mode,n_roles,ok,error,m1,m2,m3,m4,ead2,ead3,ead4,verify_us,prove4_us,total_us,kid,peer,forge");
    for run in 0..count {
        let (stream, peer) = listener.accept()?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        let mut ch = Framed(stream);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_peer_responder(&mut ch, &cfg, prover)
        }))
        .unwrap_or(Err(FlowError::Rejected(
            "internal panic while handling this connection",
        )));
        match outcome {
            Ok(r) => println!(
                "peer-responder,{run},edhoc+policy+role+peer,{n},1,,{},{},{},{},{},{},{},{},{},{},{},{peer},{forge}",
                r.msg_len[0], r.msg_len[1], r.msg_len[2], r.msg_len[3], r.ead2_len, r.ead3_len, r.ead4_len,
                us(r.verify), us(r.prove4), us(r.total), hex::encode(&r.kid)
            ),
            Err(e) => println!("peer-responder,{run},edhoc+policy+role+peer,{n},0,\"{e}\",,,,,,,,,,,,{peer},{forge}"),
        }
        std::io::stdout().flush()?;
    }
    Ok(())
}

/// Device-to-device login, initiator side (host version of the device firmware): verifies the
/// responder's EAD_4 role proof against --peer-record (the responder's owner-signed record).
fn peer_connect(args: &Args) -> Res<()> {
    let addr = args
        .pos
        .get(1)
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:5690".into());
    let owner = read_owner_pub(args.req("owner-pub")?)?;
    let (secret, commitment) = read_secret(args.req("secret")?)?;
    let peer = PeerCheck::new(&owner, &std::fs::read(args.req("peer-record")?)?)?;
    let cfg = InitiatorConfig {
        i: match (args.opt.get("cred-i"), args.opt.get("key")) {
            (None, None) => key(I),
            (Some(_), Some(path)) => std::fs::read(path)?
                .try_into()
                .map_err(|_| "expected 32-byte initiator key")?,
            _ => return Err("give --cred-i and --key together".into()),
        },
        cred_i: initiator_credential(args)?,
        cred_r: Some(bytes(CRED_R)),
        role: Some(RoleClaim {
            secret,
            commitment,
            owner,
            k_min: DEFAULT_K_MIN,
        }),
    };
    let mut versions = VersionStore::default();
    println!("side,run,mode,n_roles,ok,error,m1,m2,m3,m4,ead2,ead3,ead4,policy_us,prove_us,peer_verify_us,total_us,connect_us");
    for run in 0..args.get("runs", 1u64)? {
        let t = Instant::now();
        let stream = TcpStream::connect(&addr)?;
        let connect_us = us(t.elapsed());
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        match run_peer_initiator(&mut Framed(stream), &cfg, &mut versions, &peer) {
            Ok(r) => println!(
                "peer-initiator,{run},edhoc+policy+role+peer,{},1,,{},{},{},{},{},{},{},{},{},{},{},{connect_us}",
                r.n_roles, r.msg_len[0], r.msg_len[1], r.msg_len[2], r.msg_len[3], r.ead2_len, r.ead3_len, r.ead4_len,
                us(r.policy_check), us(r.prove), us(r.peer_verify), us(r.total)
            ),
            Err(e) => println!("peer-initiator,{run},edhoc+policy+role+peer,,0,\"{e}\",,,,,,,,,,,,{connect_us}"),
        }
        std::io::stdout().flush()?;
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

// ---- E5: gateway load (design §5) ----

/// A device for the gateway benchmarks: a fresh P-256 key pair and its CCS credential, built in
/// the same layout as the RFC 9529 CRED_R (empty subject) with a 2-byte kid `idx + 1`
/// (big-endian), so every device has its own key and its own kid.
fn bench_device(idx: u32) -> Res<([u8; 32], Vec<u8>)> {
    fresh_device(&u16::try_from(idx + 1)?.to_be_bytes(), b"")
}

fn fresh_device(kid: &[u8], subject: &[u8]) -> Res<([u8; 32], Vec<u8>)> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    if !(1..=23).contains(&kid.len()) || subject.len() > 23 {
        return Err("expected short CCS subject and nonempty short kid".into());
    }
    let sk = p256::SecretKey::random(&mut OsRng);
    let pt = sk.public_key().to_encoded_point(false);
    let mut c = vec![0xa2, 2, 0x60 + subject.len() as u8];
    c.extend_from_slice(subject);
    c.extend_from_slice(&[8, 0xa1, 1, 0xa5, 1, 2, 2, 0x40 + kid.len() as u8]);
    c.extend_from_slice(kid);
    c.extend_from_slice(&[0x20, 1, 0x21, 0x58, 0x20]);
    c.extend_from_slice(pt.x().ok_or("no x")?);
    c.extend_from_slice(&[0x22, 0x58, 0x20]);
    c.extend_from_slice(pt.y().ok_or("no y")?);
    Ok((sk.to_bytes().into(), c))
}

/// Times only the gateway's own work: records how long `recv` blocked after the first message
/// (i.e. while the device computed message_3), so it can be subtracted from the responder total.
struct TimedCh {
    inner: Mem,
    first: bool,
    wait: Duration,
}

impl Channel for TimedCh {
    fn send(&mut self, msg: &[u8]) -> std::io::Result<()> {
        self.inner.send(msg)
    }
    fn recv(&mut self) -> std::io::Result<Vec<u8>> {
        if self.first {
            self.first = false;
            return self.inner.recv();
        }
        let t = Instant::now();
        let m = self.inner.recv();
        self.wait += t.elapsed();
        m
    }
}

struct BenchDevice {
    i: [u8; 32],
    cred_i: Vec<u8>,
    /// ID_CRED_I as the gateway's registry keys it (`{4: kid}`), and the raw kid.
    id_cred: Vec<u8>,
    kid: Vec<u8>,
    secret: RoleSecret,
    commitment: RistrettoPoint,
    record_wire: Vec<u8>,
    revoked: bool,
}

struct BenchNet {
    n: usize,
    devices: Vec<BenchDevice>,
    revocation_wire: Vec<u8>,
    revocation: RevocationList,
    /// Loaded registry (records + revocation list), as the gateway holds it.
    registry: Registry,
    /// Mirror of the registry's kid index (HashMap keyed by ID_CRED_I, as in flow.rs), because
    /// `Registry`'s map is private: lookups are timed on this mirror.
    mirror: HashMap<Vec<u8>, DeviceRecord>,
}

/// `zkead gateway-bench --out DIR [--sizes 10,100,1000,10000] [--roles 2,4] [--revoked-pct 1]
///  [--runs K] [--warmup W] [--hs-runs K] [--hs-warmup W] [--sync-runs K] [--sync-warmup W]`
///
/// Writes three raw CSV files into DIR (created, never overwritten): sync.csv (loading and
/// checking every owner signature, per registry size), ops.csv (per-login steps: kid lookup,
/// revocation check, role-proof verification, timer overhead) and handshake.csv (full in-process
/// responder handshakes against a device of the registry). Rows in each round run in shuffled order.
fn gateway_bench(args: &Args) -> Res<()> {
    use rand::seq::SliceRandom;
    use rand::Rng;
    use std::hint::black_box;
    let list = |k: &str, d: &str| -> Res<Vec<usize>> {
        Ok(args
            .opt
            .get(k)
            .map(String::as_str)
            .unwrap_or(d)
            .split(',')
            .map(|s| s.trim().parse())
            .collect::<Result<_, _>>()?)
    };
    let sizes = list("sizes", "10,100,1000,10000")?;
    let role_sets = list("roles", "2,4")?;
    let revoked_pct: f64 = args.get("revoked-pct", 1.0)?;
    let runs: usize = args.get("runs", 2000)?;
    let warmup: usize = args.get("warmup", 200)?;
    let hs_runs: usize = args.get("hs-runs", 300)?;
    let hs_warmup: usize = args.get("hs-warmup", 20)?;
    let sync_runs: usize = args.get("sync-runs", 15)?;
    let sync_warmup: usize = args.get("sync-warmup", 2)?;
    let dir = std::path::PathBuf::from(args.req("out")?);
    std::fs::create_dir_all(&dir)?;
    let create = |name: &str| -> Res<std::io::BufWriter<std::fs::File>> {
        Ok(std::io::BufWriter::new(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dir.join(name))?,
        ))
    };
    let max_role = *role_sets.iter().max().ok_or("no role sets")? as u64;
    let owner = OwnerKey::generate(&mut OsRng);
    let opub = owner.public();
    let now = unix_now();

    // One owner-signed policy per role-set size, for the test CRED_R (this gateway).
    let mut policies = Vec::new();
    for &k in &role_sets {
        let roles = RolePolicy::first_n(k).map_err(|e| format!("{e}"))?;
        let wire = Policy {
            owner_id: owner.id(),
            network_id: 1,
            gateway: gateway_id(&bytes(CRED_R)),
            version: 1,
            not_after: now + YEAR,
            roles,
        }
        .sign(&owner)?;
        policies.push((k, GatewayPolicy::new(&opub, wire, &bytes(CRED_R), now)?));
    }

    // Networks: devices with fresh P-256 keys, roles uniform in 1..=max_role, ceil(pct% of n)
    // revoked (at random).
    let mut nets = Vec::new();
    for &n in &sizes {
        let n_rev = ((n as f64) * revoked_pct / 100.0).ceil() as usize;
        let mut idx: Vec<usize> = (0..n).collect();
        idx.shuffle(&mut OsRng);
        let revoked_set: std::collections::HashSet<usize> = idx[..n_rev].iter().copied().collect();
        let mut devices = Vec::with_capacity(n);
        for d in 0..n {
            let (i, cred_i) = bench_device(d as u32)?;
            let cred = lakers::Credential::parse_ccs(&cred_i).map_err(|e| format!("{e:?}"))?;
            let id_cred = cred
                .by_kid()
                .map_err(|e| format!("{e:?}"))?
                .as_full_value()
                .to_vec();
            let kid = cred.kid.as_ref().ok_or("no kid")?.as_slice().to_vec();
            let role = OsRng.gen_range(1..=max_role);
            let (secret, commitment) = role_proof::enroll(&mut OsRng, role);
            let record_wire = DeviceRecord {
                owner_id: owner.id(),
                cred_i: cred_i.clone(),
                commitment,
                not_after: now + YEAR,
                version: 1,
            }
            .sign(&owner)?;
            devices.push(BenchDevice {
                i,
                cred_i,
                id_cred,
                kid,
                secret,
                commitment,
                record_wire,
                revoked: revoked_set.contains(&d),
            });
        }
        let revocation = RevocationList::new(
            owner.id(),
            1,
            now,
            devices
                .iter()
                .filter(|d| d.revoked)
                .map(|d| d.kid.clone())
                .collect(),
        );
        let revocation_wire = revocation.sign(&owner)?;
        let mut registry = Registry::default();
        let mut mirror = HashMap::new();
        for d in &devices {
            registry.insert_signed(&opub, &d.record_wire, now)?;
            mirror.insert(
                d.id_cred.clone(),
                DeviceRecord::verify(&opub, &d.record_wire)?,
            );
        }
        registry.set_revocation_list(&opub, &revocation_wire, now)?;
        nets.push(BenchNet {
            n,
            devices,
            revocation_wire,
            revocation,
            registry,
            mirror,
        });
    }

    // 1. One-time sync: verify every owner signature (records, then the revocation list), into
    //    a fresh registry, per size.
    {
        let mut f = create("sync.csv")?;
        writeln!(
            f,
            "round,n_devices,n_revoked,records_ns,revocation_ns,policy_ns,record_bytes,revocation_bytes"
        )?;
        let mut order: Vec<usize> = (0..nets.len()).collect();
        let pwire = policies[0].1.wire().to_vec();
        for round in 0..(sync_warmup + sync_runs) {
            order.shuffle(&mut OsRng);
            for &ni in &order {
                let net = &nets[ni];
                let mut reg = Registry::default();
                let t = Instant::now();
                for d in &net.devices {
                    reg.insert_signed(&opub, &d.record_wire, now)?;
                }
                let rec_ns = t.elapsed().as_nanos();
                let t = Instant::now();
                reg.set_revocation_list(&opub, &net.revocation_wire, now)?;
                let rev_ns = t.elapsed().as_nanos();
                let t = Instant::now();
                black_box(GatewayPolicy::new(
                    &opub,
                    pwire.clone(),
                    &bytes(CRED_R),
                    now,
                )?);
                let pol_ns = t.elapsed().as_nanos();
                black_box(reg.len());
                if round >= sync_warmup {
                    let rb: usize = net.devices.iter().map(|d| d.record_wire.len()).sum();
                    writeln!(
                        f,
                        "{},{},{},{rec_ns},{rev_ns},{pol_ns},{rb},{}",
                        round - sync_warmup,
                        net.n,
                        net.revocation.revoked.len(),
                        net.revocation_wire.len()
                    )?;
                }
            }
        }
        f.flush()?;
    }

    // 2. Per-login steps, timed one call at a time. Devices drawn uniformly from the registry
    //    (revoked ones included, as a gateway sees them before the check). Proofs for the
    //    verification step are made beforehand, each for its own random session id.
    {
        let mut f = create("ops.csv")?;
        writeln!(f, "round,op,n_devices,n_revoked,n_roles,device,hit,ns")?;
        struct Pre {
            dev: usize,
            sid: [u8; 32],
            proof: Vec<u8>,
        }
        // (net, policy index) -> pool of precomputed proofs from eligible devices.
        let pool_len = 64;
        let mut pools: HashMap<(usize, usize), Vec<Pre>> = HashMap::new();
        for (ni, net) in nets.iter().enumerate() {
            for (pi, (_, gp)) in policies.iter().enumerate() {
                let roles = &gp.policy().roles;
                let eligible: Vec<usize> = (0..net.n)
                    .filter(|&d| roles.roles().contains(&net.devices[d].secret.role))
                    .collect();
                let mut pool = Vec::new();
                for _ in 0..pool_len {
                    let dev = *eligible.choose(&mut OsRng).ok_or("no eligible device")?;
                    let d = &net.devices[dev];
                    let mut sid = [0u8; 32];
                    OsRng.fill(&mut sid);
                    let ctx = ProofContext {
                        session_id: &sid,
                        device_cred: &d.cred_i,
                    };
                    let proof =
                        role_proof::prove(&mut OsRng, roles, &d.secret, &d.commitment, &ctx)?;
                    pool.push(Pre { dev, sid, proof });
                }
                pools.insert((ni, pi), pool);
            }
        }
        #[derive(Clone, Copy)]
        enum Op {
            Timer,
            Lookup,
            Revocation,
            Verify(usize),
        }
        let mut cases: Vec<(usize, Op)> = Vec::new();
        for ni in 0..nets.len() {
            cases.push((ni, Op::Timer));
            cases.push((ni, Op::Lookup));
            cases.push((ni, Op::Revocation));
            for pi in 0..policies.len() {
                cases.push((ni, Op::Verify(pi)));
            }
        }
        for round in 0..(warmup + runs) {
            cases.shuffle(&mut OsRng);
            for &(ni, op) in &cases {
                let net = &nets[ni];
                let (name, k, dev, hit, ns) = match op {
                    Op::Timer => {
                        let t = Instant::now();
                        let ns = black_box(t).elapsed().as_nanos();
                        ("timer", 0, 0, true, ns)
                    }
                    Op::Lookup => {
                        let dev = OsRng.gen_range(0..net.n);
                        let key = net.devices[dev].id_cred.as_slice();
                        let t = Instant::now();
                        let r = black_box(net.mirror.get(black_box(key)));
                        let ns = t.elapsed().as_nanos();
                        ("lookup", 0, dev, r.is_some(), ns)
                    }
                    Op::Revocation => {
                        let dev = OsRng.gen_range(0..net.n);
                        let kid = net.devices[dev].kid.as_slice();
                        let t = Instant::now();
                        let r = black_box(net.revocation.is_revoked(black_box(kid)));
                        let ns = t.elapsed().as_nanos();
                        if r != net.devices[dev].revoked {
                            return Err("revocation check disagrees".into());
                        }
                        ("revocation", 0, dev, r, ns)
                    }
                    Op::Verify(pi) => {
                        let pool = &pools[&(ni, pi)];
                        let pre = &pool[OsRng.gen_range(0..pool.len())];
                        let d = &net.devices[pre.dev];
                        let rec = &net.mirror[&d.id_cred];
                        let ctx = ProofContext {
                            session_id: &pre.sid,
                            device_cred: &rec.cred_i,
                        };
                        let gp = &policies[pi].1;
                        let t = Instant::now();
                        let r = role_proof::verify(
                            &gp.policy().roles,
                            &rec.commitment,
                            &ctx,
                            &pre.proof,
                        );
                        let ns = t.elapsed().as_nanos();
                        r?;
                        ("verify", policies[pi].0, pre.dev, true, ns)
                    }
                };
                if round >= warmup {
                    writeln!(
                        f,
                        "{},{name},{},{},{k},{dev},{},{ns}",
                        round - warmup,
                        net.n,
                        net.revocation.revoked.len(),
                        u8::from(hit)
                    )?;
                }
            }
        }
        f.flush()?;
    }

    // 3. Full handshakes: gateway on this thread with the whole registry (revocation list
    //    installed, max age 1 day), device (a random non-revoked registry device whose role is
    //    in the policy) on a second thread, in-memory channel.
    {
        let mut f = create("handshake.csv")?;
        writeln!(
            f,
            "round,n_devices,n_revoked,n_roles,device,gw_total_ns,gw_wait_m3_ns,gw_busy_ns,gw_verify_ns,m3_bytes"
        )?;
        let mut cfgs = Vec::new();
        for (ni, net) in nets.iter().enumerate() {
            for (pi, (k, gp)) in policies.iter().enumerate() {
                let eligible: Vec<usize> = (0..net.n)
                    .filter(|&d| {
                        !net.devices[d].revoked
                            && gp
                                .policy()
                                .roles
                                .roles()
                                .contains(&net.devices[d].secret.role)
                    })
                    .collect();
                let cfg = ResponderConfig {
                    policy: Some(gp.clone()),
                    now: Some(now),
                    max_revocation_age: Some(86_400),
                    ..ResponderConfig::plain(key(R), bytes(CRED_R), net.registry.clone())
                };
                cfgs.push((ni, pi, *k, eligible, cfg));
            }
        }
        let mut order: Vec<usize> = (0..cfgs.len()).collect();
        for round in 0..(hs_warmup + hs_runs) {
            order.shuffle(&mut OsRng);
            for &ci in &order {
                let (ni, _pi, k, eligible, cfg) = &cfgs[ci];
                let net = &nets[*ni];
                let dev = *eligible.choose(&mut OsRng).ok_or("no eligible device")?;
                let d = &net.devices[dev];
                let icfg = InitiatorConfig {
                    i: d.i,
                    cred_i: d.cred_i.clone(),
                    cred_r: Some(bytes(CRED_R)),
                    role: Some(RoleClaim {
                        secret: d.secret.clone(),
                        commitment: d.commitment,
                        owner: opub,
                        k_min: 2,
                    }),
                };
                let (mut dev_ch, gw_ch) = mem_pair();
                let device = std::thread::spawn(move || {
                    let r = run_initiator(&mut dev_ch, &icfg, &mut VersionStore::default());
                    drop(dev_ch);
                    r.map(|_| ()).map_err(|e| e.to_string())
                });
                let mut ch = TimedCh {
                    inner: gw_ch,
                    first: true,
                    wait: Duration::ZERO,
                };
                let r = run_responder(&mut ch, cfg);
                let wait = ch.wait.as_nanos();
                drop(ch); // the device sees EOF if the gateway stopped early
                let dres = device.join().map_err(|_| "device thread panicked")?;
                let rep = r.map_err(|e| format!("gateway: {e} (device: {dres:?})"))?;
                dres.map_err(|e| format!("device: {e}"))?;
                if round >= hs_warmup {
                    let total = rep.total.as_nanos();
                    writeln!(
                        f,
                        "{},{},{},{k},{dev},{total},{wait},{},{},{}",
                        round - hs_warmup,
                        net.n,
                        net.revocation.revoked.len(),
                        total.saturating_sub(wait),
                        rep.verify.as_nanos(),
                        rep.msg_len[2]
                    )?;
                }
            }
        }
        f.flush()?;
    }
    Ok(())
}

fn main() {
    let args = parse_args();
    let res = match args.pos.first().map(String::as_str) {
        Some("keygen") => keygen(&args),
        Some("owner") => owner(&args),
        Some("enroll") => enroll(&args),
        Some("policy") => policy(&args),
        Some("revoke") => revoke(&args),
        Some("serve") => serve(&args),
        Some("connect") => connect(&args),
        Some("peer-serve") => peer_serve(&args),
        Some("peer-connect") => peer_connect(&args),
        Some("bench") => bench(&args),
        Some("reprove-bench") => reprove_bench(&args),
        Some("sizes") => sizes(&args),
        Some("gateway-bench") => gateway_bench(&args),
        _ => Err(
            "usage: zkead owner|enroll|policy|revoke|serve|connect|bench|reprove-bench|sizes|gateway-bench (see src/bin/zkead.rs)"
                .into(),
        ),
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

/// CPU time (user + system) of the calling thread, in microseconds: one login's device-side computation,
/// without process start-up. Linux only; 0 elsewhere.
fn thread_cpu_us() -> u64 {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_THREAD, &mut ru) == 0 {
            let t = |tv: libc::timeval| tv.tv_sec as u64 * 1_000_000 + tv.tv_usec as u64;
            return t(ru.ru_utime) + t(ru.ru_stime);
        }
    }
    0
}

/// Peak resident set size of the whole client process so far, in KiB (Linux ru_maxrss). 0 elsewhere.
fn peak_rss_kb() -> u64 {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut ru) == 0 {
            return ru.ru_maxrss as u64;
        }
    }
    0
}
