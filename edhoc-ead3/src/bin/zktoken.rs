//! zktoken: the non-private baseline (owner-signed role token in EAD_3, `flow::token`), for
//! comparison with ZK-ARCHE's role proof. Prints raw CSV rows only, like `zkead`.
//!
//!   zktoken issue   --owner-key F --role R --out F [--cred-i F] [--not-after T] [--version V]
//!                                             owner signs a role token for CRED_I (default: the
//!                                             RFC 9529 test CRED_I); prints role,token_bytes
//!   zktoken serve   ADDR --owner-pub F --roles N [--revocations F] [--count K]
//!                                             gateway: admits the test CRED_I if its token's role
//!                                             is in the first N roles; same columns as zkead serve
//!   zktoken connect ADDR --token F [--runs K] device: same columns as zkead connect
//!   zktoken bench   [--roles 2,4] [--runs K] [--warmup W]
//!                                             in-process: round,n_roles,op,ns,bytes with op =
//!                                             token_check (gateway: owner signature, credential
//!                                             binding, expiry, role in R), token_verify (signature
//!                                             and decoding only), token_attach (device: wrap the
//!                                             stored token as EAD_3), token_issue (owner, offline)

use rand::rngs::OsRng;
use std::collections::HashMap;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};
use zk_ead3::flow::token::*;
use zk_ead3::flow::{unix_now, Framed, Registry};
use zk_ead3::owner::{OwnerKey, OwnerPublic, RoleToken};
use zk_ead3::role_proof::RolePolicy;
use zk_ead3::testkeys::*;

type Res<T> = Result<T, Box<dyn std::error::Error>>;
const YEAR: u64 = 365 * 86_400;

struct Args {
    pos: Vec<String>,
    opt: HashMap<String, String>,
}

impl Args {
    fn parse() -> Self {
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
        Self { pos, opt }
    }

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

    fn list(&self, k: &str, default: &str) -> Res<Vec<usize>> {
        Ok(self
            .opt
            .get(k)
            .map(String::as_str)
            .unwrap_or(default)
            .split(',')
            .map(|s| s.trim().parse())
            .collect::<Result<_, _>>()?)
    }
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

fn issue(a: &Args) -> Res<()> {
    let k = read_owner_key(a.req("owner-key")?)?;
    let cred_i = match a.opt.get("cred-i") {
        Some(p) => std::fs::read(p)?,
        None => bytes(CRED_I),
    };
    let t = RoleToken {
        owner_id: k.id(),
        cred_hash: RoleToken::cred_hash(&cred_i),
        role: a.req("role")?.parse()?,
        not_after: a.get("not-after", unix_now() + YEAR)?,
        version: a.get("version", 1)?,
    };
    let wire = t.sign(&k)?;
    std::fs::write(a.req("out")?, &wire)?;
    println!("role,token_bytes");
    println!("{},{}", t.role, wire.len());
    Ok(())
}

fn serve(a: &Args) -> Res<()> {
    let addr = a
        .pos
        .get(1)
        .cloned()
        .unwrap_or_else(|| "0.0.0.0:5690".into());
    let count: u64 = a.get("count", u64::MAX)?;
    let owner = read_owner_pub(a.req("owner-pub")?)?;
    let n: usize = a.req("roles")?.parse()?;
    let mut registry = Registry::default();
    registry.insert_plain(bytes(CRED_I))?;
    if let Some(rl) = a.opt.get("revocations") {
        registry.set_revocation_list(&owner, &std::fs::read(rl)?, unix_now())?;
    }
    let cfg = TokenResponderConfig {
        r: key(R),
        cred_r: bytes(CRED_R),
        registry,
        owner,
        roles: RolePolicy::first_n(n).map_err(|e| format!("roles: {e}"))?,
        now: None,
    };
    let listener = TcpListener::bind(&addr)?;
    eprintln!("serving role tokens on {addr}, roles={n}");
    println!("side,run,mode,n_roles,ok,error,m1,m2,m3,m4,ead2,ead3,verify_us,total_us,kid");
    let mode = "edhoc+token";
    for run in 0..count {
        let (stream, _) = listener.accept()?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut ch = Framed(stream);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_token_responder(&mut ch, &cfg)
        }))
        .unwrap_or(Err(zk_ead3::flow::FlowError::Rejected(
            "internal panic while handling this connection",
        )));
        match outcome {
            Ok(r) => println!(
                "server,{run},{mode},{n},1,,{},{},{},{},{},{},{},{},{}",
                r.msg_len[0],
                r.msg_len[1],
                r.msg_len[2],
                r.msg_len[3],
                r.ead2_len,
                r.ead3_len,
                r.verify.as_micros(),
                r.total.as_micros(),
                hex::encode(&r.kid)
            ),
            Err(e) => println!("server,{run},{mode},{n},0,\"{e}\",,,,,,,,,"),
        }
        std::io::stdout().flush()?;
    }
    Ok(())
}

fn connect(a: &Args) -> Res<()> {
    let addr = a
        .pos
        .get(1)
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:5690".into());
    let runs: u64 = a.get("runs", 1)?;
    let cfg = TokenInitiatorConfig {
        i: key(I),
        cred_i: bytes(CRED_I),
        cred_r: bytes(CRED_R),
        token: std::fs::read(a.req("token")?)?,
    };
    let mode = "edhoc+token";
    // Same columns as zkead connect; prove_us is the time to attach the token.
    println!("side,run,mode,n_roles,ok,error,m1,m2,m3,m4,ead2,ead3,policy_us,prove_us,total_us,connect_us");
    for run in 0..runs {
        let t = Instant::now();
        let stream = TcpStream::connect(&addr)?;
        let connect_us = t.elapsed().as_micros();
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut ch = Framed(stream);
        match run_token_initiator(&mut ch, &cfg) {
            Ok(r) => println!(
                "client,{run},{mode},,1,,{},{},{},{},{},{},,{},{},{connect_us}",
                r.msg_len[0],
                r.msg_len[1],
                r.msg_len[2],
                r.msg_len[3],
                r.ead2_len,
                r.ead3_len,
                r.prove.as_micros(),
                r.total.as_micros()
            ),
            Err(e) => println!("client,{run},{mode},,0,\"{e}\",,,,,,,,,,{connect_us}"),
        }
        std::io::stdout().flush()?;
    }
    Ok(())
}

fn bench(a: &Args) -> Res<()> {
    use rand::seq::SliceRandom;
    use std::hint::black_box;
    let sizes = a.list("roles", "2,4")?;
    let runs: usize = a.get("runs", 200)?;
    let warmup: usize = a.get("warmup", 20)?;
    let owner = OwnerKey::generate(&mut OsRng);
    let owner_pub = owner.public();
    let cred = bytes(CRED_I);
    let now = unix_now();
    // One token, for the enrolled role 2 (in every set measured), as in the campaigns. Signed once,
    // outside the timed loop (as the ESP32 bench does); token_issue re-signs inside its own timer.
    let token = RoleToken {
        owner_id: owner.id(),
        cred_hash: RoleToken::cred_hash(&cred),
        role: 2,
        not_after: now + YEAR,
        version: 1,
    };
    let wire = token.sign(&owner)?;
    let mut cases = Vec::new();
    for &n in &sizes {
        let roles = RolePolicy::first_n(n).map_err(|e| format!("roles: {e}"))?;
        for op in ["token_check", "token_verify", "token_attach", "token_issue"] {
            cases.push((n, roles.clone(), op));
        }
    }
    println!("round,n_roles,op,ns,bytes");
    for round in 0..(warmup + runs) {
        cases.shuffle(&mut OsRng);
        for (n, roles, op) in &cases {
            let (ns, len) = match *op {
                "token_check" => {
                    let s = Instant::now();
                    let back = check_token(&owner_pub, roles, &cred, black_box(&wire), now)?;
                    let ns = s.elapsed().as_nanos();
                    assert_eq!(back, token);
                    (ns, wire.len())
                }
                "token_verify" => {
                    let s = Instant::now();
                    let back = RoleToken::verify(&owner_pub, black_box(&wire))?;
                    let ns = s.elapsed().as_nanos();
                    assert_eq!(back, token);
                    (ns, wire.len())
                }
                "token_attach" => {
                    let s = Instant::now();
                    let item = encode_token_ead3(black_box(&wire))?;
                    let ns = s.elapsed().as_nanos();
                    let len = 1 + item.value.as_ref().map_or(0, |v| v.len);
                    black_box(item);
                    (ns, len)
                }
                _ => {
                    let s = Instant::now();
                    let w = token.sign(&owner)?;
                    let ns = s.elapsed().as_nanos();
                    (ns, black_box(w).len())
                }
            };
            if round >= warmup {
                println!("{},{n},{op},{ns},{len}", round - warmup);
            }
        }
    }
    Ok(())
}

fn main() {
    let a = Args::parse();
    let res = match a.pos.first().map(String::as_str) {
        Some("issue") => issue(&a),
        Some("serve") => serve(&a),
        Some("connect") => connect(&a),
        Some("bench") => bench(&a),
        _ => Err("usage: zktoken issue|serve|connect|bench (see src/bin/zktoken.rs)".into()),
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
