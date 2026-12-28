//! Negative tests and robustness suite (security validation).
//!
//! Every case prints into one summary line per category:
//! `<section> <target> <category> cases=N accepted=A panics=P`. Negative categories must have
//! `accepted=0 panics=0`; control categories (`control`) must accept every case, which shows the
//! harness can see an acceptance at all.
//!
//! Message mutation works on a live handshake: a tapping channel between device and gateway
//! records message_2 and message_3 and hands the peer a modified copy (message_2 to the device,
//! message_3 to the gateway). Each case is a fresh handshake, so the mutated message is checked
//! against the very session it belongs to, not only against a stale one. Positions come from an
//! honest captured handshake (message lengths are fixed for a given policy).
//!
//! Known upstream panic (reported, not fixed here: src/ and vendor/ are out of scope): lakers-
//! crypto-rustcrypto 0.8.0 `p256_ecdh` calls `.expect("Public key is not a good point")` when the
//! peer's ephemeral key (G_X in message_1, G_Y in message_2) is not an x-coordinate on P-256
//! (lakers issue #93). Such panics are counted separately as `known_panics`; every other panic
//! fails the test. Similarly `OwnerPublic::from_bytes` accepts non-canonical Ed25519 encodings
//! (y >= p) of valid points; those are counted as `known_noncanonical` (see that test).

use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use ed25519_dalek::{Signer, SigningKey};
use lakers::{
    credential_check_or_fetch, Credential, CredentialTransfer, EADItem, EDHOCMethod, EDHOCSuite,
    EdhocInitiator, EdhocMessageBuffer,
};
use rand::rngs::{OsRng, StdRng};
use rand::{Rng, RngCore, SeedableRng};
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;
use zk_ead3::flow::*;
use zk_ead3::owner::{
    gateway_id, DeviceRecord, OwnerKey, OwnerPublic, Policy, RevocationList, MAX_CRED_LEN,
    MAX_KID_LEN, MAX_POLICY_ROLES,
};
use zk_ead3::role_proof::{
    self, enroll, ProofContext, ProofError, RolePolicy, RoleSecret, SCALAR_LEN,
};
use zk_ead3::testkeys::*;

/// The gateway's clock in these tests (unix seconds).
const NOW: u64 = 1_800_000_000;
const LATER: u64 = NOW + 365 * 86_400;
const NETWORK: u64 = 42;
/// Role held by the test device and size of the gateway's policy (roles 1..=4).
const ROLE: u64 = 2;
const N_ROLES: usize = 4;
/// Seeds for every random choice, so a run can be repeated exactly.
const SEED_M1: u64 = 0x5eed_0001;
const SEED_M2: u64 = 0x5eed_0002;
const SEED_M3: u64 = 0x5eed_0003;
const SEED_ENC: u64 = 0x5eed_00e0;
const RANDOM_CASES: usize = 500;
/// Panic message of the known lakers-crypto-rustcrypto issue (see the module docs).
const KNOWN_PANIC: &str = "Public key is not a good point";
/// Same signature domain as src/owner.rs (needed to sign deliberately malformed bodies).
const DST_SIGNATURE: &[u8] = b"zk-ead3/owner-signature/v1";

// ---------------------------------------------------------------------------------------------
// Channels and fixture

struct Mem {
    tx: Sender<Vec<u8>>,
    rx: Receiver<Vec<u8>>,
}

impl Channel for Mem {
    fn send(&mut self, msg: &[u8]) -> io::Result<()> {
        self.tx
            .send(msg.to_vec())
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
    fn recv(&mut self) -> io::Result<Vec<u8>> {
        self.rx
            .recv()
            .map_err(|_| io::ErrorKind::UnexpectedEof.into())
    }
}

fn pair() -> (Mem, Mem) {
    let (a_tx, b_rx) = channel();
    let (b_tx, a_rx) = channel();
    (Mem { tx: a_tx, rx: a_rx }, Mem { tx: b_tx, rx: b_rx })
}

/// One change applied to a message.
#[derive(Clone, Debug)]
enum Mutation {
    /// Flip bit `.1` of byte `.0`.
    Flip(usize, u8),
    /// Keep only the first `.0` bytes.
    Truncate(usize),
    /// Append these bytes.
    Append(Vec<u8>),
    /// XOR each (position, non-zero mask); positions distinct.
    Xor(Vec<(usize, u8)>),
    /// Replace the whole message (replay of a recorded one).
    Replace(Vec<u8>),
    /// Pass unchanged (control).
    Keep,
}

impl Mutation {
    fn apply(&self, msg: &[u8]) -> Vec<u8> {
        let mut m = msg.to_vec();
        match self {
            Mutation::Flip(i, b) => m[*i % msg.len()] ^= 1 << b,
            Mutation::Truncate(n) => m.truncate(*n),
            Mutation::Append(extra) => m.extend_from_slice(extra),
            Mutation::Xor(list) => {
                for (i, x) in list {
                    m[*i % msg.len()] ^= x;
                }
            }
            Mutation::Replace(other) => m = other.clone(),
            Mutation::Keep => {}
        }
        m
    }
}

/// Device-side channel that records traffic and modifies message_2 (first received) or
/// message_3 (second sent) on the way through.
struct Tap {
    inner: Mem,
    sent: Vec<Vec<u8>>,
    rcvd: Vec<Vec<u8>>,
    m1: Option<Mutation>,
    m2: Option<Mutation>,
    m3: Option<Mutation>,
}

impl Channel for Tap {
    fn send(&mut self, msg: &[u8]) -> io::Result<()> {
        let out = match (&self.m1, &self.m3, self.sent.len()) {
            (Some(m), _, 0) => m.apply(msg),
            (_, Some(m), 1) => m.apply(msg),
            _ => msg.to_vec(),
        };
        self.sent.push(msg.to_vec());
        self.inner.send(&out)
    }
    fn recv(&mut self) -> io::Result<Vec<u8>> {
        let msg = self.inner.recv()?;
        let out = match (&self.m2, self.rcvd.len()) {
            (Some(m), 0) => m.apply(&msg),
            _ => msg.clone(),
        };
        self.rcvd.push(msg);
        Ok(out)
    }
}

struct Fixture {
    o: OwnerKey,
    secret: RoleSecret,
    c: RistrettoPoint,
    reg: Registry,
    gp: GatewayPolicy,
}

fn policy_for(o: &OwnerKey, cred_r: &[u8], roles: RolePolicy, version: u64) -> Policy {
    Policy {
        owner_id: o.id(),
        network_id: NETWORK,
        gateway: gateway_id(cred_r),
        version,
        not_after: LATER,
        roles,
    }
}

fn record_wire(o: &OwnerKey, c: RistrettoPoint) -> Vec<u8> {
    DeviceRecord {
        owner_id: o.id(),
        cred_i: bytes(CRED_I),
        commitment: c,
        not_after: LATER,
        version: 1,
    }
    .sign(o)
    .unwrap()
}

impl Fixture {
    fn new() -> Self {
        let o = OwnerKey::generate(&mut OsRng);
        let (secret, c) = enroll(&mut OsRng, ROLE);
        let mut reg = Registry::default();
        reg.insert_signed(&o.public(), &record_wire(&o, c), NOW)
            .unwrap();
        let wire = policy_for(&o, &bytes(CRED_R), RolePolicy::first_n(N_ROLES).unwrap(), 1)
            .sign(&o)
            .unwrap();
        let gp = GatewayPolicy::new(&o.public(), wire, &bytes(CRED_R), NOW).unwrap();
        Self {
            o,
            secret,
            c,
            reg,
            gp,
        }
    }

    fn claim(&self) -> RoleClaim {
        RoleClaim {
            secret: self.secret.clone(),
            commitment: self.c,
            owner: self.o.public(),
            k_min: DEFAULT_K_MIN,
        }
    }

    fn initiator(&self) -> InitiatorConfig {
        InitiatorConfig {
            i: key(I),
            cred_i: bytes(CRED_I),
            cred_r: Some(bytes(CRED_R)),
            role: Some(self.claim()),
        }
    }

    fn responder_with(&self, gp: GatewayPolicy) -> ResponderConfig {
        ResponderConfig {
            policy: Some(gp),
            now: Some(NOW),
            ..ResponderConfig::plain(key(R), bytes(CRED_R), self.reg.clone())
        }
    }

    fn responder(&self) -> ResponderConfig {
        self.responder_with(self.gp.clone())
    }
}

/// Outcome of one handshake through a [`Tap`].
struct Trial {
    /// The device accepted message_2 (and so sent message_3).
    dev_sent_m3: bool,
    dev_panic: Option<String>,
    /// The gateway admitted the device (sent message_4).
    gw_ok: bool,
    gw_panic: Option<String>,
    sent: Vec<Vec<u8>>,
    rcvd: Vec<Vec<u8>>,
}

fn panic_text(p: Box<dyn std::any::Any + Send>) -> String {
    p.downcast_ref::<String>()
        .cloned()
        .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_else(|| "<non-string panic>".into())
}

/// Hides the known upstream panic's message from stderr (it is counted instead); every other
/// panic is printed by the default hook.
fn install_quiet_hook() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let msg = info
                .payload()
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| info.payload().downcast_ref::<&str>().copied())
                .unwrap_or("");
            if !msg.contains(KNOWN_PANIC) {
                default(info);
            }
        }));
    });
}

fn handshake(
    ini: InitiatorConfig,
    res: ResponderConfig,
    m2: Option<Mutation>,
    m3: Option<Mutation>,
) -> Trial {
    handshake3(ini, res, None, m2, m3)
}

fn handshake3(
    ini: InitiatorConfig,
    res: ResponderConfig,
    m1: Option<Mutation>,
    m2: Option<Mutation>,
    m3: Option<Mutation>,
) -> Trial {
    install_quiet_hook();
    let (a, mut b) = pair();
    let server = thread::spawn(move || {
        let r = catch_unwind(AssertUnwindSafe(|| run_responder(&mut b, &res).is_ok()));
        drop(b); // a waiting device sees EOF
        r
    });
    let mut tap = Tap {
        inner: a,
        sent: Vec::new(),
        rcvd: Vec::new(),
        m1,
        m2,
        m3,
    };
    let dev = catch_unwind(AssertUnwindSafe(|| {
        run_initiator(&mut tap, &ini, &mut VersionStore::default()).is_ok()
    }));
    let Tap {
        inner, sent, rcvd, ..
    } = tap;
    drop(inner); // a waiting gateway sees EOF
    let gw = server.join().expect("gateway thread");
    Trial {
        dev_sent_m3: sent.len() >= 2,
        dev_panic: dev.err().map(panic_text),
        gw_ok: matches!(gw, Ok(true)),
        gw_panic: gw.err().map(panic_text),
        sent,
        rcvd,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    /// Modified message_1 fed to the gateway; accepted = gateway admitted the device.
    M1,
    /// Modified message_2 fed to the device; accepted = device sent message_3.
    M2,
    /// Modified message_3 fed to the gateway; accepted = gateway sent message_4.
    M3,
}

#[derive(Default, Clone, Copy)]
struct Tally {
    cases: usize,
    accepted: usize,
    panics: usize,
    /// Of `panics`: the known upstream lakers-crypto-rustcrypto panic.
    known_panics: usize,
}

impl Tally {
    fn add(&mut self, accepted: bool, panicked: bool) {
        self.cases += 1;
        self.accepted += accepted as usize;
        self.panics += panicked as usize;
    }
    fn add_trial(&mut self, accepted: bool, tr: &Trial) {
        let msgs: Vec<&String> = tr.dev_panic.iter().chain(tr.gw_panic.iter()).collect();
        self.add(accepted, !msgs.is_empty());
        if !msgs.is_empty() && msgs.iter().all(|m| m.contains(KNOWN_PANIC)) {
            self.known_panics += 1;
        }
    }
    fn merge(self, t: Tally) -> Tally {
        Tally {
            cases: self.cases + t.cases,
            accepted: self.accepted + t.accepted,
            panics: self.panics + t.panics,
            known_panics: self.known_panics + t.known_panics,
        }
    }
    fn report(&self, label: &str) {
        let known = if self.known_panics > 0 {
            format!(
                " known_panics={} (lakers-crypto-rustcrypto p256_ecdh)",
                self.known_panics
            )
        } else {
            String::new()
        };
        println!(
            "{label} cases={} accepted={} panics={}{known}",
            self.cases, self.accepted, self.panics
        );
    }
    /// Prints and asserts a negative category: nothing accepted, and no panic other than the
    /// known upstream one.
    fn rejected_all(&self, label: &str) {
        self.report(label);
        assert!(self.cases > 0, "{label}: no cases");
        assert_eq!(self.accepted, 0, "{label}: accepted");
        assert_eq!(self.panics, self.known_panics, "{label}: unexpected panic");
    }
    /// Prints and asserts a control category.
    fn accepted_all(&self, label: &str) {
        self.report(label);
        assert!(self.cases > 0, "{label}: no cases");
        assert_eq!(
            (self.accepted, self.panics),
            (self.cases, 0),
            "{label}: control"
        );
    }
}

/// Runs every mutation as its own handshake, on all cores.
fn run_mutations(fx: &Fixture, target: Target, muts: &[Mutation]) -> Tally {
    let next = AtomicUsize::new(0);
    let workers = thread::available_parallelism().map_or(4, |n| n.get());
    let tallies: Vec<Tally> = thread::scope(|s| {
        let hs: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(|| {
                    let mut t = Tally::default();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(m) = muts.get(i) else { break };
                        let (m1, m2, m3) = match target {
                            Target::M1 => (Some(m.clone()), None, None),
                            Target::M2 => (None, Some(m.clone()), None),
                            Target::M3 => (None, None, Some(m.clone())),
                        };
                        let tr = handshake3(fx.initiator(), fx.responder(), m1, m2, m3);
                        let accepted = match target {
                            Target::M1 | Target::M3 => tr.gw_ok,
                            Target::M2 => tr.dev_sent_m3,
                        };
                        t.add_trial(accepted, &tr);
                    }
                    t
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    tallies.into_iter().fold(Tally::default(), Tally::merge)
}

fn bit_flips(len: usize) -> Vec<Mutation> {
    (0..len)
        .flat_map(|i| (0..8).map(move |b| Mutation::Flip(i, b)))
        .collect()
}

fn truncations(len: usize) -> Vec<Mutation> {
    (0..len).map(Mutation::Truncate).collect()
}

fn appends(rng: &mut StdRng) -> Vec<Mutation> {
    (1..=16)
        .map(|n| {
            let mut extra = vec![0u8; n];
            rng.fill_bytes(&mut extra);
            Mutation::Append(extra)
        })
        .collect()
}

/// `RANDOM_CASES` changes of 2..=8 distinct bytes each, XOR with a non-zero mask.
fn random_changes(rng: &mut StdRng, len: usize) -> Vec<Mutation> {
    (0..RANDOM_CASES)
        .map(|_| {
            let k = rng.gen_range(2..=8.min(len));
            let pos = rand::seq::index::sample(rng, len, k);
            Mutation::Xor(pos.iter().map(|p| (p, rng.gen_range(1..=255u8))).collect())
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// 0. Control

#[test]
fn honest_role_login() {
    let fx = Fixture::new();
    let tr = handshake(fx.initiator(), fx.responder(), None, None);
    assert!(tr.dev_sent_m3 && tr.gw_ok && tr.dev_panic.is_none() && tr.gw_panic.is_none());
    println!(
        "honest_in_process cases=1 accepted=1 m2_bytes={} m3_bytes={}",
        tr.rcvd[0].len(),
        tr.sent[1].len()
    );
}

// ---------------------------------------------------------------------------------------------
// 1. Message mutation

fn mutation_suite(target: Target) {
    let fx = Fixture::new();
    let honest = handshake(fx.initiator(), fx.responder(), None, None);
    assert!(honest.gw_ok, "honest capture failed");
    let (name, msg, seed) = match target {
        Target::M1 => ("m1", honest.sent[0].clone(), SEED_M1),
        Target::M2 => ("m2", honest.rcvd[0].clone(), SEED_M2),
        Target::M3 => ("m3", honest.sent[1].clone(), SEED_M3),
    };
    let len = msg.len();
    println!("mutation {name} captured_bytes={len}");
    let mut rng = StdRng::seed_from_u64(seed);

    let control = vec![Mutation::Keep; 8];
    run_mutations(&fx, target, &control).accepted_all(&format!("mutation {name} control"));

    let cats: Vec<(&str, Vec<Mutation>)> = vec![
        ("bitflip", bit_flips(len)),
        ("truncate", truncations(len)),
        ("append", appends(&mut rng)),
        ("random", random_changes(&mut rng, len)),
        // The recorded honest message replayed unchanged into fresh sessions.
        ("replay", vec![Mutation::Replace(msg.clone()); 20]),
    ];
    for (cat, muts) in cats {
        run_mutations(&fx, target, &muts).rejected_all(&format!("mutation {name} {cat}"));
    }
}

/// Not in the original plan, added because of the upstream panic: message_1 is the one
/// message an unauthenticated network peer controls completely.
#[test]
fn mutated_message_1_is_never_accepted() {
    mutation_suite(Target::M1);
}

#[test]
fn mutated_message_2_is_never_accepted() {
    mutation_suite(Target::M2);
}

#[test]
fn mutated_message_3_is_never_accepted() {
    mutation_suite(Target::M3);
}

// ---------------------------------------------------------------------------------------------
// 2. Binding

/// A device with the right EDHOC key that ignores the policy and sends whatever EAD_3 `make`
/// builds from the live session id. Returns (admitted, panicked).
fn rogue(res: ResponderConfig, make: impl FnOnce(&[u8; 32]) -> Option<EADItem>) -> (bool, bool) {
    let (mut a, mut b) = pair();
    let server = thread::spawn(move || {
        let r = catch_unwind(AssertUnwindSafe(|| run_responder(&mut b, &res).is_ok()));
        drop(b);
        r
    });
    let crypto = lakers_crypto_rustcrypto::Crypto::new(OsRng);
    let ini = EdhocInitiator::new(crypto, EDHOCMethod::StatStat, EDHOCSuite::CipherSuite2);
    let (ini, m1) = ini.prepare_message_1(None, &None).unwrap();
    a.send(m1.as_slice()).unwrap();
    let m2_raw = a.recv().unwrap();
    let m2 = EdhocMessageBuffer::new_from_slice(&m2_raw).unwrap();
    let (mut ini, _, id_cred_r, _ead_2) = ini.parse_message_2(&m2).unwrap();
    let cred_r = Credential::parse_ccs(&bytes(CRED_R)).unwrap();
    let cred_r = credential_check_or_fetch(Some(cred_r), id_cred_r).unwrap();
    ini.set_identity(key(I), Credential::parse_ccs(&bytes(CRED_I)).unwrap())
        .unwrap();
    let ini = ini.verify_message_2(cred_r).unwrap();
    let sid = role_proof::session_id(m1.as_slice(), &m2_raw);
    let ead_3 = make(&sid);
    let (_, m3, _) = ini
        .prepare_message_3(CredentialTransfer::ByReference, &ead_3)
        .unwrap();
    a.send(m3.as_slice()).unwrap();
    let _ = a.recv();
    drop(a);
    let r = server.join().expect("gateway thread");
    (matches!(r, Ok(true)), r.is_err())
}

fn prove_item(
    policy: &RolePolicy,
    secret: &RoleSecret,
    c: &RistrettoPoint,
    sid: &[u8; 32],
    cred: &[u8],
) -> Option<EADItem> {
    let ctx = ProofContext {
        session_id: sid,
        device_cred: cred,
    };
    let proof = role_proof::prove(&mut OsRng, policy, secret, c, &ctx).unwrap();
    Some(encode_ead3(&proof).unwrap())
}

#[test]
fn binding_proofs_and_policies_to_their_context() {
    const N: usize = 20;
    let fx = Fixture::new();
    let roles = RolePolicy::first_n(N_ROLES).unwrap();
    let cred_i = bytes(CRED_I);

    // Control: the rogue path with the right context is admitted.
    let mut t = Tally::default();
    for _ in 0..N {
        let (ok, p) = rogue(fx.responder(), |sid| {
            prove_item(&roles, &fx.secret, &fx.c, sid, &cred_i)
        });
        t.add(ok, p);
    }
    t.accepted_all("binding ead3 control");

    // A proof made for another (recorded, honest) session.
    let mut t = Tally::default();
    for _ in 0..N {
        let rec = handshake(fx.initiator(), fx.responder(), None, None);
        assert!(rec.gw_ok);
        let old_sid = role_proof::session_id(&rec.sent[0], &rec.rcvd[0]);
        let (ok, p) = rogue(fx.responder(), |_| {
            prove_item(&roles, &fx.secret, &fx.c, &old_sid, &cred_i)
        });
        t.add(ok, p);
    }
    t.rejected_all("binding ead3 other_session");

    // A proof bound to another device credential.
    let mut others: Vec<Vec<u8>> = vec![
        bytes(CRED_R),
        Vec::new(),
        cred_i[..cred_i.len() - 1].to_vec(),
    ];
    let mut ext = cred_i.clone();
    ext.push(0);
    others.push(ext);
    for i in 0..(N - others.len()) {
        let mut c = cred_i.clone();
        let n = c.len();
        c[(i * 7) % n] ^= 1 << (i % 8);
        others.push(c);
    }
    let mut t = Tally::default();
    for cred in &others {
        let (ok, p) = rogue(fx.responder(), |sid| {
            prove_item(&roles, &fx.secret, &fx.c, sid, cred)
        });
        t.add(ok, p);
    }
    t.rejected_all("binding ead3 other_device_cred");

    // A proof for a different policy (each contains the device's role 2).
    let policies: Vec<Vec<u64>> = vec![
        vec![1, 2, 3],
        vec![1, 2, 3, 4, 5],
        vec![4, 3, 2, 1],
        vec![2, 1, 3, 4],
        vec![1, 3, 2, 4],
        vec![1, 2, 3, 5],
        vec![2, 5, 6, 7],
        vec![0, 2, 3, 4],
        vec![1, 2, 4, 3],
        vec![1, 2],
        vec![2],
        vec![2, 3],
        (1..=16).collect(),
        vec![1, 2, 3, 4, 2u64.pow(40)],
        vec![1, 2, 3, u64::MAX],
        vec![2, 4],
        vec![1, 2, 4],
        vec![3, 2, 1, 4],
        vec![2, 3, 4, 1],
        vec![1, 2, 3, 6],
    ];
    let mut t = Tally::default();
    for p in &policies {
        let p = RolePolicy::new(p.clone()).unwrap();
        let (ok, pn) = rogue(fx.responder(), |sid| {
            prove_item(&p, &fx.secret, &fx.c, sid, &cred_i)
        });
        t.add(ok, pn);
    }
    t.rejected_all("binding ead3 other_policy");

    // A proof for another enrollment of the same role (another commitment).
    let mut t = Tally::default();
    for _ in 0..N {
        let (s2, c2) = enroll(&mut OsRng, ROLE);
        let (ok, p) = rogue(fx.responder(), |sid| {
            prove_item(&roles, &s2, &c2, sid, &cred_i)
        });
        t.add(ok, p);
    }
    t.rejected_all("binding ead3 other_commitment");

    // EAD_2: an owner-signed policy naming another gateway, sent anyway by this gateway.
    let mut t = Tally::default();
    for i in 0..N {
        let mut other = bytes(CRED_R);
        let n = other.len();
        other[(i * 5) % n] ^= 1 << (i % 8);
        let p = policy_for(&fx.o, &other, roles.clone(), 1);
        let gp = GatewayPolicy::unchecked(p.sign(&fx.o).unwrap(), p);
        let tr = handshake(fx.initiator(), fx.responder_with(gp), None, None);
        t.add_trial(tr.dev_sent_m3 || tr.gw_ok, &tr);
    }
    t.rejected_all("binding ead2 other_gateway");

    // EAD_2: a correct-looking policy for this gateway, signed by another owner.
    let mut t = Tally::default();
    for _ in 0..N {
        let mallory = OwnerKey::generate(&mut OsRng);
        let p = policy_for(&mallory, &bytes(CRED_R), roles.clone(), 1);
        let gp = GatewayPolicy::unchecked(p.sign(&mallory).unwrap(), p);
        let tr = handshake(fx.initiator(), fx.responder_with(gp), None, None);
        t.add_trial(tr.dev_sent_m3 || tr.gw_ok, &tr);
    }
    t.rejected_all("binding ead2 other_owner");

    // EAD_2: an older policy version after the device has seen a newer one.
    let mut t = Tally::default();
    for v in 1..=N as u64 {
        let mut versions = VersionStore::default();
        versions
            .check_and_update(&fx.o.id(), NETWORK, v + 1)
            .unwrap();
        let p = policy_for(&fx.o, &bytes(CRED_R), roles.clone(), v);
        let gp = GatewayPolicy::new(&fx.o.public(), p.sign(&fx.o).unwrap(), &bytes(CRED_R), NOW)
            .unwrap();
        let (a, mut b) = pair();
        let res = fx.responder_with(gp);
        let server = thread::spawn(move || {
            let r = catch_unwind(AssertUnwindSafe(|| run_responder(&mut b, &res).is_ok()));
            drop(b);
            r
        });
        let mut tap = Tap {
            inner: a,
            sent: vec![],
            rcvd: vec![],
            m1: None,
            m2: None,
            m3: None,
        };
        let ini = fx.initiator();
        let dev = catch_unwind(AssertUnwindSafe(|| {
            run_initiator(&mut tap, &ini, &mut versions).is_ok()
        }));
        let sent = tap.sent.len();
        drop(tap);
        let gw = server.join().unwrap();
        t.add(
            sent >= 2 || matches!(gw, Ok(true)),
            dev.is_err() || gw.is_err(),
        );
    }
    t.rejected_all("binding ead2 older_version");
}

// ---------------------------------------------------------------------------------------------
// 3. Invalid encodings at the API boundary

/// Signs `body` (kind, format, fields) exactly as the owner does, so malformed fields reach
/// the decoder behind a valid signature.
fn sign_raw(o: &OwnerKey, body: &[u8]) -> Vec<u8> {
    let sk = SigningKey::from_bytes(&o.to_bytes());
    let mut m = DST_SIGNATURE.to_vec();
    m.extend_from_slice(body);
    let mut w = body.to_vec();
    w.extend_from_slice(&sk.sign(&m).to_bytes());
    w
}

fn record_body(o: &OwnerKey, cred_len: u16, cred: &[u8], c: &[u8; 32]) -> Vec<u8> {
    let mut b = vec![1, 1];
    b.extend_from_slice(&o.id());
    b.extend_from_slice(&cred_len.to_be_bytes());
    b.extend_from_slice(cred);
    b.extend_from_slice(c);
    b.extend_from_slice(&LATER.to_be_bytes());
    b.extend_from_slice(&1u64.to_be_bytes());
    b
}

fn policy_body(o: &OwnerKey, count: u8, roles: &[u64]) -> Vec<u8> {
    let mut b = vec![2, 1];
    b.extend_from_slice(&o.id());
    b.extend_from_slice(&NETWORK.to_be_bytes());
    b.extend_from_slice(&gateway_id(&bytes(CRED_R)));
    b.extend_from_slice(&1u64.to_be_bytes());
    b.extend_from_slice(&LATER.to_be_bytes());
    b.push(count);
    for r in roles {
        b.extend_from_slice(&r.to_be_bytes());
    }
    b
}

fn revocation_body(o: &OwnerKey, count: u32, kids: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![3, 1];
    b.extend_from_slice(&o.id());
    b.extend_from_slice(&1u64.to_be_bytes());
    b.extend_from_slice(&NOW.to_be_bytes());
    b.extend_from_slice(&count.to_be_bytes());
    for k in kids {
        b.push(k.len() as u8);
        b.extend_from_slice(k);
    }
    b
}

fn quiet<T>(f: impl FnOnce() -> T) -> Result<T, ()> {
    catch_unwind(AssertUnwindSafe(f)).map_err(|_| ())
}

/// Counts a decoder call that must return `Err`.
fn expect_err<T, E>(t: &mut Tally, f: impl FnOnce() -> Result<T, E>) {
    match quiet(f) {
        Ok(r) => t.add(r.is_ok(), false),
        Err(()) => t.add(false, true),
    }
}

fn add_le(a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let s = a[i] as u16 + b[i] as u16 + carry;
        out[i] = s as u8;
        carry = s >> 8;
    }
    (carry == 0).then_some(out)
}

#[test]
fn invalid_encodings_are_rejected() {
    let fx = Fixture::new();
    let o = &fx.o;
    let pk = o.public();
    let cred_i = bytes(CRED_I);
    let mut rng = StdRng::seed_from_u64(SEED_ENC);

    // The raw signer reproduces the owner's encoding byte for byte (so the cases below differ
    // from a genuine object only in the field under test).
    let good_c = fx.c.compress().to_bytes();
    let good = record_body(o, cred_i.len() as u16, &cred_i, &good_c);
    assert_eq!(sign_raw(o, &good), record_wire(o, fx.c));
    assert!(DeviceRecord::verify(&pk, &sign_raw(o, &good)).is_ok());

    // -- Commitments: identity and non-canonical / invalid ristretto255 encodings.
    let p_le = {
        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        p
    };
    let mut bad_c: Vec<[u8; 32]> = vec![[0u8; 32], p_le, [0xff; 32]];
    let mut v = [0xffu8; 32];
    v[31] = 0x7f;
    bad_c.push(v); // 2^255 - 1 >= p
    let mut neg_one = [0u8; 32];
    neg_one[0] = 1; // field element 1 is "negative" (odd): never a ristretto encoding
    bad_c.push(neg_one);
    let mut hi = good_c;
    hi[31] |= 0x80; // high bit set on a valid encoding
    bad_c.push(hi);
    for k in 1..19u8 {
        // p + k for small k: non-canonical field elements
        let mut e = p_le;
        e[0] = e[0].wrapping_add(k);
        bad_c.push(e);
    }
    while bad_c.len() < 200 {
        let mut b = [0u8; 32];
        rng.fill_bytes(&mut b);
        if CompressedRistretto(b).decompress().is_none() {
            bad_c.push(b);
        }
    }
    let mut t_rec = Tally::default();
    let mut t_reg = Tally::default();
    for c in &bad_c {
        let wire = sign_raw(o, &record_body(o, cred_i.len() as u16, &cred_i, c));
        expect_err(&mut t_rec, || DeviceRecord::verify(&pk, &wire));
        let mut reg = Registry::default();
        expect_err(&mut t_reg, || reg.insert_signed(&pk, &wire, NOW));
    }
    t_rec.rejected_all("encoding commitment record_verify");
    t_reg.rejected_all("encoding commitment registry_insert");

    // The identity commitment at the proof API.
    let mut t = Tally::default();
    let id = RistrettoPoint::default();
    let roles = RolePolicy::first_n(N_ROLES).unwrap();
    let sid = [7u8; 32];
    let ctx = ProofContext {
        session_id: &sid,
        device_cred: &cred_i,
    };
    let good_proof = role_proof::prove(&mut OsRng, &roles, &fx.secret, &fx.c, &ctx).unwrap();
    expect_err(&mut t, || {
        role_proof::verify(&roles, &id, &ctx, &good_proof)
    });
    let zero = RoleSecret {
        role: 0,
        blind: curve25519_dalek::Scalar::ZERO,
    };
    expect_err(&mut t, || {
        role_proof::prove(
            &mut OsRng,
            &RolePolicy::new(vec![0, 1]).unwrap(),
            &zero,
            &id,
            &ctx,
        )
    });
    expect_err(&mut t, || {
        DeviceRecord {
            owner_id: o.id(),
            cred_i: cred_i.clone(),
            commitment: id,
            not_after: LATER,
            version: 1,
        }
        .sign(o)
    });
    t.rejected_all("encoding commitment identity_proof_api");

    // -- Owner public keys: small-order points, non-canonical and invalid encodings.
    let small_order = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ];
    let mut bad_pk: Vec<[u8; 32]> = Vec::new();
    for h in small_order {
        let b: [u8; 32] = hex::decode(h).unwrap().try_into().unwrap();
        let pt = CompressedEdwardsY(b).decompress().expect("on curve");
        assert!(pt.is_small_order(), "{h}");
        bad_pk.push(b);
    }
    // y = p + k (k = 0..18), both sign bits: non-canonical encodings.
    for k in 0..19u8 {
        for sign in [0u8, 0x80] {
            let mut e = p_le;
            e[0] = e[0].wrapping_add(k);
            e[31] |= sign;
            bad_pk.push(e);
        }
    }
    let mut not_on_curve = 0;
    while not_on_curve < 100 {
        let mut b = [0u8; 32];
        rng.fill_bytes(&mut b);
        if CompressedEdwardsY(b).decompress().is_none() {
            bad_pk.push(b);
            not_on_curve += 1;
        }
    }
    // KNOWN FINDING: `OwnerPublic::from_bytes` documents "only a canonical encoding", but
    // ed25519-dalek's `VerifyingKey::to_bytes` returns the bytes it was given, so its round-trip
    // check cannot see a non-canonical y (y >= p) of a valid, non-small-order point. Those are
    // counted as `known_noncanonical`; any other accepted encoding fails the test.
    let mut t = Tally::default();
    let mut known_noncanonical = 0;
    for b in &bad_pk {
        match quiet(|| OwnerPublic::from_bytes(b)) {
            Ok(Ok(_)) => {
                let pt = CompressedEdwardsY(*b)
                    .decompress()
                    .expect("accepted => on curve");
                assert!(
                    pt.compress().to_bytes() != *b && !pt.is_small_order(),
                    "unexpected accepted owner key {}",
                    hex::encode(b)
                );
                known_noncanonical += 1;
                t.add(true, false);
            }
            Ok(Err(_)) => t.add(false, false),
            Err(()) => t.add(false, true),
        }
    }
    println!(
        "encoding owner_key from_bytes cases={} accepted={} panics={} known_noncanonical={} \
         (small_order={} noncanonical_y={} not_on_curve={})",
        t.cases,
        t.accepted,
        t.panics,
        known_noncanonical,
        small_order.len(),
        19 * 2,
        not_on_curve
    );
    assert_eq!(t.panics, 0);
    assert_eq!(t.accepted, known_noncanonical);

    // -- Policy fields behind a valid signature.
    let mut bodies: Vec<Vec<u8>> = vec![
        policy_body(o, 0, &[]),
        policy_body(o, 17, &(1..=17).collect::<Vec<_>>()),
        policy_body(o, 255, &(1..=16).collect::<Vec<_>>()),
        policy_body(o, 4, &[1, 2, 3]),
        policy_body(o, 3, &[1, 2, 3, 4]),
        policy_body(o, 4, &[1, 1, 2, 3]),
        policy_body(o, 2, &[5, 5]),
        policy_body(o, 16, &[7; 16]),
    ];
    let good_pol = policy_body(o, 4, &[1, 2, 3, 4]);
    assert!(Policy::verify(&pk, &sign_raw(o, &good_pol)).is_ok());
    for kind in [0u8, 1, 3, 4, 0xff] {
        let mut b = good_pol.clone();
        b[0] = kind;
        bodies.push(b);
    }
    for fmt in [0u8, 2, 0xff] {
        let mut b = good_pol.clone();
        b[1] = fmt;
        bodies.push(b);
    }
    let mallory = OwnerKey::generate(&mut OsRng);
    bodies.push(policy_body(&mallory, 4, &[1, 2, 3, 4])); // names another owner
    for cut in 0..good_pol.len() {
        bodies.push(good_pol[..cut].to_vec());
    }
    for extra in 1..=8 {
        let mut b = good_pol.clone();
        b.extend(std::iter::repeat(0u8).take(extra));
        bodies.push(b);
    }
    let mut t = Tally::default();
    for b in &bodies {
        let wire = sign_raw(o, b);
        expect_err(&mut t, || Policy::verify(&pk, &wire));
    }
    // Signed by another owner but presented under this owner's key.
    let w = sign_raw(&mallory, &policy_body(o, 4, &[1, 2, 3, 4]));
    expect_err(&mut t, || Policy::verify(&pk, &w));
    t.rejected_all("encoding policy fields");

    // A valid policy that the gateway must not load: another gateway, or expired.
    let mut t = Tally::default();
    let other = policy_for(o, b"other", roles.clone(), 1).sign(o).unwrap();
    expect_err(&mut t, || {
        GatewayPolicy::new(&pk, other.clone(), &bytes(CRED_R), NOW)
    });
    let mut expired = policy_for(o, &bytes(CRED_R), roles.clone(), 1);
    expired.not_after = NOW - 1;
    let expired = expired.sign(o).unwrap();
    expect_err(&mut t, || {
        GatewayPolicy::new(&pk, expired.clone(), &bytes(CRED_R), NOW)
    });
    t.rejected_all("encoding policy gateway_load");

    // -- Device record and revocation list fields.
    let mut bodies: Vec<Vec<u8>> = vec![
        record_body(o, 0, &[], &good_c),
        record_body(
            o,
            (MAX_CRED_LEN + 1) as u16,
            &[0x41; MAX_CRED_LEN + 1],
            &good_c,
        ),
        record_body(o, cred_i.len() as u16 + 1, &cred_i, &good_c),
        record_body(o, cred_i.len() as u16 - 1, &cred_i, &good_c),
        record_body(o, u16::MAX, &cred_i, &good_c),
    ];
    for cut in 0..good.len() {
        bodies.push(good[..cut].to_vec());
    }
    for extra in 1..=8 {
        let mut b = good.clone();
        b.extend(std::iter::repeat(0u8).take(extra));
        bodies.push(b);
    }
    let mut t = Tally::default();
    for b in &bodies {
        let wire = sign_raw(o, b);
        expect_err(&mut t, || DeviceRecord::verify(&pk, &wire));
    }
    t.rejected_all("encoding record fields");

    let kids = vec![vec![0x01], vec![0x2b]];
    let good_rl = revocation_body(o, 2, &kids);
    assert!(RevocationList::verify(&pk, &sign_raw(o, &good_rl)).is_ok());
    let mut bodies: Vec<Vec<u8>> = vec![
        revocation_body(o, 1, &[vec![]]),
        revocation_body(o, 1, &[vec![9; MAX_KID_LEN + 1]]),
        revocation_body(o, 2, &[vec![0x2b], vec![0x01]]),
        revocation_body(o, 2, &[vec![0x2b], vec![0x2b]]),
        revocation_body(o, 3, &kids),
        revocation_body(o, 1, &kids),
        revocation_body(o, u32::MAX, &kids),
        revocation_body(o, u32::MAX, &[]),
    ];
    for cut in 0..good_rl.len() {
        bodies.push(good_rl[..cut].to_vec());
    }
    for extra in 1..=8 {
        let mut b = good_rl.clone();
        b.extend(std::iter::repeat(0u8).take(extra));
        bodies.push(b);
    }
    let mut t = Tally::default();
    for b in &bodies {
        let wire = sign_raw(o, b);
        expect_err(&mut t, || RevocationList::verify(&pk, &wire));
    }
    t.rejected_all("encoding revocation fields");

    // -- EAD item encodings (label, criticality, CBOR bstr header).
    let item = |label: u16, crit: bool, v: &[u8]| EADItem {
        label,
        is_critical: crit,
        value: Some(EdhocMessageBuffer::new_from_slice(v).unwrap()),
    };
    let pol_wire = fx.gp.wire().to_vec();
    let mut good2 = vec![0x58, pol_wire.len() as u8];
    good2.extend_from_slice(&pol_wire);
    assert_eq!(
        decode_ead2(&item(EAD_LABEL_POLICY, true, &good2)).unwrap(),
        pol_wire
    );
    let mut values: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x40 | 5],
        vec![0x58, 3, 1, 2, 3],    // non-minimal 1-byte length
        vec![0x59, 0, 3, 1, 2, 3], // non-minimal 2-byte length
        vec![0x5a, 0, 0, 0, 1, 0],
        vec![0x5f, 0x41, 0, 0xff], // indefinite length
        vec![0x60],
        vec![0x00],
        vec![0x58],
        vec![0x59, 0x01],
    ];
    let mut long = vec![0x59, 0x00, 0xff];
    long.extend(vec![0u8; 255]);
    values.push(long);
    for d in [-1i32, 1] {
        let mut v = good2.clone();
        v[1] = (v[1] as i32 + d) as u8;
        values.push(v);
    }
    let mut t = Tally::default();
    for v in &values {
        let it = item(EAD_LABEL_POLICY, true, v);
        expect_err(&mut t, || decode_ead2(&it));
        let it = item(EAD_LABEL_ROLE_PROOF, true, v);
        expect_err(&mut t, || decode_ead3(&it));
    }
    for (label, crit) in [
        (EAD_LABEL_POLICY, false),
        (EAD_LABEL_ROLE_PROOF, true),
        (0, true),
        (21, true),
    ] {
        let it = item(label, crit, &good2);
        expect_err(&mut t, || decode_ead2(&it));
    }
    let none = EADItem {
        label: EAD_LABEL_POLICY,
        is_critical: true,
        value: None,
    };
    expect_err(&mut t, || decode_ead2(&none));
    t.rejected_all("encoding ead_item decode");

    // -- Proof scalars: non-canonical values in every slot, and wrong lengths.
    // l = 2^252 + 27742317777372353535851937790883648493, little-endian.
    let l: [u8; 32] =
        hex::decode("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(
        curve25519_dalek::Scalar::from_canonical_bytes(l)
            .is_none()
            .unwrap_u8(),
        1
    );
    let mut lm1 = l;
    lm1[0] -= 1;
    assert_eq!(
        curve25519_dalek::Scalar::from_canonical_bytes(lm1)
            .is_some()
            .unwrap_u8(),
        1
    );
    let mut t = Tally::default();
    for slot in 0..2 * N_ROLES {
        let orig: [u8; 32] = good_proof[slot * SCALAR_LEN..(slot + 1) * SCALAR_LEN]
            .try_into()
            .unwrap();
        let mut one = [0u8; 32];
        one[0] = 1;
        let mut top = orig;
        top[31] |= 0x80;
        let mut cands = vec![l, add_le(&l, &one).unwrap(), [0xff; 32], p_le, top];
        if let Some(x) = add_le(&orig, &l) {
            cands.push(x); // same residue, non-reduced
        }
        for cand in cands {
            let mut bad = good_proof.clone();
            bad[slot * SCALAR_LEN..(slot + 1) * SCALAR_LEN].copy_from_slice(&cand);
            match quiet(|| role_proof::verify(&roles, &fx.c, &ctx, &bad)) {
                Ok(r) => {
                    assert_eq!(r, Err(ProofError::NonCanonicalScalar), "slot {slot}");
                    t.add(false, false)
                }
                Err(()) => t.add(false, true),
            }
        }
    }
    t.rejected_all("encoding proof noncanonical_scalar");
    let mut t = Tally::default();
    for len in [
        0,
        1,
        32,
        63,
        64 * N_ROLES - 1,
        64 * N_ROLES + 1,
        64 * N_ROLES + 64,
        64 * 64,
    ] {
        let bad = vec![0u8; len];
        expect_err(&mut t, || role_proof::verify(&roles, &fx.c, &ctx, &bad));
    }
    let zeros = vec![0u8; 64 * N_ROLES];
    expect_err(&mut t, || role_proof::verify(&roles, &fx.c, &ctx, &zeros));
    t.rejected_all("encoding proof length_or_zero");

    // Non-canonical scalars through EDHOC (rogue device), one per slot.
    let mut t = Tally::default();
    for slot in 0..2 * N_ROLES {
        let (ok, p) = rogue(fx.responder(), |sid| {
            let ctx = ProofContext {
                session_id: sid,
                device_cred: &cred_i,
            };
            let mut proof = role_proof::prove(&mut OsRng, &roles, &fx.secret, &fx.c, &ctx).unwrap();
            let s: [u8; 32] = proof[slot * 32..slot * 32 + 32].try_into().unwrap();
            proof[slot * 32..slot * 32 + 32].copy_from_slice(&add_le(&s, &l).unwrap_or(l));
            Some(encode_ead3(&proof).unwrap())
        });
        t.add(ok, p);
    }
    t.rejected_all("encoding proof edhoc_noncanonical_scalar");
    let _ = MAX_POLICY_ROLES;
}

// ---------------------------------------------------------------------------------------------
// 4. Re-proof message mutation

struct Admitted {
    dev: DeviceSession,
    gw: GatewaySession,
}

fn login(fx: &Fixture) -> Admitted {
    let (mut a, mut b) = pair();
    let res = fx.responder();
    let server = thread::spawn(move || run_responder_session(&mut b, &res).map(|(_, s)| s));
    let (_, dev) =
        run_initiator_session(&mut a, &fx.initiator(), &mut VersionStore::default()).unwrap();
    let gw = server.join().unwrap().unwrap();
    Admitted { dev, gw }
}

#[test]
fn mutated_reproof_messages_are_rejected() {
    let fx = Fixture::new();
    let cl = fx.claim();
    let mut adm = login(&fx);
    let mut rng = StdRng::seed_from_u64(SEED_M3 ^ 0xabcd);

    // Control.
    let mut t = Tally::default();
    for _ in 0..5 {
        let req = adm.gw.request().unwrap();
        let (resp, _) = adm.dev.answer(&req, &cl).unwrap();
        t.add(adm.gw.check_response(&resp).is_ok(), false);
    }
    t.accepted_all("reproof control");

    // REPROVE_REQ to the device: a mutated request must be refused and must not advance the
    // device's counter.
    let req_muts: Vec<(&str, Vec<Mutation>)> = vec![
        ("bitflip", bit_flips(REPROVE_REQ_LEN)),
        ("truncate", truncations(REPROVE_REQ_LEN)),
        ("append", appends(&mut rng)),
    ];
    for (cat, muts) in &req_muts {
        let mut t = Tally::default();
        for m in muts {
            let req = adm.gw.request().unwrap();
            let before = adm.dev.last_counter();
            let bad = m.apply(&req);
            match quiet(|| adm.dev.answer(&bad, &cl)) {
                Ok(r) => t.add(r.is_ok() || adm.dev.last_counter() != before, false),
                Err(()) => t.add(false, true),
            }
        }
        t.rejected_all(&format!("reproof req {cat}"));
    }

    // REPROVE_RESP to the gateway.
    let resp_len = reprove_resp_len(N_ROLES);
    let resp_muts: Vec<(&str, Vec<Mutation>)> = vec![
        ("bitflip", bit_flips(resp_len)),
        ("truncate", truncations(resp_len)),
        ("append", appends(&mut rng)),
    ];
    for (cat, muts) in &resp_muts {
        let mut t = Tally::default();
        for m in muts {
            let req = adm.gw.request().unwrap();
            let (resp, _) = adm.dev.answer(&req, &cl).unwrap();
            assert_eq!(resp.len(), resp_len);
            let bad = m.apply(&resp);
            match quiet(|| adm.gw.check_response(&bad)) {
                Ok(r) => t.add(r.is_ok(), false),
                Err(()) => t.add(false, true),
            }
        }
        t.rejected_all(&format!("reproof resp {cat}"));
    }

    // Replays: an answered request again, and an old response to a new request.
    let mut t = Tally::default();
    for _ in 0..10 {
        let req = adm.gw.request().unwrap();
        let (resp, _) = adm.dev.answer(&req, &cl).unwrap();
        expect_err(&mut t, || adm.dev.answer(&req, &cl));
        let _ = adm.gw.request().unwrap();
        expect_err(&mut t, || adm.gw.check_response(&resp));
    }
    t.rejected_all("reproof replay");

    // The session still works after all of the above.
    let mut t = Tally::default();
    let req = adm.gw.request().unwrap();
    let (resp, _) = adm.dev.answer(&req, &cl).unwrap();
    t.add(adm.gw.check_response(&resp).is_ok(), false);
    t.accepted_all("reproof control_after");
}

// ---------------------------------------------------------------------------------------------
// 5. Framed reader

/// Byte stream that serves `data` once, then EOF.
struct Script(std::io::Cursor<Vec<u8>>, Vec<u8>);
impl io::Read for Script {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}
impl io::Write for Script {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.1.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn framed_reader_rejects_bad_frames() {
    let mut t = Tally::default();
    let mut cases: Vec<Vec<u8>> = vec![vec![], vec![0x00], vec![0xff, 0xff], vec![0x10, 0x01]];
    for len in [1u16, 100, 4096] {
        let mut v = len.to_be_bytes().to_vec();
        v.extend(vec![0u8; len as usize - 1]); // one byte short
        cases.push(v);
    }
    for len in (MAX_FRAME as u16 + 1)..=(MAX_FRAME as u16 + 16) {
        let mut v = len.to_be_bytes().to_vec();
        v.extend(vec![0u8; len as usize]);
        cases.push(v);
    }
    for c in &cases {
        let mut f = Framed(Script(io::Cursor::new(c.clone()), vec![]));
        expect_err(&mut t, || f.recv());
    }
    // Sending an oversized frame is refused too.
    let mut f = Framed(Script(io::Cursor::new(vec![]), vec![]));
    expect_err(&mut t, || f.send(&vec![0u8; MAX_FRAME + 1]));
    t.rejected_all("framed recv_bad_frames");
}
