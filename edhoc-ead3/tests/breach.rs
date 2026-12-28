//! E11 (design §5): breach test. Everything a gateway and the coordination service store for
//! authorization is assumed leaked: the owner's public key, every owner-signed device record
//! (CRED_I + commitment C), every policy, every revocation list, and the role proofs of recorded
//! logins as a gateway would log them after decryption (worst case). Plus, for part (c), the
//! gateway's own EDHOC private key.
//!
//! (a) With that data, no attempt produces a message_3 the gateway accepts for an enrolled
//!     device, and the coordination service can't forge, un-revoke or roll back owner objects.
//! (b) Sanity check (NOT the proof, which is docs/role-privacy.md): simple distinguishers that
//!     guess a device's role from its commitment or from recorded proofs do no better than
//!     chance; the same distinguishers do find deliberately planted leaks (positive controls).
//! (c) What a breach does expose: the gateway's EDHOC key lets an attacker impersonate that
//!     gateway to devices until the owner rotates it and devices have seen the newer policy.
//!
//! Every test prints `E11 ...` lines with exact counts; run with `--nocapture` to save them.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use lakers::{
    credential_check_or_fetch, Credential, CredentialTransfer, EDHOCMethod, EDHOCSuite,
    EdhocInitiator, EdhocMessageBuffer,
};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use rand::rngs::OsRng;
use rand::Rng;
use std::io;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;
use zk_ead3::flow::*;
use zk_ead3::owner::{
    gateway_id, DeviceRecord, OwnerError, OwnerKey, OwnerPublic, Policy, RevocationList,
};
use zk_ead3::role_proof::{self, enroll, ProofContext, RolePolicy, RoleSecret};
use zk_ead3::testkeys::*;

const NOW: u64 = 1_800_000_000;
const LATER: u64 = NOW + 365 * 86_400;
const NETWORK: u64 = 7;

// ---------------------------------------------------------------- plumbing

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

/// A CCS credential (same layout as the RFC 9529 CRED_R) for a fresh P-256 key with `kid`.
fn fresh_cred(kid: &[u8]) -> ([u8; 32], Vec<u8>) {
    assert!(!kid.is_empty() && kid.len() < 24);
    let sk = p256::SecretKey::random(&mut OsRng);
    let pt = sk.public_key().to_encoded_point(false);
    let mut c = vec![0xA2, 0x02, 0x60, 0x08, 0xA1, 0x01, 0xA5, 0x01, 0x02, 0x02];
    c.push(0x40 | kid.len() as u8);
    c.extend_from_slice(kid);
    c.extend_from_slice(&[0x20, 0x01, 0x21, 0x58, 0x20]);
    c.extend_from_slice(pt.x().unwrap());
    c.extend_from_slice(&[0x22, 0x58, 0x20]);
    c.extend_from_slice(pt.y().unwrap());
    (sk.to_bytes().into(), c)
}

fn raw_kid(cred: &[u8]) -> Vec<u8> {
    Credential::parse_ccs(cred)
        .unwrap()
        .kid
        .unwrap()
        .as_slice()
        .to_vec()
}

struct Device {
    i: [u8; 32],
    cred_i: Vec<u8>,
    secret: RoleSecret,
    c: RistrettoPoint,
}

/// One owner, one gateway (the RFC 9529 test CRED_R), enrolled devices with fresh keys and
/// 2-byte kids, roles 1..=4 in turn, the last device revoked.
struct World {
    owner: OwnerKey,
    devices: Vec<Device>,
    roles: RolePolicy,
    policy_wire: Vec<u8>,
    records: Vec<Vec<u8>>,
    revocation_wire: Vec<u8>,
}

impl World {
    fn new(n_devices: usize, n_roles: usize) -> Self {
        let owner = OwnerKey::generate(&mut OsRng);
        let roles = RolePolicy::first_n(n_roles).unwrap();
        let mut devices = Vec::new();
        let mut records = Vec::new();
        for d in 0..n_devices {
            let (i, cred_i) = fresh_cred(&(0x0100 + d as u16).to_be_bytes());
            let role = roles.roles()[d % n_roles];
            let (secret, c) = enroll(&mut OsRng, role);
            records.push(
                DeviceRecord {
                    owner_id: owner.id(),
                    cred_i: cred_i.clone(),
                    commitment: c,
                    not_after: LATER,
                    version: 1,
                }
                .sign(&owner)
                .unwrap(),
            );
            devices.push(Device {
                i,
                cred_i,
                secret,
                c,
            });
        }
        let policy_wire = Policy {
            owner_id: owner.id(),
            network_id: NETWORK,
            gateway: gateway_id(&bytes(CRED_R)),
            version: 1,
            not_after: LATER,
            roles: roles.clone(),
        }
        .sign(&owner)
        .unwrap();
        let revoked = vec![raw_kid(&devices[n_devices - 1].cred_i)];
        let revocation_wire = RevocationList::new(owner.id(), 2, NOW - 60, revoked)
            .sign(&owner)
            .unwrap();
        Self {
            owner,
            devices,
            roles,
            policy_wire,
            records,
            revocation_wire,
        }
    }

    fn pubkey(&self) -> OwnerPublic {
        self.owner.public()
    }

    /// The real gateway, built only from the (leakable) public objects plus its own key.
    fn gateway(&self) -> ResponderConfig {
        let mut reg = Registry::default();
        for r in &self.records {
            reg.insert_signed(&self.pubkey(), r, NOW).unwrap();
        }
        reg.set_revocation_list(&self.pubkey(), &self.revocation_wire, NOW)
            .unwrap();
        ResponderConfig {
            policy: Some(
                GatewayPolicy::new(
                    &self.pubkey(),
                    self.policy_wire.clone(),
                    &bytes(CRED_R),
                    NOW,
                )
                .unwrap(),
            ),
            now: Some(NOW),
            max_revocation_age: Some(86_400),
            ..ResponderConfig::plain(key(R), bytes(CRED_R), reg)
        }
    }

    /// Everything the gateway and the coordination service hold for authorization, as bytes.
    fn dump(&self) -> Vec<u8> {
        let mut d = self.pubkey().to_bytes().to_vec();
        d.extend_from_slice(&self.policy_wire);
        d.extend_from_slice(&self.revocation_wire);
        for r in &self.records {
            d.extend_from_slice(r);
        }
        d
    }

    fn enrolled(&self) -> &[Device] {
        // The last device is revoked; attacks target the others.
        &self.devices[..self.devices.len() - 1]
    }
}

/// What a device-side attempt sent, as the gateway would record it (proof: after decryption).
#[derive(Clone)]
struct Recorded {
    m1: Vec<u8>,
    m3: Vec<u8>,
    proof: Option<Vec<u8>>,
}

/// A hand-driven initiator against the real gateway: EDHOC with private key `i` and identity
/// `cred_i` (kid sent by reference), EAD_3 computed by `ead3` from the session id of this
/// session. The policy in EAD_2 is not checked (the attacker doesn't care).
fn attempt(
    gw: ResponderConfig,
    i: [u8; 32],
    cred_i: &[u8],
    ead3: impl FnOnce(&[u8; 32]) -> Option<Vec<u8>>,
) -> (Result<ResponderReport, FlowError>, Recorded) {
    let (mut a, mut b) = pair();
    let server = thread::spawn(move || {
        let r = run_responder(&mut b, &gw);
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
    let cred_r = credential_check_or_fetch(
        Some(Credential::parse_ccs(&bytes(CRED_R)).unwrap()),
        id_cred_r,
    )
    .unwrap();
    ini.set_identity(i, Credential::parse_ccs(cred_i).unwrap())
        .unwrap();
    let ini = ini.verify_message_2(cred_r).unwrap();
    let sid = role_proof::session_id(m1.as_slice(), &m2_raw);
    let proof = ead3(&sid);
    let item = proof.as_ref().map(|p| encode_ead3(p).unwrap());
    let (_, m3, _) = ini
        .prepare_message_3(CredentialTransfer::ByReference, &item)
        .unwrap();
    a.send(m3.as_slice()).unwrap();
    let _ = a.recv(); // message_4 if admitted
    drop(a);
    let rec = Recorded {
        m1: m1.as_slice().to_vec(),
        m3: m3.as_slice().to_vec(),
        proof,
    };
    (server.join().unwrap(), rec)
}

/// Sends recorded raw messages: message_1, then (whatever message_2 comes back) message_3.
fn raw_replay(gw: ResponderConfig, m1: &[u8], m3: &[u8]) -> Result<ResponderReport, FlowError> {
    let (mut a, mut b) = pair();
    let server = thread::spawn(move || {
        let r = run_responder(&mut b, &gw);
        drop(b);
        r
    });
    a.send(m1).unwrap();
    let _fresh_m2 = a.recv().unwrap();
    a.send(m3).unwrap();
    let _ = a.recv();
    drop(a);
    server.join().unwrap()
}

fn honest_proof(w: &World, d: &Device, sid: &[u8; 32]) -> Vec<u8> {
    let ctx = ProofContext {
        session_id: sid,
        device_cred: &d.cred_i,
    };
    role_proof::prove(&mut OsRng, &w.roles, &d.secret, &d.c, &ctx).unwrap()
}

fn random_canonical_proof(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 * n);
    for _ in 0..2 * n {
        out.extend_from_slice(role_proof::random_scalar(&mut OsRng).as_bytes());
    }
    out
}

// ---------------------------------------------------------------- (a) no login from leaked data

#[test]
fn breach_a_dump_holds_no_device_secret() {
    let w = World::new(8, 4);
    let dump = w.dump();
    let mut checked = 0;
    for d in &w.devices {
        for secret in [&d.i[..], d.secret.blind.as_bytes()] {
            assert!(
                !dump.windows(32).any(|win| win == secret),
                "a device secret appears in the dump"
            );
            checked += 1;
        }
    }
    println!(
        "E11 a dump: {} bytes ({} records, 1 policy, 1 revocation list, owner public key); \
         {checked} device secrets (EDHOC private keys and blinds) searched, 0 found",
        dump.len(),
        w.records.len()
    );
}

#[test]
fn breach_a_no_message_3_from_leaked_data() {
    for n_roles in [2usize, 4] {
        let w = World::new(6, n_roles);
        let mut tried = 0usize;
        let mut accepted = 0usize;
        let mut control_ok = 0usize;
        let mut tally = |r: &Result<ResponderReport, FlowError>, tried: &mut usize| {
            *tried += 1;
            if r.is_ok() {
                accepted += 1;
            }
        };

        for d in w.enrolled() {
            // Positive control: the real device (its EDHOC key and its (r, b)) through the same
            // harness is admitted. Its proof and messages are what a breached gateway recorded.
            let (r, recorded) = attempt(w.gateway(), d.i, &d.cred_i, |sid| {
                Some(honest_proof(&w, d, sid))
            });
            assert!(r.is_ok(), "control: {r:?}");
            control_ok += 1;
            let old_proof = recorded.proof.clone().unwrap();

            // 1. Replay the recorded message_1 and message_3 into a new session.
            let r = raw_replay(w.gateway(), &recorded.m1, &recorded.m3);
            assert!(r.is_err());
            tally(&r, &mut tried);

            // 2. Re-sign with a fresh key: claim the device's kid (its CRED_I from the record)
            //    but authenticate with a fresh P-256 key, carrying the recorded proof.
            let (fresh_i, _) = fresh_cred(&[0x77]);
            let (r, _) = attempt(w.gateway(), fresh_i, &d.cred_i, |_| Some(old_proof.clone()));
            assert!(
                matches!(r, Err(FlowError::Edhoc(_))),
                "fresh key, recorded proof: {r:?}"
            );
            tally(&r, &mut tried);

            // 3. Same, with a proof made fresh for this session from data in the dump: the
            //    commitment used as if it were the blind, for every role of the policy.
            for &guess in w.roles.roles() {
                let blind = Scalar::from_bytes_mod_order(d.c.compress().to_bytes());
                let fake = RoleSecret { role: guess, blind };
                let fake_c = role_proof::commit(guess, &blind);
                let (r, _) = attempt(w.gateway(), fresh_i, &d.cred_i, |sid| {
                    let ctx = ProofContext {
                        session_id: sid,
                        device_cred: &d.cred_i,
                    };
                    Some(role_proof::prove(&mut OsRng, &w.roles, &fake, &fake_c, &ctx).unwrap())
                });
                assert!(r.is_err());
                tally(&r, &mut tried);
            }

            // 4. A new credential with a kid of its own: not enrolled.
            let (own_i, own_cred) = fresh_cred(&[0x0F, 0xEE]);
            let (r, _) = attempt(w.gateway(), own_i, &own_cred, |_| Some(old_proof.clone()));
            assert!(
                matches!(r, Err(FlowError::Rejected("unknown device"))),
                "{r:?}"
            );
            tally(&r, &mut tried);
        }
        println!(
            "E11 a login n_roles={n_roles}: positive controls admitted {control_ok}/{}; \
             attempts with breach data only (no device key): {tried}, accepted {accepted}",
            w.enrolled().len()
        );
        assert_eq!(accepted, 0);
    }
}

/// Beyond the breach: even an attacker who ALSO has a device's EDHOC private key (so MAC_3
/// passes) but not its (r, b) can't get past the role proof with anything from the dump.
#[test]
fn breach_a_role_proof_holds_even_with_device_edhoc_key() {
    for n_roles in [2usize, 4] {
        let w = World::new(6, n_roles);
        let mut tried = 0usize;
        let mut accepted = 0usize;
        let mut by_kind = std::collections::BTreeMap::<&str, (usize, usize)>::new();
        let mut note = |kind: &'static str, r: &Result<ResponderReport, FlowError>| {
            let e = by_kind.entry(kind).or_default();
            e.0 += 1;
            if r.is_ok() {
                e.1 += 1;
            }
        };

        // Recorded proofs from earlier logins of every enrolled device.
        let mut recorded = Vec::new();
        for d in w.enrolled() {
            for _ in 0..3 {
                let (r, rec) = attempt(w.gateway(), d.i, &d.cred_i, |sid| {
                    Some(honest_proof(&w, d, sid))
                });
                assert!(r.is_ok(), "control: {r:?}");
                recorded.push(rec.proof.unwrap());
            }
        }
        let controls = recorded.len();

        for (di, d) in w.enrolled().iter().enumerate() {
            // 1. Replay each recorded proof (this device's and every other device's).
            for p in &recorded {
                let (r, _) = attempt(w.gateway(), d.i, &d.cred_i, |_| Some(p.clone()));
                assert!(matches!(r, Err(FlowError::Proof(_))), "replay: {r:?}");
                note("replay recorded proof", &r);
            }
            for &guess in w.roles.roles() {
                // 2. The commitment as if it were the blind (two readings of its bytes).
                let cb = d.c.compress().to_bytes();
                let mut wide = [0u8; 64];
                wide[..32].copy_from_slice(&cb);
                wide[32..].copy_from_slice(&cb);
                for blind in [
                    Scalar::from_bytes_mod_order(cb),
                    Scalar::from_bytes_mod_order_wide(&wide),
                ] {
                    let fake = RoleSecret { role: guess, blind };
                    let fake_c = role_proof::commit(guess, &blind);
                    let (r, _) = attempt(w.gateway(), d.i, &d.cred_i, |sid| {
                        let ctx = ProofContext {
                            session_id: sid,
                            device_cred: &d.cred_i,
                        };
                        Some(role_proof::prove(&mut OsRng, &w.roles, &fake, &fake_c, &ctx).unwrap())
                    });
                    assert!(matches!(r, Err(FlowError::Proof(_))), "{r:?}");
                    note("commitment used as secret", &r);
                }
                // 3. A guessed role with a fresh blind of the attacker's own (a valid proof,
                //    but for another commitment).
                let (fake, fake_c) = enroll(&mut OsRng, guess);
                let (r, _) = attempt(w.gateway(), d.i, &d.cred_i, |sid| {
                    let ctx = ProofContext {
                        session_id: sid,
                        device_cred: &d.cred_i,
                    };
                    Some(role_proof::prove(&mut OsRng, &w.roles, &fake, &fake_c, &ctx).unwrap())
                });
                assert!(matches!(r, Err(FlowError::Proof(_))), "{r:?}");
                note("proof for guessed role, own blind", &r);
            }
            // 4. Random canonical scalars of the right length.
            for _ in 0..4 {
                let (r, _) = attempt(w.gateway(), d.i, &d.cred_i, |_| {
                    Some(random_canonical_proof(n_roles))
                });
                assert!(matches!(r, Err(FlowError::Proof(_))), "{r:?}");
                note("random proof", &r);
            }
            // 5. Another enrolled device's proof for this very session (moved across devices).
            let other = &w.enrolled()[(di + 1) % w.enrolled().len()];
            let (r, _) = attempt(w.gateway(), d.i, &d.cred_i, |sid| {
                Some(honest_proof(&w, other, sid))
            });
            assert!(matches!(r, Err(FlowError::Proof(_))), "{r:?}");
            note("other device's fresh proof", &r);
            // 6. No proof.
            let (r, _) = attempt(w.gateway(), d.i, &d.cred_i, |_| None);
            assert!(r.is_err());
            note("no proof", &r);
        }
        for (kind, (t, a)) in &by_kind {
            println!("E11 a proof-layer n_roles={n_roles}: {kind}: {t} attempts, {a} accepted");
            tried += t;
            accepted += a;
        }
        println!(
            "E11 a proof-layer n_roles={n_roles}: positive controls admitted {controls}/{controls}; \
             total {tried} attempts, {accepted} accepted"
        );
        assert_eq!(accepted, 0);
    }
}

/// The coordination service (or a breached gateway's store) can't change owner objects: it
/// can't install a forged or re-signed record, un-revoke a device, roll back a revocation list,
/// or have the gateway send a forged policy.
#[test]
fn breach_a_owner_objects_cannot_be_forged_or_rolled_back() {
    let w = World::new(4, 2);
    let opub = w.pubkey();
    let mut tried = 0usize;

    // Re-signed record (attacker's own owner key), own credential and commitment.
    let rogue = OwnerKey::generate(&mut OsRng);
    let (_, own_cred) = fresh_cred(&[0x0E, 0xEE]);
    let (_, own_c) = enroll(&mut OsRng, 1);
    let resigned = DeviceRecord {
        owner_id: rogue.id(),
        cred_i: own_cred.clone(),
        commitment: own_c,
        not_after: LATER,
        version: 1,
    }
    .sign(&rogue)
    .unwrap();
    let mut reg = Registry::default();
    assert!(reg.insert_signed(&opub, &resigned, NOW).is_err());
    tried += 1;
    // Re-signed with the rogue key but claiming the real owner's id.
    let mut claimed = resigned.clone();
    claimed[2..10].copy_from_slice(&w.owner.id());
    assert!(reg.insert_signed(&opub, &claimed, NOW).is_err());
    tried += 1;
    // A real record with its commitment swapped for one whose opening the attacker knows.
    let mut swapped = w.records[0].clone();
    let cred_len = u16::from_be_bytes([swapped[10], swapped[11]]) as usize;
    let c_at = 12 + cred_len;
    swapped[c_at..c_at + 32].copy_from_slice(own_c.compress().as_bytes());
    assert!(matches!(
        reg.insert_signed(&opub, &swapped, NOW),
        Err(FlowError::Owner(OwnerError::BadSignature))
    ));
    tried += 1;
    // The same record with a higher version, re-signed by the rogue key.
    let rec = DeviceRecord::verify(&opub, &w.records[0]).unwrap();
    let bumped = DeviceRecord {
        owner_id: rogue.id(),
        version: 9,
        commitment: own_c,
        ..rec
    }
    .sign(&rogue)
    .unwrap();
    assert!(reg.insert_signed(&opub, &bumped, NOW).is_err());
    tried += 1;
    assert!(reg.is_empty());

    // Un-revoking: a list without the revoked kid, re-signed by the rogue key.
    let mut reg = Registry::default();
    reg.set_revocation_list(&opub, &w.revocation_wire, NOW)
        .unwrap();
    let empty = RevocationList::new(w.owner.id(), 3, NOW, vec![]);
    let forged = RevocationList {
        owner_id: rogue.id(),
        ..empty.clone()
    }
    .sign(&rogue)
    .unwrap();
    assert!(reg.set_revocation_list(&opub, &forged, NOW).is_err());
    tried += 1;
    // Rolling back to an older, genuinely signed list (sequence 1, before the revocation).
    let older = RevocationList::new(w.owner.id(), 1, NOW - 3600, vec![])
        .sign(&w.owner)
        .unwrap();
    assert!(matches!(
        reg.set_revocation_list(&opub, &older, NOW),
        Err(FlowError::Rejected("revocation list not newer"))
    ));
    tried += 1;
    // Replaying the same list again.
    assert!(reg
        .set_revocation_list(&opub, &w.revocation_wire, NOW)
        .is_err());
    tried += 1;

    // A forged policy (one role only, to learn a role exactly) signed by the rogue key.
    let one = Policy {
        owner_id: w.owner.id(),
        network_id: NETWORK,
        gateway: gateway_id(&bytes(CRED_R)),
        version: 2,
        not_after: LATER,
        roles: RolePolicy::first_n(1).unwrap(),
    };
    let forged_pol = Policy {
        owner_id: rogue.id(),
        ..one
    }
    .sign(&rogue)
    .unwrap();
    assert!(GatewayPolicy::new(&opub, forged_pol, &bytes(CRED_R), NOW).is_err());
    tried += 1;

    // And the revoked device itself (holding all its secrets) is still refused.
    let gw = w.gateway();
    let d = &w.devices[w.devices.len() - 1];
    let (r, _) = attempt(gw, d.i, &d.cred_i, |sid| Some(honest_proof(&w, d, sid)));
    assert!(
        matches!(r, Err(FlowError::Rejected("device revoked"))),
        "{r:?}"
    );
    tried += 1;
    println!("E11 a owner objects: {tried} forgery/rollback attempts, 0 accepted");
}

// ---------------------------------------------------------------- (b) roles independent of data

/// Bits of `b`, least significant first per byte.
fn bit(b: &[u8], j: usize) -> bool {
    (b[j / 8] >> (j % 8)) & 1 == 1
}

/// Bernoulli naive Bayes over every bit of the feature bytes (Laplace smoothing). Trained on
/// `train`, returns how many of `test` it classifies correctly. Ties go to the lowest class.
fn naive_bayes(train: &[(Vec<u8>, usize)], test: &[(Vec<u8>, usize)], k: usize) -> usize {
    let nbits = train[0].0.len() * 8;
    let mut ones = vec![vec![0u32; nbits]; k];
    let mut tot = vec![0u32; k];
    for (x, y) in train {
        tot[*y] += 1;
        for (j, o) in ones[*y].iter_mut().enumerate() {
            if bit(x, j) {
                *o += 1;
            }
        }
    }
    let l1: Vec<Vec<f64>> = (0..k)
        .map(|c| {
            (0..nbits)
                .map(|j| ((ones[c][j] as f64 + 1.0) / (tot[c] as f64 + 2.0)).ln())
                .collect()
        })
        .collect();
    let l0: Vec<Vec<f64>> = (0..k)
        .map(|c| {
            (0..nbits)
                .map(|j| ((tot[c] - ones[c][j]) as f64 + 1.0) / (tot[c] as f64 + 2.0))
                .map(f64::ln)
                .collect()
        })
        .collect();
    let mut correct = 0;
    for (x, y) in test {
        let mut best = (f64::NEG_INFINITY, 0);
        for c in 0..k {
            let s: f64 = (0..nbits)
                .map(|j| if bit(x, j) { l1[c][j] } else { l0[c][j] })
                .sum();
            if s > best.0 {
                best = (s, c);
            }
        }
        if best.1 == *y {
            correct += 1;
        }
    }
    correct
}

/// Guess role index = branch with the largest challenge `c_i` (or, `use_s`, response `s_i`),
/// comparing the scalars as little-endian integers: an implementation that put the true branch's
/// computed values somewhere detectable would fail this. Untrained.
fn argmax_branch(test: &[(Vec<u8>, usize)], k: usize, offset: usize, use_s: bool) -> usize {
    let mut correct = 0;
    for (x, y) in test {
        let proof = &x[offset..];
        let base = if use_s { 32 * k } else { 0 };
        let key = |i: usize| {
            let mut v = proof[base + 32 * i..base + 32 * i + 32].to_vec();
            v.reverse();
            v
        };
        let guess = (0..k).max_by_key(|&i| key(i)).unwrap();
        if guess == *y {
            correct += 1;
        }
    }
    correct
}

/// Wilson score interval, 95%.
fn wilson(correct: usize, n: usize) -> (f64, f64) {
    let z = 1.959_963_984_540_054_f64;
    let p = correct as f64 / n as f64;
    let n = n as f64;
    let d = 1.0 + z * z / n;
    let c = (p + z * z / (2.0 * n)) / d;
    let h = z * ((p * (1.0 - p) / n) + z * z / (4.0 * n * n)).sqrt() / d;
    (c - h, c + h)
}

/// Prints the line and checks it: within 4.4 standard errors of chance for real data
/// (false-alarm rate about 1e-5 per check), far above chance for a positive control.
fn report(what: &str, k: usize, correct: usize, n: usize, control: bool) {
    let acc = correct as f64 / n as f64;
    let chance = 1.0 / k as f64;
    let (lo, hi) = wilson(correct, n);
    let se = (chance * (1.0 - chance) / n as f64).sqrt();
    println!(
        "E11 b {what} n_roles={k}: test={n} correct={correct} accuracy={acc:.4} chance={chance:.4} \
         ci95=[{lo:.4},{hi:.4}] chance_in_ci={} {}",
        lo <= chance && chance <= hi,
        if control { "(positive control)" } else { "" }
    );
    if control {
        assert!(acc > chance + 20.0 * se, "control not detected: {what}");
    } else {
        assert!(
            (acc - chance).abs() < 4.4 * se,
            "distinguisher beats chance: {what}"
        );
    }
}

/// `per_class` devices per role (balanced), half for training, half for testing.
#[test]
fn breach_b_roles_not_guessable_from_commitments_or_proofs() {
    let per_class = 6000usize;
    let cred = bytes(CRED_I);
    for k in [2usize, 4] {
        let roles = RolePolicy::first_n(k).unwrap();
        // Features: C; C || sid || proof (a recorded login); unblinded C = r*G (control).
        let mut comm = Vec::new();
        let mut login = Vec::new();
        let mut planted = Vec::new();
        let mut unblinded = Vec::new();
        for (ci, &role) in roles.roles().iter().enumerate() {
            for _ in 0..per_class {
                let (s, c) = enroll(&mut OsRng, role);
                let mut sid = [0u8; 32];
                OsRng.fill(&mut sid);
                let ctx = ProofContext {
                    session_id: &sid,
                    device_cred: &cred,
                };
                let proof = role_proof::prove(&mut OsRng, &roles, &s, &c, &ctx).unwrap();
                role_proof::verify(&roles, &c, &ctx, &proof).unwrap();
                let cb = c.compress().to_bytes().to_vec();
                let mut l = cb.clone();
                l.extend_from_slice(&sid);
                l.extend_from_slice(&proof);
                // Control: the same recorded login with the role index planted in the low
                // 2 bits of the last byte (a 2-bit leak among thousands of random bits).
                let mut p = l.clone();
                let last = p.len() - 1;
                p[last] = (p[last] & !3) | ci as u8;
                comm.push((cb, ci));
                login.push((l, ci));
                planted.push((p, ci));
                let u = role_proof::commit(role, &Scalar::ZERO);
                unblinded.push((u.compress().to_bytes().to_vec(), ci));
            }
        }
        // Random split: shuffle, then halves (classes stay close to balanced).
        use rand::seq::SliceRandom;
        let mut idx: Vec<usize> = (0..comm.len()).collect();
        idx.shuffle(&mut OsRng);
        let (tr, te) = idx.split_at(idx.len() / 2);
        let pick = |v: &Vec<(Vec<u8>, usize)>, ids: &[usize]| -> Vec<(Vec<u8>, usize)> {
            ids.iter().map(|&i| v[i].clone()).collect()
        };
        let n = te.len();
        let c = naive_bayes(&pick(&comm, tr), &pick(&comm, te), k);
        report("naive-Bayes(bits of C)", k, c, n, false);
        let c = naive_bayes(&pick(&login, tr), &pick(&login, te), k);
        report("naive-Bayes(bits of C||sid||proof)", k, c, n, false);
        let test_login = pick(&login, te);
        let c = argmax_branch(&test_login, k, 64, false);
        report("argmax-branch(c_i)", k, c, n, false);
        let c = argmax_branch(&test_login, k, 64, true);
        report("argmax-branch(s_i)", k, c, n, false);
        let c = naive_bayes(&pick(&unblinded, tr), &pick(&unblinded, te), k);
        report("naive-Bayes(bits of unblinded r*G)", k, c, n, true);
        let c = naive_bayes(&pick(&planted, tr), &pick(&planted, te), k);
        report("naive-Bayes(login with planted 2-bit leak)", k, c, n, true);
    }
}

// ---------------------------------------------------------------- (c) what a breach exposes

fn device_cfg(w: &World, d: &Device, cred_r: Option<Vec<u8>>) -> InitiatorConfig {
    InitiatorConfig {
        i: d.i,
        cred_i: d.cred_i.clone(),
        cred_r,
        role: Some(RoleClaim {
            secret: d.secret.clone(),
            commitment: d.c,
            owner: w.pubkey(),
            k_min: 2,
        }),
    }
}

fn login(
    ini: InitiatorConfig,
    gw: ResponderConfig,
    versions: &mut VersionStore,
) -> (
    Result<InitiatorReport, FlowError>,
    Result<ResponderReport, FlowError>,
) {
    let (mut a, mut b) = pair();
    let server = thread::spawn(move || {
        let r = run_responder(&mut b, &gw);
        drop(b);
        r
    });
    let i = run_initiator(&mut a, &ini, versions);
    drop(a);
    (i, server.join().unwrap())
}

/// The attacker's gateway: the leaked gateway key `r` and credential, the leaked policy and
/// registry. It is a perfectly good gateway: devices log in to it.
fn impostor(
    w: &World,
    r: [u8; 32],
    cred_r: Vec<u8>,
    policy_wire: Vec<u8>,
    by_value: bool,
) -> ResponderConfig {
    let mut gw = w.gateway();
    gw.r = r;
    gw.policy = Some(GatewayPolicy::new(&w.pubkey(), policy_wire, &cred_r, NOW).unwrap());
    gw.cred_r = cred_r;
    gw.cred_r_by_value = by_value;
    gw
}

#[test]
fn breach_c_gateway_key_allows_impersonation_until_rotated() {
    let w = World::new(4, 4);
    let mut lines = Vec::new();

    // 1. With the leaked key R, an impostor gateway is accepted by every enrolled device (pinned
    //    to CRED_R), which sends it a valid role proof: what (b) says reveals only membership.
    let mut ok = 0;
    for d in w.enrolled() {
        let (i, r) = login(
            device_cfg(&w, d, Some(bytes(CRED_R))),
            impostor(&w, key(R), bytes(CRED_R), w.policy_wire.clone(), false),
            &mut VersionStore::default(),
        );
        assert!(i.is_ok() && r.is_ok(), "{i:?} {r:?}");
        ok += 1;
    }
    lines.push(format!(
        "impostor with the leaked gateway key: {ok}/{} devices logged in to it",
        w.enrolled().len()
    ));

    // 2. Rotation: the owner gives the gateway a new key and signs policy v2 naming it.
    let (r2, cred_r2) = fresh_cred(&[0x0B]);
    let v2 = Policy {
        owner_id: w.owner.id(),
        network_id: NETWORK,
        gateway: gateway_id(&cred_r2),
        version: 2,
        not_after: LATER,
        roles: w.roles.clone(),
    }
    .sign(&w.owner)
    .unwrap();
    let mut refused_pinned = 0;
    let mut refused_seen = 0;
    let mut accepted_unseen = 0;
    for d in w.enrolled() {
        // 2a. A device re-pinned to the new CRED_R refuses the impostor (message_2 fails).
        let (i, _) = login(
            device_cfg(&w, d, Some(cred_r2.clone())),
            impostor(&w, key(R), bytes(CRED_R), w.policy_wire.clone(), false),
            &mut VersionStore::default(),
        );
        assert!(i.is_err());
        refused_pinned += 1;

        // 2b. A device that trusts the owner's policy instead of a pinned key (CRED_R by
        //     value): once it has logged in to the new gateway (seen v2), it refuses v1.
        let mut versions = VersionStore::default();
        let (i, r) = login(
            device_cfg(&w, d, None),
            impostor(&w, r2, cred_r2.clone(), v2.clone(), true),
            &mut versions,
        );
        assert!(i.is_ok() && r.is_ok(), "new gateway: {i:?} {r:?}");
        let (i, _) = login(
            device_cfg(&w, d, None),
            impostor(&w, key(R), bytes(CRED_R), w.policy_wire.clone(), true),
            &mut versions,
        );
        assert!(
            matches!(
                i,
                Err(FlowError::Rejected("policy older than one already seen"))
            ),
            "{i:?}"
        );
        refused_seen += 1;

        // 2c. The exposure window: the same device before it has seen v2 still accepts the
        //     impostor. Devices have no clock, so v1's not-after doesn't help them.
        let (i, r) = login(
            device_cfg(&w, d, None),
            impostor(&w, key(R), bytes(CRED_R), w.policy_wire.clone(), true),
            &mut VersionStore::default(),
        );
        assert!(i.is_ok() && r.is_ok(), "{i:?} {r:?}");
        accepted_unseen += 1;
    }
    lines.push(format!(
        "after rotation: pinned to new CRED_R refused impostor {refused_pinned}/{n}; \
         by-value devices that saw policy v2 refused v1 {refused_seen}/{n}; \
         by-value devices that had not yet seen v2 still accepted impostor {accepted_unseen}/{n}",
        n = w.enrolled().len()
    ));
    for l in lines {
        println!("E11 c {l}");
    }
}
