//! Device-to-device (peer) login: both sides prove role membership under one owner policy in one
//! EDHOC session (initiator in EAD_3, responder in EAD_4 label 24).
use curve25519_dalek::ristretto::RistrettoPoint;
use rand::rngs::OsRng;
use std::io;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;
use zk_ead3::flow::*;
use zk_ead3::owner::{gateway_id, DeviceRecord, OwnerKey, Policy};
use zk_ead3::role_proof::{self, enroll, ProofContext, ProofError, RolePolicy, RoleSecret};
use zk_ead3::testkeys::*;

const NOW: u64 = 1_800_000_000;
const LATER: u64 = NOW + 86_400;

struct Mem {
    tx: Sender<Vec<u8>>,
    rx: Receiver<Vec<u8>>,
}
impl Channel for Mem {
    fn send(&mut self, m: &[u8]) -> io::Result<()> {
        self.tx
            .send(m.to_vec())
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
    fn recv(&mut self) -> io::Result<Vec<u8>> {
        self.rx
            .recv()
            .map_err(|_| io::ErrorKind::UnexpectedEof.into())
    }
}
fn pair() -> (Mem, Mem) {
    let (a, b) = channel();
    let (c, d) = channel();
    (Mem { tx: a, rx: d }, Mem { tx: c, rx: b })
}

fn record(o: &OwnerKey, cred: &[u8], c: RistrettoPoint) -> Vec<u8> {
    DeviceRecord {
        owner_id: o.id(),
        cred_i: cred.to_vec(),
        commitment: c,
        not_after: LATER,
        version: 1,
    }
    .sign(o)
    .unwrap()
}

struct Setup {
    o: OwnerKey,
    i_secret: RoleSecret,
    i_c: RistrettoPoint,
    r_secret: RoleSecret,
    r_c: RistrettoPoint,
}

fn setup(r_role: u64) -> Setup {
    let o = OwnerKey::generate(&mut OsRng);
    let (i_secret, i_c) = enroll(&mut OsRng, 2);
    let (r_secret, r_c) = enroll(&mut OsRng, r_role);
    Setup {
        o,
        i_secret,
        i_c,
        r_secret,
        r_c,
    }
}

fn run(
    st: &Setup,
    peer_record: Vec<u8>,
    prover: impl Fn(&[u8; 32], &[u8], &RolePolicy) -> Result<Vec<u8>, FlowError> + Send + 'static,
) -> (
    Result<InitiatorReport, FlowError>,
    Result<ResponderReport, FlowError>,
) {
    let pol = Policy {
        owner_id: st.o.id(),
        network_id: 1,
        gateway: gateway_id(&bytes(CRED_R)),
        version: 1,
        not_after: LATER,
        roles: RolePolicy::new(vec![1, 2]).unwrap(),
    }
    .sign(&st.o)
    .unwrap();
    let mut reg = Registry::default();
    reg.insert_signed(&st.o.public(), &record(&st.o, &bytes(CRED_I), st.i_c), NOW)
        .unwrap();
    let rcfg = ResponderConfig {
        policy: Some(GatewayPolicy::new(&st.o.public(), pol, &bytes(CRED_R), NOW).unwrap()),
        now: Some(NOW),
        ..ResponderConfig::plain(key(R), bytes(CRED_R), reg)
    };
    let icfg = InitiatorConfig {
        i: key(I),
        cred_i: bytes(CRED_I),
        cred_r: Some(bytes(CRED_R)),
        role: Some(RoleClaim {
            secret: st.i_secret.clone(),
            commitment: st.i_c,
            owner: st.o.public(),
            k_min: 1,
        }),
    };
    let peer = PeerCheck::new(&st.o.public(), &peer_record).unwrap();
    let (mut a, mut b) = pair();
    let server = thread::spawn(move || {
        let r = run_peer_responder(&mut b, &rcfg, &prover);
        drop(b);
        r
    });
    let i = run_peer_initiator(&mut a, &icfg, &mut VersionStore::default(), &peer);
    drop(a);
    (i, server.join().unwrap())
}

fn honest(
    secret: RoleSecret,
    c: RistrettoPoint,
) -> impl Fn(&[u8; 32], &[u8], &RolePolicy) -> Result<Vec<u8>, FlowError> {
    move |sid, cred, roles| {
        let ctx = ProofContext {
            session_id: sid,
            device_cred: cred,
        };
        Ok(role_proof::prove(&mut OsRng, roles, &secret, &c, &ctx)?)
    }
}

#[test]
fn both_peers_prove_and_verify() {
    let st = setup(1);
    let (i, r) = run(
        &st,
        record(&st.o, &bytes(CRED_R), st.r_c),
        honest(st.r_secret.clone(), st.r_c),
    );
    let (i, r) = (i.unwrap(), r.unwrap());
    assert_eq!(i.exporter, r.exporter);
    assert!(i.ead4_len > 0 && i.ead4_len == r.ead4_len);
    assert_eq!(i.msg_len, r.msg_len);
}

#[test]
fn responder_with_unenrolled_secret_is_rejected() {
    let st = setup(2);
    let (other, oc) = enroll(&mut OsRng, 2);
    let (i, r) = run(
        &st,
        record(&st.o, &bytes(CRED_R), st.r_c),
        honest(other, oc),
    );
    assert!(r.is_ok());
    assert!(matches!(i, Err(FlowError::Proof(_))), "{i:?}");
}

#[test]
fn responder_role_outside_policy_is_rejected() {
    let st = setup(3);
    let (s, c) = (st.r_secret.clone(), st.r_c);
    let wider = move |sid: &[u8; 32], cred: &[u8], roles: &RolePolicy| {
        let mut l = roles.roles().to_vec();
        l.push(3);
        let ctx = ProofContext {
            session_id: sid,
            device_cred: cred,
        };
        Ok(role_proof::prove(
            &mut OsRng,
            &RolePolicy::new(l).unwrap(),
            &s,
            &c,
            &ctx,
        )?)
    };
    let (i, _) = run(&st, record(&st.o, &bytes(CRED_R), st.r_c), wider);
    assert!(i.is_err(), "{i:?}");
    // An honest prover refuses outright: role 3 is not in {1, 2}.
    let (i, r) = run(
        &st,
        record(&st.o, &bytes(CRED_R), st.r_c),
        honest(st.r_secret.clone(), st.r_c),
    );
    assert!(r.is_err() && i.is_err());
}

/// Out-of-policy role with a proof of the policy's length (one policy role swapped for the prover's own role 3):
/// the verifier must reach the challenge check and reject there (Invalid), not stop at the length (BadLength).
#[test]
fn responder_role_swap_has_policy_length_and_fails_verification() {
    let st = setup(3);
    let swap = |s: RoleSecret, c: RistrettoPoint| {
        move |sid: &[u8; 32], cred: &[u8], roles: &RolePolicy| {
            let mut l = roles.roles().to_vec();
            assert!(!l.contains(&3));
            *l.last_mut().unwrap() = 3;
            let ctx = ProofContext {
                session_id: sid,
                device_cred: cred,
            };
            let p = role_proof::prove(&mut OsRng, &RolePolicy::new(l).unwrap(), &s, &c, &ctx)?;
            assert_eq!(p.len(), roles.proof_len());
            Ok(p)
        }
    };
    let (i, _) = run(
        &st,
        record(&st.o, &bytes(CRED_R), st.r_c),
        swap(st.r_secret.clone(), st.r_c),
    );
    assert!(
        !matches!(i, Err(FlowError::Proof(ProofError::BadLength))),
        "{i:?}"
    );
    assert!(
        matches!(i, Err(FlowError::Proof(ProofError::Invalid))),
        "{i:?}"
    );
    // Directly: same length as an honest proof for {1, 2}, rejected by the challenge equation.
    let policy = RolePolicy::new(vec![1, 2]).unwrap();
    let (sid, cred) = ([7u8; 32], bytes(CRED_R));
    let ctx = ProofContext {
        session_id: &sid,
        device_cred: &cred,
    };
    let p = role_proof::prove(
        &mut OsRng,
        &RolePolicy::new(vec![1, 3]).unwrap(),
        &st.r_secret,
        &st.r_c,
        &ctx,
    )
    .unwrap();
    assert_eq!(p.len(), 128);
    assert_eq!(p.len(), policy.proof_len());
    assert_eq!(
        role_proof::verify(&policy, &st.r_c, &ctx, &p),
        Err(ProofError::Invalid)
    );
}

#[test]
fn initiator_proof_cannot_be_reflected_and_record_must_match_cred() {
    let st = setup(1);
    // Peer record names CRED_I instead of the responder's CRED_R.
    let (i, _) = run(
        &st,
        record(&st.o, &bytes(CRED_I), st.r_c),
        honest(st.r_secret.clone(), st.r_c),
    );
    assert!(
        matches!(
            i,
            Err(FlowError::Rejected("peer record is for another credential"))
        ),
        "{i:?}"
    );
    // A proof bound to CRED_I (as the initiator's would be) does not verify as the responder's.
    let (s, c) = (st.r_secret.clone(), st.r_c);
    let wrong_cred = move |sid: &[u8; 32], _cred: &[u8], roles: &RolePolicy| {
        let cred_i = bytes(CRED_I);
        let ctx = ProofContext {
            session_id: sid,
            device_cred: &cred_i,
        };
        Ok(role_proof::prove(&mut OsRng, roles, &s, &c, &ctx)?)
    };
    let (i, _) = run(&st, record(&st.o, &bytes(CRED_R), st.r_c), wrong_cred);
    assert!(matches!(i, Err(FlowError::Proof(_))), "{i:?}");
}

#[test]
fn plain_responder_without_ead4_is_rejected_by_peer_initiator() {
    let st = setup(1);
    // A responder that runs the ordinary (gateway) login sends no EAD_4.
    let pol = Policy {
        owner_id: st.o.id(),
        network_id: 1,
        gateway: gateway_id(&bytes(CRED_R)),
        version: 1,
        not_after: LATER,
        roles: RolePolicy::new(vec![1, 2]).unwrap(),
    }
    .sign(&st.o)
    .unwrap();
    let mut reg = Registry::default();
    reg.insert_signed(&st.o.public(), &record(&st.o, &bytes(CRED_I), st.i_c), NOW)
        .unwrap();
    let rcfg = ResponderConfig {
        policy: Some(GatewayPolicy::new(&st.o.public(), pol, &bytes(CRED_R), NOW).unwrap()),
        now: Some(NOW),
        ..ResponderConfig::plain(key(R), bytes(CRED_R), reg)
    };
    let icfg = InitiatorConfig {
        i: key(I),
        cred_i: bytes(CRED_I),
        cred_r: Some(bytes(CRED_R)),
        role: Some(RoleClaim {
            secret: st.i_secret.clone(),
            commitment: st.i_c,
            owner: st.o.public(),
            k_min: 1,
        }),
    };
    let peer = PeerCheck::new(&st.o.public(), &record(&st.o, &bytes(CRED_R), st.r_c)).unwrap();
    let (mut a, mut b) = pair();
    let server = thread::spawn(move || run_responder(&mut b, &rcfg));
    let i = run_peer_initiator(&mut a, &icfg, &mut VersionStore::default(), &peer);
    drop(a);
    let _ = server.join();
    assert!(
        matches!(i, Err(FlowError::Rejected("missing peer role proof"))),
        "{i:?}"
    );
}

#[test]
fn responder_with_initiators_own_credential_is_refused() {
    // The attacker holds the device's EDHOC key (not its role opening) and answers as the device
    // itself, so a proof it sends in EAD_4 is bound to the same credential as the device's EAD_3
    // proof (self-session reflection, formal/zkarche_mutual.pv). The device must refuse the peer.
    // The prover here uses the device's own secret, which makes EAD_4 verify exactly as a
    // reflected EAD_3 proof would; only the credential check stops it.
    let st = setup(1);
    let pol = Policy {
        owner_id: st.o.id(),
        network_id: 1,
        gateway: gateway_id(&bytes(CRED_I)),
        version: 1,
        not_after: LATER,
        roles: RolePolicy::new(vec![1, 2]).unwrap(),
    }
    .sign(&st.o)
    .unwrap();
    let mut reg = Registry::default();
    reg.insert_signed(&st.o.public(), &record(&st.o, &bytes(CRED_I), st.i_c), NOW)
        .unwrap();
    let rcfg = ResponderConfig {
        policy: Some(GatewayPolicy::new(&st.o.public(), pol, &bytes(CRED_I), NOW).unwrap()),
        now: Some(NOW),
        ..ResponderConfig::plain(key(I), bytes(CRED_I), reg)
    };
    let icfg = InitiatorConfig {
        i: key(I),
        cred_i: bytes(CRED_I),
        cred_r: Some(bytes(CRED_I)),
        role: Some(RoleClaim {
            secret: st.i_secret.clone(),
            commitment: st.i_c,
            owner: st.o.public(),
            k_min: 1,
        }),
    };
    let peer = PeerCheck::new(&st.o.public(), &record(&st.o, &bytes(CRED_I), st.i_c)).unwrap();
    let prover = honest(st.i_secret.clone(), st.i_c);
    let (mut a, mut b) = pair();
    let server = thread::spawn(move || {
        let r = run_peer_responder(&mut b, &rcfg, &prover);
        drop(b);
        r
    });
    let i = run_peer_initiator(&mut a, &icfg, &mut VersionStore::default(), &peer);
    drop(a);
    let _ = server.join().unwrap();
    assert!(
        matches!(
            i,
            Err(FlowError::Rejected("peer presents our own credential"))
        ),
        "{i:?}"
    );
}
