use rand::rngs::OsRng;
use std::io;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;
use zk_ead3::flow::*;
use zk_ead3::role_proof::{enroll, ProofError, RolePolicy};
use zk_ead3::testkeys::*;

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

fn registry(commitment: Option<curve25519_dalek::ristretto::RistrettoPoint>) -> Registry {
    let mut reg = Registry::default();
    reg.insert(DeviceRecord {
        cred_i: bytes(CRED_I),
        commitment,
    })
    .unwrap();
    reg
}

fn run(
    ini: InitiatorConfig,
    res: ResponderConfig,
) -> (
    Result<InitiatorReport, FlowError>,
    Result<ResponderReport, FlowError>,
) {
    let (mut a, mut b) = pair();
    let server = thread::spawn(move || {
        let r = run_responder(&mut b, &res);
        drop(b); // close the channel so a waiting initiator sees EOF
        r
    });
    let i = run_initiator(&mut a, &ini);
    drop(a);
    (i, server.join().unwrap())
}

fn initiator(role: Option<RoleClaim>) -> InitiatorConfig {
    InitiatorConfig {
        i: key(I),
        cred_i: bytes(CRED_I),
        cred_r: bytes(CRED_R),
        role,
    }
}

fn responder(reg: Registry, policy: Option<RolePolicy>) -> ResponderConfig {
    ResponderConfig {
        r: key(R),
        cred_r: bytes(CRED_R),
        registry: reg,
        policy,
    }
}

#[test]
fn plain_edhoc_baseline_completes() {
    let (i, r) = run(initiator(None), responder(registry(None), None));
    let (i, r) = (i.unwrap(), r.unwrap());
    assert_eq!(i.exporter, r.exporter);
    assert_eq!(i.msg_len, r.msg_len);
    assert_eq!(i.ead3_len, 0);
}

#[test]
fn role_proof_in_ead3_admits_every_allowed_role() {
    let mut last_m3 = 0;
    for n in [1usize, 2, 4, 8, 16] {
        let policy = RolePolicy::first_n(n).unwrap();
        for &role in policy.roles() {
            let (secret, c) = enroll(&mut OsRng, role);
            let claim = RoleClaim {
                policy: policy.clone(),
                secret,
                commitment: c,
            };
            let (i, r) = run(
                initiator(Some(claim)),
                responder(registry(Some(c)), Some(policy.clone())),
            );
            let (i, r) = (i.unwrap(), r.unwrap());
            assert_eq!(i.exporter, r.exporter);
            assert_eq!(i.msg_len, r.msg_len);
            assert_eq!(i.ead3_len, r.ead3_len);
        }
        let (secret, c) = enroll(&mut OsRng, 1);
        let claim = RoleClaim {
            policy: policy.clone(),
            secret,
            commitment: c,
        };
        let (i, _) = run(
            initiator(Some(claim)),
            responder(registry(Some(c)), Some(policy.clone())),
        );
        let i = i.unwrap();
        assert!(i.msg_len[2] > last_m3, "message_3 grows with the set");
        last_m3 = i.msg_len[2];
        // label (1) + bstr header (2 or 3) + 64 bytes per role
        let hdr = if 64 * n < 24 {
            1
        } else if 64 * n < 256 {
            2
        } else {
            3
        };
        assert_eq!(i.ead3_len, 1 + hdr + 64 * n);
    }
}

#[test]
fn wrong_commitment_at_gateway_is_rejected() {
    let policy = RolePolicy::first_n(2).unwrap();
    let (secret, c) = enroll(&mut OsRng, 1);
    let (_, other) = enroll(&mut OsRng, 1);
    let claim = RoleClaim {
        policy: policy.clone(),
        secret,
        commitment: c,
    };
    let (i, r) = run(
        initiator(Some(claim)),
        responder(registry(Some(other)), Some(policy)),
    );
    assert!(
        matches!(r, Err(FlowError::Proof(ProofError::Invalid))),
        "{r:?}"
    );
    assert!(
        matches!(i, Err(FlowError::Io(_))),
        "no message_4 means not admitted"
    );
}

#[test]
fn gateway_with_a_different_set_rejects() {
    // Device proves membership in {1,2}; the gateway only admits {2,3}. Same commitment.
    let (secret, c) = enroll(&mut OsRng, 2);
    let claim = RoleClaim {
        policy: RolePolicy::new(vec![1, 2]).unwrap(),
        secret,
        commitment: c,
    };
    let gateway = RolePolicy::new(vec![2, 3]).unwrap();
    let (_, r) = run(
        initiator(Some(claim)),
        responder(registry(Some(c)), Some(gateway)),
    );
    assert!(
        matches!(r, Err(FlowError::Proof(ProofError::Invalid))),
        "{r:?}"
    );
}

#[test]
fn device_outside_the_set_sends_nothing() {
    let policy = RolePolicy::new(vec![1, 2]).unwrap();
    let (secret, c) = enroll(&mut OsRng, 3);
    let claim = RoleClaim {
        policy: policy.clone(),
        secret,
        commitment: c,
    };
    let (i, r) = run(
        initiator(Some(claim)),
        responder(registry(Some(c)), Some(policy)),
    );
    assert!(
        matches!(i, Err(FlowError::Proof(ProofError::RoleNotInPolicy))),
        "{i:?}"
    );
    assert!(r.is_err());
}

#[test]
fn missing_or_unexpected_proof_is_rejected() {
    let policy = RolePolicy::first_n(2).unwrap();
    let (secret, c) = enroll(&mut OsRng, 1);
    let (_, r) = run(
        initiator(None),
        responder(registry(Some(c)), Some(policy.clone())),
    );
    assert!(
        matches!(r, Err(FlowError::Rejected("missing role proof"))),
        "{r:?}"
    );

    let claim = RoleClaim {
        policy,
        secret,
        commitment: c,
    };
    let (_, r) = run(initiator(Some(claim)), responder(registry(Some(c)), None));
    // A plain gateway refuses it by size already; a small EAD_3 would hit "unexpected EAD_3".
    assert!(
        matches!(r, Err(FlowError::Rejected("message_3 too long"))),
        "{r:?}"
    );
}

#[test]
fn unknown_device_is_rejected() {
    let (_, r) = run(initiator(None), responder(Registry::default(), None));
    assert!(
        matches!(r, Err(FlowError::Rejected("unknown device"))),
        "{r:?}"
    );
}

#[test]
fn ead3_encoding_round_trips_and_is_strict() {
    for len in [0usize, 23, 24, 255, 256, 1024] {
        let proof = vec![0xab; len];
        let item = encode_ead3(&proof).unwrap();
        assert_eq!(decode_ead3(&item).unwrap(), proof);
    }
    let mut item = encode_ead3(&[1, 2, 3]).unwrap();
    item.is_critical = false;
    assert!(decode_ead3(&item).is_err());
    let mut item = encode_ead3(&[1, 2, 3]).unwrap();
    item.label = 22;
    assert!(decode_ead3(&item).is_err());
    // non-minimal header: 3 bytes declared with 0x58
    let bad = lakers::EADItem {
        label: EAD_LABEL_ROLE_PROOF,
        is_critical: true,
        value: Some(lakers::EdhocMessageBuffer::new_from_slice(&[0x58, 3, 1, 2, 3]).unwrap()),
    };
    assert!(decode_ead3(&bad).is_err());
}

#[test]
fn largest_supported_set_works_and_the_next_is_refused() {
    let policy = RolePolicy::first_n(MAX_EDHOC_ROLES).unwrap();
    let (secret, c) = enroll(&mut OsRng, MAX_EDHOC_ROLES as u64);
    let claim = RoleClaim {
        policy: policy.clone(),
        secret,
        commitment: c,
    };
    let (i, r) = run(
        initiator(Some(claim)),
        responder(registry(Some(c)), Some(policy)),
    );
    assert!(i.is_ok() && r.is_ok(), "{i:?} {r:?}");

    let big = RolePolicy::first_n(MAX_EDHOC_ROLES + 1).unwrap();
    let (secret, c) = enroll(&mut OsRng, 1);
    let claim = RoleClaim {
        policy: big.clone(),
        secret,
        commitment: c,
    };
    let (i, r) = run(
        initiator(Some(claim)),
        responder(registry(Some(c)), Some(big)),
    );
    assert!(
        matches!(i, Err(FlowError::Rejected("role set too large for EDHOC"))),
        "{i:?}"
    );
    assert!(
        matches!(r, Err(FlowError::Rejected("role set too large for EDHOC"))),
        "{r:?}"
    );
}

#[test]
fn oversized_message_3_is_rejected_before_parsing() {
    // A device sends a 16-role proof to a gateway that expects 2 roles: the gateway refuses the
    // message by size, before lakers copies it into its buffers.
    let (secret, c) = enroll(&mut OsRng, 1);
    let claim = RoleClaim {
        policy: RolePolicy::first_n(16).unwrap(),
        secret,
        commitment: c,
    };
    let (_, r) = run(
        initiator(Some(claim)),
        responder(registry(Some(c)), Some(RolePolicy::first_n(2).unwrap())),
    );
    assert!(
        matches!(r, Err(FlowError::Rejected("message_3 too long"))),
        "{r:?}"
    );
}
