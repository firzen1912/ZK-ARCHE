use rand::rngs::OsRng;
use std::{
    io,
    sync::mpsc::{channel, Receiver, Sender},
    thread,
};
use zk_ead3::{
    flow::*,
    owner::{gateway_id, DeviceRecord, OwnerKey, Policy},
    pq,
    role_proof::{enroll, RolePolicy},
    testkeys::*,
};

struct Mem {
    tx: Sender<Vec<u8>>,
    rx: Receiver<Vec<u8>>,
    flip: bool,
}
impl Channel for Mem {
    fn send(&mut self, msg: &[u8]) -> io::Result<()> {
        let mut bytes = msg.to_vec();
        // Offset from end within EK or CT, clear of the message_3 AEAD tag.
        if self.flip && bytes.len() > 1000 {
            let i = bytes.len() - 64;
            bytes[i] ^= 1;
        }
        self.tx
            .send(bytes)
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
    (
        Mem {
            tx: a,
            rx: d,
            flip: false,
        },
        Mem {
            tx: c,
            rx: b,
            flip: false,
        },
    )
}
fn fixture(n: usize) -> (InitiatorConfig, ResponderConfig) {
    let owner = OwnerKey::generate(&mut OsRng);
    let (secret, commitment) = enroll(&mut OsRng, n as u64);
    let record = DeviceRecord {
        owner_id: owner.id(),
        cred_i: bytes(CRED_I),
        commitment,
        not_after: 100,
        version: 1,
    }
    .sign(&owner)
    .unwrap();
    let mut registry = Registry::default();
    registry.insert_signed(&owner.public(), &record, 1).unwrap();
    let wire = Policy {
        owner_id: owner.id(),
        network_id: 42,
        gateway: gateway_id(&bytes(CRED_R)),
        version: 1,
        not_after: 100,
        roles: RolePolicy::first_n(n).unwrap(),
    }
    .sign(&owner)
    .unwrap();
    let policy = GatewayPolicy::new(&owner.public(), wire, &bytes(CRED_R), 1).unwrap();
    (
        InitiatorConfig {
            i: key(I),
            cred_i: bytes(CRED_I),
            cred_r: Some(bytes(CRED_R)),
            role: Some(RoleClaim {
                secret,
                commitment,
                owner: owner.public(),
                k_min: 2,
            }),
        },
        ResponderConfig {
            policy: Some(policy),
            now: Some(1),
            ..ResponderConfig::plain(key(R), bytes(CRED_R), registry)
        },
    )
}

type Outcome = Result<pq::Report, FlowError>;
fn login(i: &InitiatorConfig, r: &ResponderConfig, flip: usize) -> (Outcome, Outcome) {
    let (mut a, mut b) = pair();
    a.flip = flip == 3;
    b.flip = flip == 2;
    thread::scope(|scope| {
        let gateway = scope.spawn(move || pq::run_responder(&mut b, r));
        let device = pq::run_initiator(&mut a, i, &mut VersionStore::default());
        drop(a);
        (device, gateway.join().unwrap())
    })
}
fn success(i: &InitiatorConfig, r: &ResponderConfig) -> (pq::Report, pq::Report) {
    let (a, b) = login(i, r, 0);
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.session_key, b.session_key);
    assert_ne!(a.session_key, [0; 32]);
    assert_eq!(a.msg_len, b.msg_len);
    assert!(a.msg_len.iter().all(|&n| n <= MAX_EDHOC_MESSAGE));
    (a, b)
}
#[test]
fn combined_keys() {
    for n in [2, 14] {
        let (i, r) = fixture(n);
        assert_ne!(success(&i, &r).0.session_key, success(&i, &r).0.session_key);
    }
}
#[test]
fn pq_refuses_role_sets_that_do_not_fit() {
    // 15 and 16 roles do not fit next to the ML-KEM ciphertext; no other proof is substituted.
    for n in [15, 16] {
        let (i, r) = fixture(n);
        let (a, _b) = login(&i, &r, 0);
        assert!(a.is_err(), "{n} roles must be refused in the PQ variant");
    }
}
#[test]
fn tampered_kem_fields() {
    let (i, r) = fixture(2);
    for m in [2, 3] {
        let (a, b) = login(&i, &r, m);
        assert!(a.is_err() && b.is_err());
    }
}
#[test]
fn missing_offer() {
    let (i, r) = fixture(2);
    let (mut a, mut b) = pair();
    let g = thread::spawn(move || run_responder(&mut b, &r));
    assert!(matches!(
        pq::run_initiator(&mut a, &i, &mut VersionStore::default()),
        Err(FlowError::Rejected("unexpected EAD item"))
    ));
    drop(a);
    assert!(g.join().unwrap().is_err());
}

#[test]
#[ignore = "raw E4b rows"]
fn pq_bench() {
    let runs: usize = std::env::var("PQ_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);
    println!(
        "n_roles,run,added_m2,added_m3,keygen_ns,encap_ns,decap_ns,classic_total_ns,pq_total_ns"
    );
    for n in [2, 4] {
        let (i, r) = fixture(n);
        for j in 0..=runs {
            let (mut a, mut b) = pair();
            let classic = thread::scope(|scope| {
                let g = scope.spawn(|| run_responder(&mut b, &r).unwrap());
                let d = run_initiator(&mut a, &i, &mut VersionStore::default()).unwrap();
                assert_eq!(d.exporter, g.join().unwrap().exporter);
                d
            });
            let (d, g) = success(&i, &r);
            if j > 0 {
                println!(
                    "{n},{j},{},{},{},{},{},{},{}",
                    d.msg_len[1] - classic.msg_len[1],
                    d.msg_len[2] - classic.msg_len[2],
                    g.keygen.as_nanos(),
                    d.encapsulate.as_nanos(),
                    g.decapsulate.as_nanos(),
                    classic.total.as_nanos(),
                    d.total.as_nanos()
                );
            }
        }
    }
}
