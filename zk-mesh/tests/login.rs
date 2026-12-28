use std::os::unix::net::UnixStream;
use std::thread;
use zk_ead3::flow::{Channel, Framed};
use zk_mesh::credential::{DeviceId, DeviceType, Issuer, NetworkId, Period};
use zk_mesh::login::{device_login, verifier_accept, DeviceSide, VerifierSide};
use zk_mesh::verifier_id::{Operator, VerifierIdentity};

const NET: NetworkId = NetworkId([7; 16]);
const NOW: u64 = 1_800_000_000;

struct Setup {
    issuer: Issuer,
    op: Operator,
    vid: VerifierIdentity,
}

fn setup() -> Setup {
    let issuer = Issuer::generate();
    let op = Operator::generate();
    let vid = VerifierIdentity::generate("v1", &op);
    Setup { issuer, op, vid }
}

fn run(
    s: &Setup,
    cred: &zk_mesh::credential::DeviceCredential,
) -> (
    Result<zk_mesh::login::LoginOutcome, zk_mesh::MeshError>,
    Result<zk_mesh::nym::Pseudonym, zk_mesh::MeshError>,
) {
    let (a, b) = UnixStream::pair().unwrap();
    let vs = VerifierSide {
        identity: s.vid.clone(),
        issuer: s.issuer.public(),
        net: NET,
        periods: vec![Period(1)],
        epoch_secs: 86_400,
    };
    let v = thread::spawn(move || verifier_accept(&mut Framed(b), &vs, NOW));
    let ds = DeviceSide {
        issuer: s.issuer.public(),
        net: NET,
        verifier: s.vid.record.clone(),
        operator: s.op.public(),
        epoch_secs: 86_400,
    };
    let d = device_login(&mut Framed(a), cred, &ds, NOW);
    (d, v.join().unwrap())
}

#[test]
fn login_succeeds_and_returns_pseudonym() {
    let s = setup();
    let (cred, _) = s
        .issuer
        .issue(DeviceId([1; 16]), DeviceType(2), NET, Period(1))
        .unwrap();
    let (d, v) = run(&s, &cred);
    let d = d.unwrap();
    assert_eq!(d.pseudonym, v.unwrap());
    assert!(d.msg_len[2] > 300, "message_3 carries the presentation");
}

#[test]
fn same_device_same_epoch_same_pseudonym_different_cred_i() {
    let s = setup();
    let (cred, _) = s
        .issuer
        .issue(DeviceId([1; 16]), DeviceType(2), NET, Period(1))
        .unwrap();
    let a = run(&s, &cred).0.unwrap();
    let b = run(&s, &cred).0.unwrap();
    assert_eq!(a.pseudonym, b.pseudonym);
    assert_ne!(a.cred_i, b.cred_i, "a fresh EDHOC credential every session");
}

#[test]
fn credential_from_other_issuer_rejected() {
    let s = setup();
    let other = Issuer::generate();
    let (cred, _) = other
        .issue(DeviceId([1; 16]), DeviceType(2), NET, Period(1))
        .unwrap();
    let (_d, v) = run(&s, &cred);
    assert!(v.is_err());
}

#[test]
fn unsigned_verifier_refused_by_device() {
    let s = setup();
    let rogue_op = Operator::generate();
    let rogue = VerifierIdentity::generate("rogue", &rogue_op);
    let (cred, _) = s
        .issuer
        .issue(DeviceId([1; 16]), DeviceType(2), NET, Period(1))
        .unwrap();
    let (a, b) = UnixStream::pair().unwrap();
    let vs = VerifierSide {
        identity: rogue.clone(),
        issuer: s.issuer.public(),
        net: NET,
        periods: vec![Period(1)],
        epoch_secs: 86_400,
    };
    let v = thread::spawn(move || verifier_accept(&mut Framed(b), &vs, NOW));
    // The device expects the genuine verifier's record signed by its operator.
    let ds = DeviceSide {
        issuer: s.issuer.public(),
        net: NET,
        verifier: rogue.record.clone(),
        operator: s.op.public(),
        epoch_secs: 86_400,
    };
    assert!(device_login(&mut Framed(a), &cred, &ds, NOW).is_err());
    let _ = v.join();
}

#[test]
fn replayed_message_3_in_new_session_rejected() {
    // Record a genuine message_3, then send it into a fresh session with the verifier.
    let s = setup();
    let (cred, _) = s
        .issuer
        .issue(DeviceId([1; 16]), DeviceType(2), NET, Period(1))
        .unwrap();
    struct Tap<C: Channel> {
        inner: C,
        sent: Vec<Vec<u8>>,
    }
    impl<C: Channel> Channel for Tap<C> {
        fn send(&mut self, m: &[u8]) -> std::io::Result<()> {
            self.sent.push(m.to_vec());
            self.inner.send(m)
        }
        fn recv(&mut self) -> std::io::Result<Vec<u8>> {
            self.inner.recv()
        }
    }
    let (a, b) = UnixStream::pair().unwrap();
    let vs = VerifierSide {
        identity: s.vid.clone(),
        issuer: s.issuer.public(),
        net: NET,
        periods: vec![Period(1)],
        epoch_secs: 86_400,
    };
    let vs2 = VerifierSide {
        identity: s.vid.clone(),
        issuer: s.issuer.public(),
        net: NET,
        periods: vec![Period(1)],
        epoch_secs: 86_400,
    };
    let v = thread::spawn(move || verifier_accept(&mut Framed(b), &vs, NOW));
    let ds = DeviceSide {
        issuer: s.issuer.public(),
        net: NET,
        verifier: s.vid.record.clone(),
        operator: s.op.public(),
        epoch_secs: 86_400,
    };
    let mut tap = Tap {
        inner: Framed(a),
        sent: vec![],
    };
    device_login(&mut tap, &cred, &ds, NOW).unwrap();
    v.join().unwrap().unwrap();
    let (m1, m3) = (tap.sent[0].clone(), tap.sent[1].clone());
    // Replay: same message_1 (fresh verifier ephemeral => different message_2), then the old message_3.
    let (a, b) = UnixStream::pair().unwrap();
    let v = thread::spawn(move || verifier_accept(&mut Framed(b), &vs2, NOW));
    let mut att = Framed(a);
    att.send(&m1).unwrap();
    let _m2 = att.recv().unwrap();
    att.send(&m3).unwrap();
    assert!(v.join().unwrap().is_err());
}

#[test]
fn garbage_message_3_rejected_no_panic() {
    let s = setup();
    let (cred, _) = s
        .issuer
        .issue(DeviceId([1; 16]), DeviceType(2), NET, Period(1))
        .unwrap();
    // Get a valid message_1 by starting a device login against a fake peer.
    let (a, b) = UnixStream::pair().unwrap();
    let vs = VerifierSide {
        identity: s.vid.clone(),
        issuer: s.issuer.public(),
        net: NET,
        periods: vec![Period(1)],
        epoch_secs: 86_400,
    };
    let v = thread::spawn(move || verifier_accept(&mut Framed(b), &vs, NOW));
    let mut att = Framed(a);
    let ds = DeviceSide {
        issuer: s.issuer.public(),
        net: NET,
        verifier: s.vid.record.clone(),
        operator: s.op.public(),
        epoch_secs: 86_400,
    };
    let _ = (&cred, &ds);
    let m1 = zk_mesh::login::fresh_message_1().unwrap();
    att.send(&m1).unwrap();
    let _ = att.recv().unwrap();
    att.send(&vec![0x5a; 2000]).unwrap();
    assert!(v.join().unwrap().is_err());
}

#[test]
fn print_message_sizes() {
    let s = setup();
    let (cred, _) = s
        .issuer
        .issue(DeviceId([1; 16]), DeviceType(2), NET, Period(1))
        .unwrap();
    let d = run(&s, &cred).0.unwrap();
    println!(
        "SIZES m1={} m2={} m3={} m4={} total={} prove_us={} total_us={}",
        d.msg_len[0],
        d.msg_len[1],
        d.msg_len[2],
        d.msg_len[3],
        d.msg_len.iter().sum::<usize>(),
        d.prove_us,
        d.total_us
    );
}
