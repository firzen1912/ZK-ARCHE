use zk_mesh::credential::{DeviceId, DeviceType, Issuer, NetworkId, Period};
use zk_mesh::nym::Context;
use zk_mesh::presentation::{epoch_of, prove, verify_at, Presentation, EPOCH_GRACE_SECS};

const NET: NetworkId = NetworkId([7; 16]);
const EPOCH: u64 = 86_400;

fn setup() -> (Issuer, zk_mesh::credential::DeviceCredential) {
    let issuer = Issuer::generate();
    let (cred, _) = issuer
        .issue(DeviceId([1; 16]), DeviceType(2), NET, Period(1))
        .unwrap();
    (issuer, cred)
}

fn ctx(epoch: u64) -> Context {
    Context {
        net: NET,
        period: Period(1),
        epoch,
    }
}

#[test]
fn prove_verify_roundtrip_and_pseudonym_matches() {
    let (issuer, cred) = setup();
    let now = 10 * EPOCH + 5;
    let p = prove(
        &cred,
        &issuer.public(),
        &ctx(epoch_of(now, EPOCH)),
        &[1; 32],
    )
    .unwrap();
    let nym = verify_at(
        &issuer.public(),
        NET,
        &[Period(1)],
        now,
        EPOCH,
        &[1; 32],
        &p,
    )
    .unwrap();
    assert_eq!(nym, p.pseudonym);
    let back = Presentation::from_bytes(&p.to_bytes()).unwrap();
    assert_eq!(
        verify_at(
            &issuer.public(),
            NET,
            &[Period(1)],
            now,
            EPOCH,
            &[1; 32],
            &back
        )
        .unwrap(),
        nym
    );
}

#[test]
fn wrong_ph_rejected() {
    let (issuer, cred) = setup();
    let now = 10 * EPOCH;
    let p = prove(&cred, &issuer.public(), &ctx(10), &[1; 32]).unwrap();
    assert!(verify_at(
        &issuer.public(),
        NET,
        &[Period(1)],
        now,
        EPOCH,
        &[2; 32],
        &p
    )
    .is_err());
}

#[test]
fn other_network_rejected() {
    let (issuer, cred) = setup();
    let p = prove(&cred, &issuer.public(), &ctx(10), &[1; 32]).unwrap();
    assert!(verify_at(
        &issuer.public(),
        NetworkId([8; 16]),
        &[Period(1)],
        10 * EPOCH,
        EPOCH,
        &[1; 32],
        &p
    )
    .is_err());
}

#[test]
fn other_issuer_rejected() {
    let (issuer, cred) = setup();
    let p = prove(&cred, &issuer.public(), &ctx(10), &[1; 32]).unwrap();
    assert!(verify_at(
        &Issuer::generate().public(),
        NET,
        &[Period(1)],
        10 * EPOCH,
        EPOCH,
        &[1; 32],
        &p
    )
    .is_err());
}

#[test]
fn tampered_pseudonym_rejected() {
    let (issuer, cred) = setup();
    let mut p = prove(&cred, &issuer.public(), &ctx(10), &[1; 32]).unwrap();
    let other = prove(
        &issuer
            .issue(DeviceId([9; 16]), DeviceType(2), NET, Period(1))
            .unwrap()
            .0,
        &issuer.public(),
        &ctx(10),
        &[1; 32],
    )
    .unwrap();
    p.pseudonym = other.pseudonym;
    assert!(verify_at(
        &issuer.public(),
        NET,
        &[Period(1)],
        10 * EPOCH,
        EPOCH,
        &[1; 32],
        &p
    )
    .is_err());
}

#[test]
fn size_independent_of_population() {
    let issuer = Issuer::generate();
    let mut sizes = std::collections::BTreeSet::new();
    for i in 0..5u8 {
        let (c, _) = issuer
            .issue(DeviceId([i; 16]), DeviceType(i as u16), NET, Period(1))
            .unwrap();
        sizes.insert(
            prove(&c, &issuer.public(), &ctx(3), &[0; 32])
                .unwrap()
                .to_bytes()
                .len(),
        );
    }
    assert_eq!(
        sizes.len(),
        1,
        "presentation size must not depend on the device or its type"
    );
}

#[test]
fn previous_epoch_accepted_within_grace() {
    let (issuer, cred) = setup();
    let p = prove(&cred, &issuer.public(), &ctx(10), &[1; 32]).unwrap();
    let boundary = 11 * EPOCH;
    assert!(verify_at(
        &issuer.public(),
        NET,
        &[Period(1)],
        boundary + EPOCH_GRACE_SECS,
        EPOCH,
        &[1; 32],
        &p
    )
    .is_ok());
}

#[test]
fn previous_epoch_rejected_after_grace() {
    let (issuer, cred) = setup();
    let p = prove(&cred, &issuer.public(), &ctx(10), &[1; 32]).unwrap();
    let boundary = 11 * EPOCH;
    assert!(verify_at(
        &issuer.public(),
        NET,
        &[Period(1)],
        boundary + EPOCH_GRACE_SECS + 1,
        EPOCH,
        &[1; 32],
        &p
    )
    .is_err());
    // A future epoch is never accepted.
    let f = prove(&cred, &issuer.public(), &ctx(12), &[1; 32]).unwrap();
    assert!(verify_at(
        &issuer.public(),
        NET,
        &[Period(1)],
        boundary,
        EPOCH,
        &[1; 32],
        &f
    )
    .is_err());
}

#[test]
fn garbage_bytes_rejected_without_panic() {
    for n in [0usize, 1, 10, 100, 500, 2000] {
        let junk = vec![0xA5u8; n];
        assert!(
            Presentation::from_bytes(&junk).is_err() || {
                let (issuer, _) = setup();
                verify_at(
                    &issuer.public(),
                    NET,
                    &[Period(1)],
                    10 * EPOCH,
                    EPOCH,
                    &[1; 32],
                    &Presentation::from_bytes(&junk).unwrap(),
                )
                .is_err()
            }
        );
    }
}

#[test]
fn expired_period_rejected() {
    let (issuer, cred) = setup();
    let p = prove(&cred, &issuer.public(), &ctx(10), &[1; 32]).unwrap();
    assert!(verify_at(
        &issuer.public(),
        NET,
        &[Period(2)],
        10 * EPOCH,
        EPOCH,
        &[1; 32],
        &p
    )
    .is_err());
}
