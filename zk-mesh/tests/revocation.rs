use zk_mesh::credential::{DeviceId, DeviceType, Issuer, NetworkId, Period};
use zk_mesh::nym::{compute_pseudonym, Context};
use zk_mesh::revocation::{precompute, Coverage, CoverageGuard, RevocationStore};
use zk_mesh::tracker::{Event, Reason};
use zk_mesh::verifier_id::Operator;

const NET: NetworkId = NetworkId([7; 16]);

fn fleet(n: u8) -> (Issuer, Vec<zk_mesh::credential::EscrowEntry>) {
    let issuer = Issuer::generate();
    let escrow = (0..n)
        .map(|i| {
            issuer
                .issue(DeviceId([i; 16]), DeviceType(1), NET, Period(1))
                .unwrap()
                .1
        })
        .collect();
    (issuer, escrow)
}

fn nym(e: &zk_mesh::credential::EscrowEntry, epoch: u64) -> [u8; 48] {
    compute_pseudonym(
        &e.nym_secrets,
        &Context {
            net: NET,
            period: Period(1),
            epoch,
        },
    )
    .unwrap()
}

#[test]
fn revoked_device_listed_for_30_epochs() {
    let op = Operator::generate();
    let (_i, escrow) = fleet(5);
    let lists = precompute(
        &op,
        &escrow,
        &[DeviceId([3; 16])],
        NET,
        Period(1),
        100,
        30,
        1,
    )
    .unwrap();
    assert_eq!(lists.len(), 30);
    let mut store = RevocationStore::default();
    for l in &lists {
        assert!(store.insert(&op.public(), l).unwrap());
    }
    for epoch in 100..130 {
        assert_eq!(
            store.check(epoch, &nym(&escrow[3], epoch)),
            Coverage::Revoked
        );
        assert_eq!(store.check(epoch, &nym(&escrow[2], epoch)), Coverage::Clear);
    }
}

#[test]
fn epoch_31_not_covered() {
    let op = Operator::generate();
    let (_i, escrow) = fleet(2);
    let mut store = RevocationStore::default();
    for l in precompute(&op, &escrow, &[], NET, Period(1), 100, 30, 1).unwrap() {
        store.insert(&op.public(), &l).unwrap();
    }
    assert_eq!(
        store.check(130, &nym(&escrow[0], 130)),
        Coverage::NotCovered
    );
}

#[test]
fn older_sequence_ignored() {
    let op = Operator::generate();
    let (_i, escrow) = fleet(3);
    let new = precompute(
        &op,
        &escrow,
        &[DeviceId([1; 16])],
        NET,
        Period(1),
        100,
        1,
        2,
    )
    .unwrap();
    let old = precompute(&op, &escrow, &[], NET, Period(1), 100, 1, 1).unwrap();
    let mut store = RevocationStore::default();
    assert!(store.insert(&op.public(), &new[0]).unwrap());
    assert!(
        !store.insert(&op.public(), &old[0]).unwrap(),
        "an older list must not replace a newer one"
    );
    assert_eq!(store.check(100, &nym(&escrow[1], 100)), Coverage::Revoked);
    assert_eq!(store.sequence(100), Some(2));
}

#[test]
fn forged_list_rejected() {
    let op = Operator::generate();
    let rogue = Operator::generate();
    let (_i, escrow) = fleet(2);
    let forged = precompute(&rogue, &escrow, &[], NET, Period(1), 100, 1, 9).unwrap();
    let mut store = RevocationStore::default();
    assert!(store.insert(&op.public(), &forged[0]).is_err());
    let mut tampered = precompute(&op, &escrow, &[], NET, Period(1), 100, 1, 9)
        .unwrap()
        .remove(0);
    let n = tampered.len();
    tampered[n - 70] ^= 1;
    assert!(store.insert(&op.public(), &tampered).is_err());
    assert!(store.insert(&op.public(), &[1, 2, 3]).is_err());
}

#[test]
fn coverage_expired_admits_with_one_alarm_per_epoch() {
    let store = RevocationStore::default();
    let mut guard = CoverageGuard::default();
    let p = [9u8; 48];
    let (c1, e1) = guard.check(&store, 200, &p);
    let (c2, e2) = guard.check(&store, 200, &[8u8; 48]);
    assert_eq!((c1, c2), (Coverage::NotCovered, Coverage::NotCovered));
    assert_eq!(e1, Some(Event::Alarm(p, Reason::RevocationCoverageExpired)));
    assert_eq!(e2, None, "one alarm per epoch");
    let (_c3, e3) = guard.check(&store, 201, &p);
    assert!(e3.is_some(), "a new epoch alarms again");
}
