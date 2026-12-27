use rand::rngs::OsRng;
use zk_ead3::owner::*;
use zk_ead3::role_proof::{enroll, RolePolicy};
use zk_ead3::testkeys::*;

fn objects(k: &OwnerKey) -> [(u8, Vec<u8>); 3] {
    let (_, c) = enroll(&mut OsRng, 3);
    let rec = DeviceRecord {
        owner_id: k.id(),
        cred_i: bytes(CRED_I),
        commitment: c,
        not_after: 1_900_000_000,
        version: 4,
    };
    let pol = Policy {
        owner_id: k.id(),
        network_id: 77,
        gateway: gateway_id(&bytes(CRED_R)),
        version: 9,
        not_after: 1_900_000_000,
        roles: RolePolicy::new(vec![5, 3, 9, 1]).unwrap(),
    };
    let rl = RevocationList::new(
        k.id(),
        12,
        1_800_000_000,
        vec![vec![0x2b], vec![0x01, 0x02]],
    );
    [
        (1, rec.sign(k).unwrap()),
        (2, pol.sign(k).unwrap()),
        (3, rl.sign(k).unwrap()),
    ]
}

fn verifies(kind: u8, pk: &OwnerPublic, wire: &[u8]) -> Result<(), OwnerError> {
    match kind {
        1 => DeviceRecord::verify(pk, wire).map(|_| ()),
        2 => Policy::verify(pk, wire).map(|_| ()),
        _ => RevocationList::verify(pk, wire).map(|_| ()),
    }
}

#[test]
fn owner_objects_round_trip_deterministically() {
    let k = OwnerKey::generate(&mut OsRng);
    let pk = k.public();
    let (_, c) = enroll(&mut OsRng, 3);
    let rec = DeviceRecord {
        owner_id: k.id(),
        cred_i: bytes(CRED_I),
        commitment: c,
        not_after: 1_900_000_000,
        version: 4,
    };
    let wire = rec.sign(&k).unwrap();
    assert_eq!(DeviceRecord::verify(&pk, &wire).unwrap(), rec);
    assert_eq!(
        rec.sign(&k).unwrap(),
        wire,
        "Ed25519 and the encoding are deterministic"
    );

    let pol = Policy {
        owner_id: k.id(),
        network_id: 77,
        gateway: gateway_id(&bytes(CRED_R)),
        version: 9,
        not_after: 1_900_000_000,
        roles: RolePolicy::new(vec![5, 3, 9, 1]).unwrap(),
    };
    let wire = pol.sign(&k).unwrap();
    assert_eq!(wire.len(), Policy::encoded_len(4));
    let back = Policy::verify(&pk, &wire).unwrap();
    assert_eq!(back, pol);
    assert_eq!(back.roles.roles(), &[5, 3, 9, 1], "role order is kept");

    let rl = RevocationList::new(
        k.id(),
        12,
        1_800_000_000,
        vec![vec![0x2b], vec![1, 2], vec![0x2b]],
    );
    assert_eq!(
        rl.revoked,
        vec![vec![1, 2], vec![0x2b]],
        "sorted, deduplicated"
    );
    let back = RevocationList::verify(&pk, &rl.sign(&k).unwrap()).unwrap();
    assert_eq!(back, rl);
    assert!(back.is_revoked(&[0x2b]) && !back.is_revoked(&[0x2c]));

    let pk2 = OwnerPublic::from_bytes(&pk.to_bytes()).unwrap();
    assert_eq!(pk2.id(), k.id());
    let k2 = OwnerKey::from_bytes(&k.to_bytes());
    assert_eq!(k2.public(), pk);
}

#[test]
fn any_change_to_an_owner_object_is_rejected() {
    let k = OwnerKey::generate(&mut OsRng);
    let pk = k.public();
    for (kind, wire) in objects(&k) {
        assert_eq!(verifies(kind, &pk, &wire), Ok(()));
        for i in 0..wire.len() {
            for bit in [0x01u8, 0x80] {
                let mut bad = wire.clone();
                bad[i] ^= bit;
                assert!(verifies(kind, &pk, &bad).is_err(), "kind {kind} byte {i}");
            }
        }
        for cut in 0..wire.len() {
            assert!(verifies(kind, &pk, &wire[..cut]).is_err());
        }
        let mut longer = wire.clone();
        longer.push(0);
        assert!(verifies(kind, &pk, &longer).is_err());
        // Each kind verifies only as itself.
        for other in [1u8, 2, 3].into_iter().filter(|o| *o != kind) {
            assert_eq!(
                verifies(other, &pk, &wire),
                Err(OwnerError::Encoding("wrong object kind"))
            );
        }
    }
}

#[test]
fn another_owner_cannot_sign_or_be_named() {
    let k = OwnerKey::generate(&mut OsRng);
    let mallory = OwnerKey::generate(&mut OsRng);
    for (kind, wire) in objects(&mallory) {
        assert_eq!(
            verifies(kind, &k.public(), &wire),
            Err(OwnerError::BadSignature)
        );
    }
    // An owner can't sign an object naming another owner.
    let (_, c) = enroll(&mut OsRng, 1);
    let rec = DeviceRecord {
        owner_id: k.id(),
        cred_i: bytes(CRED_I),
        commitment: c,
        not_after: 0,
        version: 0,
    };
    assert_eq!(rec.sign(&mallory), Err(OwnerError::WrongOwner));
}

#[test]
fn policies_are_limited_to_sixteen_roles() {
    let k = OwnerKey::generate(&mut OsRng);
    let mut p = Policy {
        owner_id: k.id(),
        network_id: 1,
        gateway: [0; 32],
        version: 1,
        not_after: 0,
        roles: RolePolicy::first_n(MAX_POLICY_ROLES).unwrap(),
    };
    assert_eq!(p.sign(&k).unwrap().len(), 131 + 8 * 16);
    p.roles = RolePolicy::first_n(MAX_POLICY_ROLES + 1).unwrap();
    assert_eq!(p.sign(&k), Err(OwnerError::Invalid("role count")));
}
