use zk_mesh::credential::{DeviceId, DeviceType, Issuer, NetworkId, Period};
use zk_mesh::nym::{compute_pseudonym, library_pseudonym, unmask, Context};

fn ctx(epoch: u64) -> Context {
    Context {
        net: NetworkId([7; 16]),
        period: Period(1),
        epoch,
    }
}

#[test]
fn recomputed_equals_library_pseudonym() {
    let issuer = Issuer::generate();
    let (cred, escrow) = issuer
        .issue(
            DeviceId([1; 16]),
            DeviceType(2),
            NetworkId([7; 16]),
            Period(1),
        )
        .unwrap();
    let from_library = library_pseudonym(&cred, &issuer.public(), &ctx(42)).unwrap();
    assert_eq!(
        compute_pseudonym(&escrow.nym_secrets, &ctx(42)).unwrap(),
        from_library
    );
}

#[test]
fn unmask_finds_device_among_500() {
    let issuer = Issuer::generate();
    let mut escrow = Vec::new();
    for i in 0..500u16 {
        let mut id = [0u8; 16];
        id[..2].copy_from_slice(&i.to_be_bytes());
        // Escrow entries only: issuing 500 real credentials is not needed to test the search.
        let (_c, e) = issuer
            .issue(DeviceId(id), DeviceType(1), NetworkId([7; 16]), Period(1))
            .unwrap();
        escrow.push(e);
    }
    let target = &escrow[317];
    let p = compute_pseudonym(&target.nym_secrets, &ctx(5)).unwrap();
    assert_eq!(unmask(&escrow, &p, &ctx(5)), Some(target.device));
    assert_eq!(unmask(&escrow, &[0u8; 48], &ctx(5)), None);
}

#[test]
fn different_epochs_give_different_pseudonyms() {
    let issuer = Issuer::generate();
    let (_c, e) = issuer
        .issue(
            DeviceId([3; 16]),
            DeviceType(1),
            NetworkId([7; 16]),
            Period(1),
        )
        .unwrap();
    assert_ne!(
        compute_pseudonym(&e.nym_secrets, &ctx(1)).unwrap(),
        compute_pseudonym(&e.nym_secrets, &ctx(2)).unwrap()
    );
}

#[test]
fn context_id_is_fixed_layout() {
    let id = ctx(0x0102).id();
    assert!(id.starts_with(b"zk-mesh/ctx/v1"));
    assert_eq!(id.len(), b"zk-mesh/ctx/v1".len() + 16 + 4 + 8);
}
