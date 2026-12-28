use zk_mesh::credential::{DeviceId, DeviceType, Issuer, NetworkId, Period, ISSUER_MESSAGES};

fn ids(n: u8) -> (DeviceId, NetworkId) {
    (DeviceId([n; 16]), NetworkId([0xAB; 16]))
}

#[test]
fn issue_then_verify_signature() {
    let issuer = Issuer::generate();
    let (dev, net) = ids(1);
    let (cred, _escrow) = issuer.issue(dev, DeviceType(3), net, Period(7)).unwrap();
    assert!(cred.verify(&issuer.public()).is_ok());
    // A different issuer's key must not verify it.
    assert!(cred.verify(&Issuer::generate().public()).is_err());
}

#[test]
fn attribute_layout_is_identical_across_types() {
    let issuer = Issuer::generate();
    let (d1, net) = ids(1);
    let (c1, _) = issuer.issue(d1, DeviceType(1), net, Period(1)).unwrap();
    let (c7, _) = issuer
        .issue(DeviceId([2; 16]), DeviceType(7), net, Period(1))
        .unwrap();
    assert_eq!(c1.issuer_messages().len(), ISSUER_MESSAGES);
    assert_eq!(c7.issuer_messages().len(), ISSUER_MESSAGES);
    assert_eq!(ISSUER_MESSAGES, 4);
    let lens = |c: &zk_mesh::credential::DeviceCredential| {
        c.issuer_messages().iter().map(Vec::len).collect::<Vec<_>>()
    };
    assert_eq!(lens(&c1), lens(&c7));
}

#[test]
fn escrow_has_nym_secrets() {
    let issuer = Issuer::generate();
    let (dev, net) = ids(9);
    let (cred, escrow) = issuer.issue(dev, DeviceType(2), net, Period(3)).unwrap();
    assert_eq!(escrow.device, dev);
    assert_eq!(escrow.nym_secrets.len(), 1);
    assert_eq!(escrow.nym_secrets, cred.nym_secrets());
}

#[test]
fn credential_roundtrips_through_json() {
    let issuer = Issuer::generate();
    let (dev, net) = ids(4);
    let (cred, _) = issuer.issue(dev, DeviceType(5), net, Period(2)).unwrap();
    let text = serde_json::to_string(&cred).unwrap();
    let back: zk_mesh::credential::DeviceCredential = serde_json::from_str(&text).unwrap();
    assert!(back.verify(&issuer.public()).is_ok());
}
