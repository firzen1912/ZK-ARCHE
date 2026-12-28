use zk_mesh::gossip::{GossipMsg, Signed};
use zk_mesh::verifier_id::{Operator, VerifierIdentity};
use zk_mesh::view::{NetStatus, View};

const P: [u8; 48] = [3; 48];

fn three() -> (Operator, Vec<VerifierIdentity>) {
    let op = Operator::generate();
    let v = ["v1", "v2", "v3"]
        .iter()
        .map(|n| VerifierIdentity::generate(n, &op))
        .collect();
    (op, v)
}

#[test]
fn device_seen_by_two_is_trusted_networkwide() {
    let (_op, v) = three();
    let recs: Vec<_> = v.iter().map(|x| x.record.clone()).collect();
    let mut view = View::default();
    view.apply(
        &recs,
        &Signed::new(
            &v[0],
            &GossipMsg::Sighting {
                p: P,
                epoch: 1,
                at: 10,
            },
        ),
    )
    .unwrap();
    assert_eq!(view.status(1, 2)[&P], NetStatus::Insufficient);
    view.apply(
        &recs,
        &Signed::new(
            &v[1],
            &GossipMsg::Sighting {
                p: P,
                epoch: 1,
                at: 11,
            },
        ),
    )
    .unwrap();
    assert_eq!(view.status(1, 2)[&P], NetStatus::Trusted);
}

#[test]
fn single_verifier_quarantine_notice_insufficient() {
    let (_op, v) = three();
    let recs: Vec<_> = v.iter().map(|x| x.record.clone()).collect();
    let mut view = View::default();
    for (i, x) in v.iter().enumerate() {
        view.apply(
            &recs,
            &Signed::new(
                x,
                &GossipMsg::Sighting {
                    p: P,
                    epoch: 1,
                    at: 10 + i as u64,
                },
            ),
        )
        .unwrap();
    }
    view.apply(
        &recs,
        &Signed::new(
            &v[0],
            &GossipMsg::Quarantine {
                p: P,
                epoch: 1,
                at: 50,
            },
        ),
    )
    .unwrap();
    assert_eq!(
        view.status(1, 2)[&P],
        NetStatus::Trusted,
        "one lying verifier cannot quarantine"
    );
    view.apply(
        &recs,
        &Signed::new(
            &v[1],
            &GossipMsg::Quarantine {
                p: P,
                epoch: 1,
                at: 51,
            },
        ),
    )
    .unwrap();
    assert_eq!(view.status(1, 2)[&P], NetStatus::Quarantined);
    // Readmission: newer sightings from both quarantining verifiers lift it.
    view.apply(
        &recs,
        &Signed::new(
            &v[0],
            &GossipMsg::Sighting {
                p: P,
                epoch: 1,
                at: 60,
            },
        ),
    )
    .unwrap();
    view.apply(
        &recs,
        &Signed::new(
            &v[1],
            &GossipMsg::Sighting {
                p: P,
                epoch: 1,
                at: 61,
            },
        ),
    )
    .unwrap();
    assert_eq!(view.status(1, 2)[&P], NetStatus::Trusted);
}

#[test]
fn forged_gossip_signature_ignored() {
    let (_op, v) = three();
    let recs: Vec<_> = v.iter().map(|x| x.record.clone()).collect();
    let rogue_op = Operator::generate();
    let impostor = VerifierIdentity::generate("v1", &rogue_op); // same name, wrong key
    let mut view = View::default();
    assert!(view
        .apply(
            &recs,
            &Signed::new(
                &impostor,
                &GossipMsg::Sighting {
                    p: P,
                    epoch: 1,
                    at: 1
                }
            )
        )
        .is_err());
    let mut s = Signed::new(
        &v[0],
        &GossipMsg::Sighting {
            p: P,
            epoch: 1,
            at: 1,
        },
    );
    s.body[5] ^= 1;
    assert!(view.apply(&recs, &s).is_err());
    assert!(view.status(1, 1).is_empty());
}

#[test]
fn signed_roundtrip_and_garbage() {
    let (_op, v) = three();
    let s = Signed::new(
        &v[2],
        &GossipMsg::Alarm {
            at: 5,
            text: "clone".into(),
        },
    );
    assert_eq!(Signed::from_bytes(&s.to_bytes()).unwrap(), s);
    for n in [0usize, 1, 50, 70000] {
        assert!(Signed::from_bytes(&vec![0xFF; n]).is_err());
    }
}

#[test]
fn only_latest_per_verifier_and_subject_kept() {
    let (_op, v) = three();
    let recs: Vec<_> = v.iter().map(|x| x.record.clone()).collect();
    let mut view = View::default();
    for at in 1..=100 {
        view.apply(
            &recs,
            &Signed::new(&v[0], &GossipMsg::Sighting { p: P, epoch: 1, at }),
        )
        .unwrap();
    }
    assert_eq!(view.all().len(), 1);
    let old = Signed::new(
        &v[0],
        &GossipMsg::Sighting {
            p: P,
            epoch: 1,
            at: 50,
        },
    );
    assert!(!view.apply(&recs, &old).unwrap(), "older message ignored");
    let (msgs, seq) = view.since(0);
    assert_eq!(msgs.len(), 1);
    assert!(view.since(seq).0.is_empty());
}
