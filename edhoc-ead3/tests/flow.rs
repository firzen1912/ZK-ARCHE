use curve25519_dalek::ristretto::RistrettoPoint;
use lakers::{
    credential_check_or_fetch, Credential, CredentialTransfer, EADItem, EDHOCMethod, EDHOCSuite,
    EdhocInitiator, EdhocMessageBuffer,
};
use rand::rngs::OsRng;
use std::io;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;
use zk_ead3::flow::*;
use zk_ead3::owner::{
    gateway_id, DeviceRecord, OwnerError, OwnerKey, Policy, RevocationList, MAX_POLICY_ROLES,
};
use zk_ead3::role_proof::{enroll, ProofError, RolePolicy, RoleSecret};
use zk_ead3::testkeys::*;

/// The gateway's clock in these tests (unix seconds).
const NOW: u64 = 1_800_000_000;
const LATER: u64 = NOW + 365 * 86_400;
const NETWORK: u64 = 42;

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

fn owner() -> OwnerKey {
    OwnerKey::generate(&mut OsRng)
}

fn record(o: &OwnerKey, c: RistrettoPoint, not_after: u64, version: u64) -> Vec<u8> {
    DeviceRecord {
        owner_id: o.id(),
        cred_i: bytes(CRED_I),
        commitment: c,
        not_after,
        version,
    }
    .sign(o)
    .unwrap()
}

fn plain_registry() -> Registry {
    let mut reg = Registry::default();
    reg.insert_plain(bytes(CRED_I)).unwrap();
    reg
}

fn signed_registry(o: &OwnerKey, c: RistrettoPoint) -> Registry {
    let mut reg = Registry::default();
    reg.insert_signed(&o.public(), &record(o, c, LATER, 1), NOW)
        .unwrap();
    reg
}

fn policy_for(o: &OwnerKey, cred_r: &[u8], roles: RolePolicy, version: u64) -> Policy {
    Policy {
        owner_id: o.id(),
        network_id: NETWORK,
        gateway: gateway_id(cred_r),
        version,
        not_after: LATER,
        roles,
    }
}

fn gw_policy(o: &OwnerKey, roles: RolePolicy, version: u64) -> GatewayPolicy {
    let wire = policy_for(o, &bytes(CRED_R), roles, version)
        .sign(o)
        .unwrap();
    GatewayPolicy::new(&o.public(), wire, &bytes(CRED_R), NOW).unwrap()
}

fn claim(o: &OwnerKey, secret: RoleSecret, c: RistrettoPoint) -> RoleClaim {
    RoleClaim {
        secret,
        commitment: c,
        owner: o.public(),
        k_min: 1,
    }
}

fn initiator(role: Option<RoleClaim>) -> InitiatorConfig {
    InitiatorConfig {
        i: key(I),
        cred_i: bytes(CRED_I),
        cred_r: Some(bytes(CRED_R)),
        role,
    }
}

fn responder(reg: Registry, policy: Option<GatewayPolicy>) -> ResponderConfig {
    ResponderConfig {
        policy,
        now: Some(NOW),
        ..ResponderConfig::plain(key(R), bytes(CRED_R), reg)
    }
}

type Outcome = (
    Result<InitiatorReport, FlowError>,
    Result<ResponderReport, FlowError>,
);

fn run_with(ini: InitiatorConfig, res: ResponderConfig, versions: &mut VersionStore) -> Outcome {
    let (mut a, mut b) = pair();
    let server = thread::spawn(move || {
        let r = run_responder(&mut b, &res);
        drop(b); // close the channel so a waiting initiator sees EOF
        r
    });
    let i = run_initiator(&mut a, &ini, versions);
    drop(a);
    (i, server.join().unwrap())
}

fn run(ini: InitiatorConfig, res: ResponderConfig) -> Outcome {
    run_with(ini, res, &mut VersionStore::default())
}

/// A device that ignores EAD_2 and sends the given EAD_3: plays a non-compliant device.
fn rogue_device(
    res: ResponderConfig,
    ead_3: Option<EADItem>,
) -> Result<ResponderReport, FlowError> {
    let (mut a, mut b) = pair();
    let server = thread::spawn(move || {
        let r = run_responder(&mut b, &res);
        drop(b);
        r
    });
    let crypto = lakers_crypto_rustcrypto::Crypto::new(OsRng);
    let ini = EdhocInitiator::new(crypto, EDHOCMethod::StatStat, EDHOCSuite::CipherSuite2);
    let (ini, m1) = ini.prepare_message_1(None, &None).unwrap();
    a.send(m1.as_slice()).unwrap();
    let m2 = EdhocMessageBuffer::new_from_slice(&a.recv().unwrap()).unwrap();
    let (mut ini, _, id_cred_r, _ead_2) = ini.parse_message_2(&m2).unwrap();
    let cred_r = Credential::parse_ccs(&bytes(CRED_R)).unwrap();
    let cred_r = credential_check_or_fetch(Some(cred_r), id_cred_r).unwrap();
    ini.set_identity(key(I), Credential::parse_ccs(&bytes(CRED_I)).unwrap())
        .unwrap();
    let ini = ini.verify_message_2(cred_r).unwrap();
    let (_, m3, _) = ini
        .prepare_message_3(CredentialTransfer::ByReference, &ead_3)
        .unwrap();
    a.send(m3.as_slice()).unwrap();
    let _ = a.recv();
    drop(a);
    server.join().unwrap()
}

fn not_admitted(i: &Result<InitiatorReport, FlowError>) -> bool {
    matches!(i, Err(FlowError::Io(_)))
}

fn bstr_hdr(len: usize) -> usize {
    if len < 24 {
        1
    } else if len < 256 {
        2
    } else {
        3
    }
}

#[test]
fn plain_edhoc_baseline_completes() {
    let (i, r) = run(initiator(None), responder(plain_registry(), None));
    let (i, r) = (i.unwrap(), r.unwrap());
    assert_eq!(i.exporter, r.exporter);
    assert_eq!(i.msg_len, r.msg_len);
    assert_eq!((i.ead2_len, i.ead3_len, i.n_roles), (0, 0, 0));

    // A gateway holding signed records also runs plain EDHOC when it has no policy.
    let o = owner();
    let (_, c) = enroll(&mut OsRng, 1);
    let (i, r) = run(initiator(None), responder(signed_registry(&o, c), None));
    assert!(i.is_ok() && r.is_ok(), "{i:?} {r:?}");
}

#[test]
fn role_proof_in_ead3_admits_every_allowed_role() {
    let o = owner();
    let mut last = [0usize; 4];
    for n in [1usize, 2, 4, 8, 16] {
        let roles = RolePolicy::first_n(n).unwrap();
        for &role in roles.roles() {
            let (secret, c) = enroll(&mut OsRng, role);
            let (i, r) = run(
                initiator(Some(claim(&o, secret, c))),
                responder(
                    signed_registry(&o, c),
                    Some(gw_policy(&o, roles.clone(), 1)),
                ),
            );
            let (i, r) = (i.unwrap(), r.unwrap());
            assert_eq!(i.exporter, r.exporter);
            assert_eq!(i.msg_len, r.msg_len);
            assert_eq!((i.ead2_len, i.ead3_len), (r.ead2_len, r.ead3_len));
            assert_eq!(i.n_roles, n);
            // label (1) + bstr header + signed policy / proof
            let pol = Policy::encoded_len(n);
            assert_eq!(i.ead2_len, 1 + bstr_hdr(pol) + pol);
            assert_eq!(i.ead3_len, 1 + bstr_hdr(64 * n) + 64 * n);
            if role == 1 {
                assert!(
                    i.msg_len[1] > last[1] && i.msg_len[2] > last[2],
                    "grows with n"
                );
                last = i.msg_len;
            }
        }
    }
    // 16 roles: message_2 is past 255 bytes, so it uses the patched 2-byte CBOR length.
    assert!(last[1] > 255, "{last:?}");
}

#[test]
fn wrong_commitment_at_gateway_is_rejected() {
    let o = owner();
    let roles = RolePolicy::first_n(2).unwrap();
    let (secret, c) = enroll(&mut OsRng, 1);
    let (_, other) = enroll(&mut OsRng, 1);
    let (i, r) = run(
        initiator(Some(claim(&o, secret, c))),
        responder(signed_registry(&o, other), Some(gw_policy(&o, roles, 1))),
    );
    assert!(
        matches!(r, Err(FlowError::Proof(ProofError::Invalid))),
        "{r:?}"
    );
    assert!(not_admitted(&i), "no message_4 means not admitted");
}

#[test]
fn gateway_with_a_different_set_rejects() {
    // A gateway that sends one owner-signed set ({1,2}) but checks against another ({2,3})
    // rejects: the proof is for the set the device received, and is bound to it.
    let o = owner();
    let (secret, c) = enroll(&mut OsRng, 2);
    let sent = policy_for(&o, &bytes(CRED_R), RolePolicy::new(vec![1, 2]).unwrap(), 1);
    let checked = policy_for(&o, &bytes(CRED_R), RolePolicy::new(vec![2, 3]).unwrap(), 1);
    let gp = GatewayPolicy::unchecked(sent.sign(&o).unwrap(), checked);
    let (_, r) = run(
        initiator(Some(claim(&o, secret, c))),
        responder(signed_registry(&o, c), Some(gp)),
    );
    assert!(
        matches!(r, Err(FlowError::Proof(ProofError::Invalid))),
        "{r:?}"
    );
}

#[test]
fn device_outside_the_set_sends_nothing() {
    let o = owner();
    let (secret, c) = enroll(&mut OsRng, 3);
    let (i, r) = run(
        initiator(Some(claim(&o, secret, c))),
        responder(
            signed_registry(&o, c),
            Some(gw_policy(&o, RolePolicy::new(vec![1, 2]).unwrap(), 1)),
        ),
    );
    assert!(
        matches!(i, Err(FlowError::Proof(ProofError::RoleNotInPolicy))),
        "{i:?}"
    );
    assert!(matches!(r, Err(FlowError::Io(_))), "no message_3: {r:?}");
}

#[test]
fn missing_or_unexpected_proof_is_rejected() {
    let o = owner();
    let (secret, c) = enroll(&mut OsRng, 1);
    let gp = || Some(gw_policy(&o, RolePolicy::first_n(2).unwrap(), 1));

    // A device that ignores the policy and sends no proof.
    let r = rogue_device(responder(signed_registry(&o, c), gp()), None);
    assert!(
        matches!(r, Err(FlowError::Rejected("missing role proof"))),
        "{r:?}"
    );
    // A small EAD_3 at a plain gateway.
    let r = rogue_device(
        responder(plain_registry(), None),
        Some(encode_ead3(&[1, 2, 3]).unwrap()),
    );
    assert!(
        matches!(r, Err(FlowError::Rejected("unexpected EAD_3"))),
        "{r:?}"
    );
    // A plain device meeting a role gateway, and a role device meeting a plain gateway.
    let (i, _) = run(initiator(None), responder(signed_registry(&o, c), gp()));
    assert!(
        matches!(i, Err(FlowError::Rejected("unexpected EAD_2"))),
        "{i:?}"
    );
    let (i, _) = run(
        initiator(Some(claim(&o, secret, c))),
        responder(signed_registry(&o, c), None),
    );
    assert!(
        matches!(i, Err(FlowError::Rejected("missing policy in EAD_2"))),
        "{i:?}"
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
fn ead_encodings_round_trip_and_are_strict() {
    for len in [0usize, 23, 24, 255, 256, 1024] {
        let data = vec![0xab; len];
        assert_eq!(decode_ead3(&encode_ead3(&data).unwrap()).unwrap(), data);
        assert_eq!(decode_ead2(&encode_ead2(&data).unwrap()).unwrap(), data);
    }
    let mut item = encode_ead3(&[1, 2, 3]).unwrap();
    item.is_critical = false;
    assert!(decode_ead3(&item).is_err());
    // the labels differ: a policy is never read as a proof, nor the reverse
    assert!(decode_ead3(&encode_ead2(&[1, 2, 3]).unwrap()).is_err());
    assert!(decode_ead2(&encode_ead3(&[1, 2, 3]).unwrap()).is_err());
    // non-minimal header: 3 bytes declared with 0x58
    let bad = EADItem {
        label: EAD_LABEL_ROLE_PROOF,
        is_critical: true,
        value: Some(EdhocMessageBuffer::new_from_slice(&[0x58, 3, 1, 2, 3]).unwrap()),
    };
    assert!(decode_ead3(&bad).is_err());
}

#[test]
fn largest_supported_set_works_and_the_next_is_refused() {
    let o = owner();
    let roles = RolePolicy::first_n(MAX_EDHOC_ROLES).unwrap();
    let (secret, c) = enroll(&mut OsRng, MAX_EDHOC_ROLES as u64);
    let (i, r) = run(
        initiator(Some(claim(&o, secret, c))),
        responder(signed_registry(&o, c), Some(gw_policy(&o, roles, 1))),
    );
    assert!(i.is_ok() && r.is_ok(), "{i:?} {r:?}");
    assert_eq!(MAX_EDHOC_ROLES, MAX_POLICY_ROLES);

    // The owner can't sign a 17-role policy, so no gateway can send one.
    let big = policy_for(
        &o,
        &bytes(CRED_R),
        RolePolicy::first_n(MAX_EDHOC_ROLES + 1).unwrap(),
        1,
    );
    assert_eq!(big.sign(&o), Err(OwnerError::Invalid("role count")));
}

#[test]
fn oversized_message_3_is_rejected_before_parsing() {
    // A 16-role-sized EAD_3 sent to a gateway with a 2-role policy is refused by size, before
    // lakers copies it into its buffers.
    let o = owner();
    let (_, c) = enroll(&mut OsRng, 1);
    let r = rogue_device(
        responder(
            signed_registry(&o, c),
            Some(gw_policy(&o, RolePolicy::first_n(2).unwrap(), 1)),
        ),
        Some(encode_ead3(&[7u8; 64 * 16]).unwrap()),
    );
    assert!(
        matches!(r, Err(FlowError::Rejected("message_3 too long"))),
        "{r:?}"
    );
}

// ---- Owner signatures (G1) ----

#[test]
fn policy_for_another_gateway_is_rejected() {
    let o = owner();
    let (secret, c) = enroll(&mut OsRng, 1);
    // Owner-signed, but names a different gateway credential.
    let other = policy_for(
        &o,
        b"another gateway's CRED_R",
        RolePolicy::first_n(4).unwrap(),
        1,
    );
    let wire = other.sign(&o).unwrap();
    // An honest gateway won't load it ...
    assert!(matches!(
        GatewayPolicy::new(&o.public(), wire.clone(), &bytes(CRED_R), NOW),
        Err(FlowError::Rejected("policy names another gateway"))
    ));
    // ... and a device refuses it from a gateway that sends it anyway (replay of another
    // gateway's policy), without sending message_3.
    let (i, r) = run(
        initiator(Some(claim(&o, secret, c))),
        responder(
            signed_registry(&o, c),
            Some(GatewayPolicy::unchecked(wire, other)),
        ),
    );
    assert!(
        matches!(i, Err(FlowError::Rejected("policy names another gateway"))),
        "{i:?}"
    );
    assert!(matches!(r, Err(FlowError::Io(_))), "{r:?}");
}

#[test]
fn older_policy_version_is_rejected_after_a_newer_one() {
    let o = owner();
    let (secret, c) = enroll(&mut OsRng, 1);
    let mut versions = VersionStore::default();
    let roles = RolePolicy::first_n(4).unwrap();
    let go = |v: u64, versions: &mut VersionStore| {
        run_with(
            initiator(Some(claim(&o, secret.clone(), c))),
            responder(
                signed_registry(&o, c),
                Some(gw_policy(&o, roles.clone(), v)),
            ),
            versions,
        )
    };
    assert!(go(5, &mut versions).0.is_ok());
    assert_eq!(versions.get(&o.id(), NETWORK), Some(5));
    assert!(
        go(5, &mut versions).0.is_ok(),
        "the same version again is fine"
    );
    let (i, r) = go(4, &mut versions);
    assert!(
        matches!(
            i,
            Err(FlowError::Rejected("policy older than one already seen"))
        ),
        "{i:?}"
    );
    assert!(matches!(r, Err(FlowError::Io(_))), "no proof sent: {r:?}");
    assert!(go(6, &mut versions).0.is_ok());
    assert_eq!(versions.get(&o.id(), NETWORK), Some(6));

    // The store survives a reboot (flash).
    let saved = VersionStore::from_bytes(&versions.to_bytes()).unwrap();
    assert_eq!(saved, versions);
    assert!(VersionStore::from_bytes(&[0; 23]).is_err());
}

#[test]
fn k_min_is_enforced() {
    let o = owner();
    let (secret, c) = enroll(&mut OsRng, 1);
    let mut cl = claim(&o, secret, c);
    cl.k_min = 4;
    let (i, r) = run(
        initiator(Some(cl.clone())),
        responder(
            signed_registry(&o, c),
            Some(gw_policy(&o, RolePolicy::first_n(3).unwrap(), 1)),
        ),
    );
    assert!(
        matches!(
            i,
            Err(FlowError::Rejected("policy has fewer than k_min roles"))
        ),
        "{i:?}"
    );
    assert!(matches!(r, Err(FlowError::Io(_))), "{r:?}");
    let (i, _) = run(
        initiator(Some(cl)),
        responder(
            signed_registry(&o, c),
            Some(gw_policy(&o, RolePolicy::first_n(4).unwrap(), 1)),
        ),
    );
    assert!(i.is_ok(), "{i:?}");
    assert_eq!(DEFAULT_K_MIN, 2);
}

#[test]
fn revoked_device_is_rejected() {
    let o = owner();
    let (secret, c) = enroll(&mut OsRng, 1);
    let roles = RolePolicy::first_n(2).unwrap();
    let kid = Credential::parse_ccs(&bytes(CRED_I))
        .unwrap()
        .kid
        .unwrap()
        .as_slice()
        .to_vec();
    let list = |seq: u64, issued: u64, kids: Vec<Vec<u8>>| {
        RevocationList::new(o.id(), seq, issued, kids)
            .sign(&o)
            .unwrap()
    };
    let go = |reg: Registry, max_age: Option<u64>| {
        let mut res = responder(reg, Some(gw_policy(&o, roles.clone(), 1)));
        res.max_revocation_age = max_age;
        run(initiator(Some(claim(&o, secret.clone(), c))), res)
    };

    // A list that names another device admits; one that names this device refuses.
    let mut reg = signed_registry(&o, c);
    reg.set_revocation_list(&o.public(), &list(1, NOW, vec![vec![0x99]]), NOW)
        .unwrap();
    assert!(go(reg.clone(), Some(3600)).1.is_ok());
    reg.set_revocation_list(
        &o.public(),
        &list(2, NOW, vec![kid.clone(), vec![0x99]]),
        NOW,
    )
    .unwrap();
    let (i, r) = go(reg.clone(), None);
    assert!(
        matches!(r, Err(FlowError::Rejected("device revoked"))),
        "{r:?}"
    );
    assert!(not_admitted(&i));

    // Rolling back to an older list, a list from another owner, or one from the future: refused.
    assert!(reg
        .set_revocation_list(&o.public(), &list(2, NOW, vec![]), NOW)
        .is_err());
    let mallory = owner();
    let forged = RevocationList::new(o.id(), 9, NOW, vec![])
        .sign(&mallory)
        .unwrap_err();
    assert_eq!(forged, OwnerError::WrongOwner);
    assert!(matches!(
        reg.set_revocation_list(
            &o.public(),
            &RevocationList::new(mallory.id(), 9, NOW, vec![])
                .sign(&mallory)
                .unwrap(),
            NOW
        ),
        Err(FlowError::Owner(OwnerError::BadSignature))
    ));
    assert!(reg
        .set_revocation_list(&o.public(), &list(3, NOW + 3600, vec![]), NOW)
        .is_err());

    // No list, or a stale one, when the gateway requires a fresh list: refused.
    let r = go(signed_registry(&o, c), Some(3600)).1;
    assert!(
        matches!(r, Err(FlowError::Rejected("no revocation list"))),
        "{r:?}"
    );
    let mut reg = signed_registry(&o, c);
    reg.set_revocation_list(&o.public(), &list(1, NOW - 7200, vec![]), NOW)
        .unwrap();
    let r = go(reg, Some(3600)).1;
    assert!(
        matches!(r, Err(FlowError::Rejected("revocation list too old"))),
        "{r:?}"
    );
}

#[test]
fn expired_record_is_rejected_by_the_gateway() {
    let o = owner();
    let (secret, c) = enroll(&mut OsRng, 1);
    let roles = RolePolicy::first_n(2).unwrap();
    let mut reg = Registry::default();
    reg.insert_signed(&o.public(), &record(&o, c, NOW + 10, 1), NOW)
        .unwrap();
    // Valid when synced; the gateway's clock has since passed not-after.
    let mut res = responder(reg, Some(gw_policy(&o, roles, 1)));
    res.now = Some(NOW + 11);
    let (i, r) = run(initiator(Some(claim(&o, secret, c))), res);
    assert!(
        matches!(r, Err(FlowError::Rejected("device record expired"))),
        "{r:?}"
    );
    assert!(not_admitted(&i));

    // An expired record isn't accepted at sync either; a newer version replaces an older one.
    let mut reg = Registry::default();
    assert!(matches!(
        reg.insert_signed(&o.public(), &record(&o, c, NOW - 1, 1), NOW),
        Err(FlowError::Rejected("device record expired"))
    ));
    reg.insert_signed(&o.public(), &record(&o, c, LATER, 2), NOW)
        .unwrap();
    assert!(reg
        .insert_signed(&o.public(), &record(&o, c, LATER, 2), NOW)
        .is_err());
    assert!(reg
        .insert_signed(&o.public(), &record(&o, c, LATER, 1), NOW)
        .is_err());
    reg.insert_signed(&o.public(), &record(&o, c, LATER, 3), NOW)
        .unwrap();
    assert_eq!(reg.len(), 1);
    // A record signed by someone else is refused at sync.
    let mallory = owner();
    assert!(matches!(
        Registry::default().insert_signed(&o.public(), &record(&mallory, c, LATER, 1), NOW),
        Err(FlowError::Owner(OwnerError::BadSignature))
    ));
}

#[test]
fn malicious_gateway_cannot_choose_the_policy() {
    // In every case the device refuses before sending message_3, so the gateway gets no proof.
    let o = owner();
    let (secret, c) = enroll(&mut OsRng, 2);
    let gateway_owner = owner(); // the gateway's own key, not the device's owner
    let roles = RolePolicy::new(vec![2]).unwrap(); // a one-role probe
    let made_up = policy_for(&gateway_owner, &bytes(CRED_R), roles.clone(), 99);
    let real = policy_for(
        &o,
        &bytes(CRED_R),
        RolePolicy::new(vec![1, 2, 3]).unwrap(),
        1,
    );
    let mut tampered = real.sign(&o).unwrap();
    let last_role = tampered.len() - 64 - 1;
    tampered[last_role] ^= 1; // role 3 becomes 2: the signature no longer verifies
    let mut unsigned = made_up.sign(&gateway_owner).unwrap();
    let len = unsigned.len();
    unsigned[len - 64..].fill(0);

    let cases: Vec<(Vec<u8>, Policy)> = vec![
        (made_up.sign(&gateway_owner).unwrap(), made_up.clone()), // self-signed
        (unsigned, made_up.clone()),                              // no valid signature
        (tampered, real.clone()),                                 // owner's policy, edited
        (b"not a policy".to_vec(), made_up.clone()),              // garbage
    ];
    for (wire, checked) in cases {
        let (i, r) = run(
            initiator(Some(claim(&o, secret.clone(), c))),
            responder(
                signed_registry(&o, c),
                Some(GatewayPolicy::unchecked(wire, checked)),
            ),
        );
        assert!(matches!(i, Err(FlowError::Owner(_))), "{i:?}");
        assert!(matches!(r, Err(FlowError::Io(_))), "no message_3: {r:?}");
    }
}

#[test]
fn device_admits_a_gateway_it_never_met_only_if_the_owner_vouches() {
    let o = owner();
    let (secret, c) = enroll(&mut OsRng, 1);
    let roles = RolePolicy::first_n(4).unwrap();
    let mut ini = initiator(Some(claim(&o, secret.clone(), c)));
    ini.cred_r = None;
    let mut res = responder(
        signed_registry(&o, c),
        Some(gw_policy(&o, roles.clone(), 1)),
    );
    res.cred_r_by_value = true;
    let (i, r) = run(ini, res);
    let (i, r) = (i.unwrap(), r.unwrap());
    assert_eq!(i.exporter, r.exporter);

    // Without an owner to vouch, a device must know CRED_R in advance.
    let mut ini = initiator(None);
    ini.cred_r = None;
    let mut res = responder(plain_registry(), None);
    res.cred_r_by_value = true;
    let (i, _) = run(ini, res);
    assert!(matches!(i, Err(FlowError::Rejected(_))), "{i:?}");

    // A gateway presenting its own CRED_R with a policy that names another gateway: refused.
    let other = policy_for(&o, b"another gateway", roles, 1);
    let mut ini = initiator(Some(claim(&o, secret, c)));
    ini.cred_r = None;
    let mut res = responder(
        signed_registry(&o, c),
        Some(GatewayPolicy::unchecked(other.sign(&o).unwrap(), other)),
    );
    res.cred_r_by_value = true;
    let (i, _) = run(ini, res);
    assert!(
        matches!(i, Err(FlowError::Rejected("policy names another gateway"))),
        "{i:?}"
    );
}

#[test]
fn oversized_message_2_is_refused_not_mis_encoded() {
    // An EAD_2 that would push message_2 past the 2048-byte buffers: the patched lakers returns
    // an error instead of writing a wrong length (or panicking).
    let o = owner();
    let (_, c) = enroll(&mut OsRng, 1);
    let p = policy_for(&o, &bytes(CRED_R), RolePolicy::first_n(2).unwrap(), 1);
    for len in [2010usize, 2030] {
        let res = responder(
            signed_registry(&o, c),
            Some(GatewayPolicy::unchecked(vec![0u8; len], p.clone())),
        );
        let (_, r) = run(initiator(None), res);
        assert!(
            matches!(&r, Err(FlowError::Edhoc(e)) if e.contains("message_2") && e.contains("EadTooLong")),
            "{r:?}"
        );
    }
}

// ---- On-demand re-proof (design §4.4b) ----

/// A completed login that keeps both channel ends and both sessions for re-proofs.
struct Admitted {
    dev_ch: Mem,
    dev: DeviceSession,
    gw_ch: Mem,
    gw: GatewaySession,
    exporter: [u8; 16],
}

fn login(ini: InitiatorConfig, res: ResponderConfig) -> Admitted {
    let (mut a, mut b) = pair();
    let server = thread::spawn(move || {
        let r = run_responder_session(&mut b, &res);
        (r, b)
    });
    let (irep, dev) = run_initiator_session(&mut a, &ini, &mut VersionStore::default()).unwrap();
    let (r, b) = server.join().unwrap();
    let (rrep, gw) = r.unwrap();
    assert_eq!(irep.exporter, rrep.exporter);
    Admitted {
        dev_ch: a,
        dev,
        gw_ch: b,
        gw,
        exporter: irep.exporter,
    }
}

/// A role login with an `n`-role policy for a device holding role 1.
fn role_login(o: &OwnerKey, n: usize) -> (Admitted, RoleClaim) {
    let (secret, c) = enroll(&mut OsRng, 1);
    let cl = claim(o, secret, c);
    let adm = login(
        initiator(Some(cl.clone())),
        responder(
            signed_registry(o, c),
            Some(gw_policy(o, RolePolicy::first_n(n).unwrap(), 1)),
        ),
    );
    (adm, cl)
}

#[test]
fn reprove_after_login_succeeds_several_times() {
    let o = owner();
    for n in [1usize, 4, 16] {
        let (adm, cl) = role_login(&o, n);
        let Admitted {
            mut dev_ch,
            mut dev,
            mut gw_ch,
            mut gw,
            ..
        } = adm;
        assert!(gw.can_reprove());
        assert_eq!(gw.login_sid(), dev.login_sid());
        const K: u64 = 5;
        let device = thread::spawn(move || {
            let mut reps = Vec::new();
            for _ in 0..K {
                reps.push(device_answer_reprove(&mut dev_ch, &mut dev, &cl).unwrap());
            }
            reps
        });
        for k in 1..=K {
            let rep = gateway_reprove(&mut gw_ch, &mut gw).unwrap();
            assert_eq!(rep.counter, k);
            assert_eq!(rep.req_len, REPROVE_REQ_LEN);
            assert_eq!(rep.resp_len, reprove_resp_len(n));
        }
        let dreps = device.join().unwrap();
        assert_eq!(
            dreps.iter().map(|r| r.counter).collect::<Vec<_>>(),
            (1..=K).collect::<Vec<_>>()
        );
        assert_eq!(gw.counter(), K);
    }
}

#[test]
fn reprove_replays_are_rejected() {
    let o = owner();
    let (mut adm, cl) = role_login(&o, 4);
    let req1 = adm.gw.request().unwrap();
    let (resp1, _) = adm.dev.answer(&req1, &cl).unwrap();
    adm.gw.check_response(&resp1).unwrap();

    // The old response to a new request (new counter and nonce): refused.
    let req2 = adm.gw.request().unwrap();
    assert!(
        matches!(
            adm.gw.check_response(&resp1),
            Err(FlowError::Rejected("bad re-proof tag"))
        ),
        "old response accepted"
    );
    // The same response twice: the pending request is consumed by the first check.
    let (resp2, _) = adm.dev.answer(&req2, &cl).unwrap();
    assert!(matches!(
        adm.gw.check_response(&resp2),
        Err(FlowError::Rejected("no re-proof request pending"))
    ));
    // The device answers each request once, and never an older counter.
    assert!(matches!(
        adm.dev.answer(&req2, &cl),
        Err(FlowError::Rejected("re-proof counter not increasing"))
    ));
    assert!(matches!(
        adm.dev.answer(&req1, &cl),
        Err(FlowError::Rejected("re-proof counter not increasing"))
    ));
    // An attacker holding the session key re-tags the old proof under the current counter: the
    // proof is bound to the old (counter, nonce), so it fails.
    let req3 = adm.gw.request().unwrap();
    let old_proof = &resp1[9..resp1.len() - 32];
    let forged = adm.gw.seal_response_unchecked(3, old_proof);
    assert!(matches!(
        adm.gw.check_response(&forged),
        Err(FlowError::Proof(ProofError::Invalid))
    ));
    let _ = req3; // consumed by the failed check: no longer pending
                  // A response carrying the wrong counter, even correctly tagged: refused.
    let (fresh_req, cnt) = (adm.gw.request().unwrap(), adm.gw.counter());
    let (fresh, _) = adm.dev.answer(&fresh_req, &cl).unwrap();
    let wrong = adm
        .gw
        .seal_response_unchecked(cnt + 1, &fresh[9..fresh.len() - 32]);
    assert!(matches!(
        adm.gw.check_response(&wrong),
        Err(FlowError::Rejected("re-proof counter mismatch"))
    ));
}

#[test]
fn reprove_bound_to_another_session_is_rejected() {
    let o = owner();
    let (secret, c) = enroll(&mut OsRng, 1);
    let cl = claim(&o, secret, c);
    let go = || {
        login(
            initiator(Some(cl.clone())),
            responder(
                signed_registry(&o, c),
                Some(gw_policy(&o, RolePolicy::first_n(4).unwrap(), 1)),
            ),
        )
    };
    let (mut a, mut b) = (go(), go());
    assert_ne!(a.exporter, b.exporter);

    // A request from session A is refused by session B's device end.
    let req_a = a.gw.request().unwrap();
    assert!(matches!(
        b.dev.answer(&req_a, &cl),
        Err(FlowError::Rejected("bad re-proof tag"))
    ));
    // B's response (same counter 1) handed to gateway A: wrong key.
    let req_b = b.gw.request().unwrap();
    let (resp_b, _) = b.dev.answer(&req_b, &cl).unwrap();
    assert!(matches!(
        a.gw.check_response(&resp_b),
        Err(FlowError::Rejected("bad re-proof tag"))
    ));
    // Even re-tagged under A's key (an attacker holding A's session key), B's proof is bound
    // to B's session id: refused.
    let _ = a.gw.request().unwrap();
    let forged =
        a.gw.seal_response_unchecked(2, &resp_b[9..resp_b.len() - 32]);
    assert!(matches!(
        a.gw.check_response(&forged),
        Err(FlowError::Proof(ProofError::Invalid))
    ));
    // The login proof itself (bound to SHA-256(m1, m2)) is not a re-proof either.
    let _ = a.gw.request().unwrap();
    let login_proof = zk_ead3::role_proof::prove(
        &mut OsRng,
        &RolePolicy::first_n(4).unwrap(),
        &cl.secret,
        &cl.commitment,
        &zk_ead3::role_proof::ProofContext {
            session_id: a.gw.login_sid(),
            device_cred: &bytes(CRED_I),
        },
    )
    .unwrap();
    let forged = a.gw.seal_response_unchecked(3, &login_proof);
    assert!(matches!(
        a.gw.check_response(&forged),
        Err(FlowError::Proof(ProofError::Invalid))
    ));
    // Session A still works for the real device afterwards.
    let req = a.gw.request().unwrap();
    let (resp, _) = a.dev.answer(&req, &cl).unwrap();
    a.gw.check_response(&resp).unwrap();
}

#[test]
fn reprove_tampered_tag_or_body_is_rejected() {
    let o = owner();
    let (mut adm, cl) = role_login(&o, 2);
    // Tampered request tag: the device refuses and does not advance its counter.
    let mut req = adm.gw.request().unwrap();
    *req.last_mut().unwrap() ^= 1;
    assert!(matches!(
        adm.dev.answer(&req, &cl),
        Err(FlowError::Rejected("bad re-proof tag"))
    ));
    assert_eq!(adm.dev.last_counter(), 0);
    // Tampered response tag, and a tampered proof byte under the original tag.
    for pos in [usize::MAX, 20] {
        let req = adm.gw.request().unwrap();
        let (mut resp, _) = adm.dev.answer(&req, &cl).unwrap();
        let i = if pos == usize::MAX {
            resp.len() - 1
        } else {
            pos
        };
        resp[i] ^= 1;
        assert!(matches!(
            adm.gw.check_response(&resp),
            Err(FlowError::Rejected("bad re-proof tag"))
        ));
    }
    // Truncated response.
    let req = adm.gw.request().unwrap();
    let (resp, _) = adm.dev.answer(&req, &cl).unwrap();
    assert!(matches!(
        adm.gw.check_response(&resp[..resp.len() - 1]),
        Err(FlowError::Rejected("malformed re-proof response"))
    ));
}

#[test]
fn swapped_device_without_the_role_secret_fails_reprove() {
    // After a genuine login, the session continues on hardware that has the device's EDHOC
    // key and session keys but not its role secret (it holds another device's enrollment, so
    // a different commitment). Its re-proof is checked against the enrolled commitment: fails.
    let o = owner();
    let (adm, cl) = role_login(&o, 4);
    let Admitted {
        mut dev_ch,
        mut dev,
        mut gw_ch,
        mut gw,
        ..
    } = adm;
    let (other_secret, other_c) = enroll(&mut OsRng, 1); // same role, other blind
    let swapped = claim(&o, other_secret, other_c);
    let device = thread::spawn(move || {
        device_answer_reprove(&mut dev_ch, &mut dev, &cl).unwrap(); // genuine
        let r = device_answer_reprove(&mut dev_ch, &mut dev, &swapped); // after the swap
        (r, dev_ch)
    });
    gateway_reprove(&mut gw_ch, &mut gw).unwrap();
    let r = gateway_reprove(&mut gw_ch, &mut gw);
    assert!(
        matches!(r, Err(FlowError::Proof(ProofError::Invalid))),
        "{r:?}"
    );
    let (d, _) = device.join().unwrap();
    assert!(d.is_ok(), "the swapped device sent a proof, for its own C");

    // A device whose role is outside the login policy sends nothing.
    let (mut adm, _) = role_login(&o, 2);
    let (s3, c3) = enroll(&mut OsRng, 3);
    let req = adm.gw.request().unwrap();
    assert!(matches!(
        adm.dev.answer(&req, &claim(&o, s3, c3)),
        Err(FlowError::Proof(ProofError::RoleNotInPolicy))
    ));
}

#[test]
fn plain_edhoc_session_has_no_reprove() {
    let mut adm = login(initiator(None), responder(plain_registry(), None));
    assert!(!adm.gw.can_reprove());
    assert!(matches!(
        adm.gw.request(),
        Err(FlowError::Rejected("no role policy in this session"))
    ));
    // A gateway with a policy can't push a request the plain device would answer either.
    let o = owner();
    let (s, c) = enroll(&mut OsRng, 1);
    let (mut role_adm, _) = role_login(&o, 2);
    let req = role_adm.gw.request().unwrap();
    assert!(matches!(
        adm.dev.answer(&req, &claim(&o, s, c)),
        Err(FlowError::Rejected("no role policy in this session"))
    ));
    // The baseline login itself is unchanged: same exporter on both ends, no EAD.
    let (i, r) = run(initiator(None), responder(plain_registry(), None));
    let (i, r) = (i.unwrap(), r.unwrap());
    assert_eq!(i.exporter, r.exporter);
    assert_eq!((i.ead2_len, i.ead3_len), (0, 0));
}
