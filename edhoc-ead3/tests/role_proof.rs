use rand::rngs::OsRng;
use zk_ead3::role_proof::*;

const SID: [u8; 32] = [7u8; 32];
const CRED: &[u8] = b"device-credential";

fn ctx() -> ProofContext<'static> {
    ProofContext {
        session_id: &SID,
        device_cred: CRED,
    }
}

#[test]
fn every_role_in_every_set_size_verifies() {
    for n in [1usize, 2, 4, 8, 16] {
        let policy = RolePolicy::first_n(n).unwrap();
        for &role in policy.roles() {
            let (secret, c) = enroll(&mut OsRng, role);
            let proof = prove(&mut OsRng, &policy, &secret, &c, &ctx()).unwrap();
            assert_eq!(proof.len(), 64 * n);
            assert_eq!(
                verify(&policy, &c, &ctx(), &proof),
                Ok(()),
                "n={n} role={role}"
            );
        }
    }
}

#[test]
fn proof_is_bound_to_session_device_commitment_and_policy() {
    let policy = RolePolicy::new(vec![10, 20, 30, 40]).unwrap();
    let (secret, c) = enroll(&mut OsRng, 30);
    let proof = prove(&mut OsRng, &policy, &secret, &c, &ctx()).unwrap();

    let other_sid = [8u8; 32];
    let wrong_sid = ProofContext {
        session_id: &other_sid,
        device_cred: CRED,
    };
    assert_eq!(
        verify(&policy, &c, &wrong_sid, &proof),
        Err(ProofError::Invalid)
    );

    let wrong_dev = ProofContext {
        session_id: &SID,
        device_cred: b"another-device",
    };
    assert_eq!(
        verify(&policy, &c, &wrong_dev, &proof),
        Err(ProofError::Invalid)
    );

    let (_, other_c) = enroll(&mut OsRng, 30);
    assert_eq!(
        verify(&policy, &other_c, &ctx(), &proof),
        Err(ProofError::Invalid)
    );

    let reordered = RolePolicy::new(vec![20, 10, 30, 40]).unwrap();
    assert_eq!(
        verify(&reordered, &c, &ctx(), &proof),
        Err(ProofError::Invalid)
    );
    let other_set = RolePolicy::new(vec![10, 20, 30, 41]).unwrap();
    assert_eq!(
        verify(&other_set, &c, &ctx(), &proof),
        Err(ProofError::Invalid)
    );
}

#[test]
fn any_bit_flip_is_rejected() {
    let policy = RolePolicy::first_n(2).unwrap();
    let (secret, c) = enroll(&mut OsRng, 2);
    let proof = prove(&mut OsRng, &policy, &secret, &c, &ctx()).unwrap();
    for byte in 0..proof.len() {
        for bit in 0..8 {
            let mut bad = proof.clone();
            bad[byte] ^= 1 << bit;
            assert!(
                verify(&policy, &c, &ctx(), &bad).is_err(),
                "byte {byte} bit {bit}"
            );
        }
    }
}

#[test]
fn swapped_branches_are_rejected() {
    let policy = RolePolicy::first_n(2).unwrap();
    let (secret, c) = enroll(&mut OsRng, 1);
    let p = prove(&mut OsRng, &policy, &secret, &c, &ctx()).unwrap();
    let mut swapped = Vec::new();
    for block in [&p[32..64], &p[0..32], &p[96..128], &p[64..96]] {
        swapped.extend_from_slice(block);
    }
    assert_eq!(
        verify(&policy, &c, &ctx(), &swapped),
        Err(ProofError::Invalid)
    );
}

#[test]
fn malformed_proofs_are_rejected() {
    let policy = RolePolicy::first_n(2).unwrap();
    let (secret, c) = enroll(&mut OsRng, 1);
    let proof = prove(&mut OsRng, &policy, &secret, &c, &ctx()).unwrap();
    assert_eq!(
        verify(&policy, &c, &ctx(), &proof[..127]),
        Err(ProofError::BadLength)
    );
    assert_eq!(
        verify(&policy, &c, &ctx(), &[proof.clone(), vec![0]].concat()),
        Err(ProofError::BadLength)
    );
    assert_eq!(verify(&policy, &c, &ctx(), &[]), Err(ProofError::BadLength));
    let mut non_canonical = proof.clone();
    non_canonical[31] = 0xff; // c_1 >= group order
    assert_eq!(
        verify(&policy, &c, &ctx(), &non_canonical),
        Err(ProofError::NonCanonicalScalar)
    );
    let mut bad_s = proof.clone();
    bad_s[127] = 0xff; // s_2 >= group order
    assert_eq!(
        verify(&policy, &c, &ctx(), &bad_s),
        Err(ProofError::NonCanonicalScalar)
    );
    let mut zeros = proof;
    zeros.iter_mut().for_each(|b| *b = 0);
    assert_eq!(
        verify(&policy, &c, &ctx(), &zeros),
        Err(ProofError::Invalid)
    );
}

#[test]
fn a_role_outside_the_set_cannot_be_proven() {
    let policy = RolePolicy::new(vec![1, 2]).unwrap();
    let (secret, c) = enroll(&mut OsRng, 3);
    assert_eq!(
        prove(&mut OsRng, &policy, &secret, &c, &ctx()),
        Err(ProofError::RoleNotInPolicy)
    );

    // A device enrolled with role 3 that claims role 1 using its own blind: the prover refuses,
    // and a proof built for that false opening does not verify against the real commitment.
    let liar = RoleSecret {
        role: 1,
        blind: secret.blind,
    };
    assert_eq!(
        prove(&mut OsRng, &policy, &liar, &c, &ctx()),
        Err(ProofError::BadCommitment)
    );
    let fake_c = commit(1, &secret.blind);
    let forged = prove(&mut OsRng, &policy, &liar, &fake_c, &ctx()).unwrap();
    assert_eq!(
        verify(&policy, &c, &ctx(), &forged),
        Err(ProofError::Invalid)
    );
}

#[test]
fn bad_policies_and_commitments_are_refused() {
    assert_eq!(RolePolicy::new(vec![]), Err(ProofError::BadPolicy));
    assert_eq!(RolePolicy::new(vec![1, 2, 1]), Err(ProofError::BadPolicy));
    assert_eq!(
        RolePolicy::first_n(MAX_ROLES + 1),
        Err(ProofError::BadPolicy)
    );
    assert!(RolePolicy::first_n(MAX_ROLES).is_ok());

    use curve25519_dalek::{ristretto::RistrettoPoint, traits::Identity};
    let policy = RolePolicy::first_n(2).unwrap();
    let proof = vec![0u8; 128];
    assert_eq!(
        verify(&policy, &RistrettoPoint::identity(), &ctx(), &proof),
        Err(ProofError::BadCommitment)
    );
}

#[test]
fn proofs_are_fresh_and_same_length_for_every_role() {
    let policy = RolePolicy::first_n(4).unwrap();
    let (secret, c) = enroll(&mut OsRng, 2);
    let a = prove(&mut OsRng, &policy, &secret, &c, &ctx()).unwrap();
    let b = prove(&mut OsRng, &policy, &secret, &c, &ctx()).unwrap();
    assert_ne!(a, b);
    for &role in policy.roles() {
        let (s, c) = enroll(&mut OsRng, role);
        assert_eq!(
            prove(&mut OsRng, &policy, &s, &c, &ctx()).unwrap().len(),
            a.len()
        );
    }
}

#[test]
fn session_id_separates_its_inputs() {
    assert_ne!(session_id(b"ab", b"c"), session_id(b"a", b"bc"));
    assert_eq!(session_id(b"m1", b"m2"), session_id(b"m1", b"m2"));
}

#[test]
fn h_generator_matches_zk_arche_v2() {
    // Pinned so a change to the derivation is noticed: the value is whatever v2's attr_h()
    // derivation yields, recomputed independently here.
    use sha2::{Digest, Sha512};
    let mut h = Sha512::new();
    h.update(b"ristretto-hash-to-point-v1");
    h.update(b"iot-auth/attr-h/v1");
    let wide: [u8; 64] = h.finalize().into();
    let expect = curve25519_dalek::ristretto::RistrettoPoint::from_uniform_bytes(&wide);
    assert_eq!(h_generator(), expect);
}
