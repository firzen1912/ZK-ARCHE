//! Zero-knowledge proof that a Pedersen-committed role lies in an allowed set.
//!
//! Commitment (made once, at enrollment): `C = r*G + b*H`, where `r` is the role code, `b` a
//! uniformly random blind that is independent of every other device key, `G` the ristretto255
//! base point and `H` the ZK-ARCHE v2 attribute generator (same derivation, so the commitments
//! are compatible).
//!
//! Proof: a Cramer-Damgard-Schoenmakers OR composition of Schnorr proofs, one branch per allowed
//! role `r_i`, each claiming knowledge of `x` with `C - r_i*G = x*H`. Wire form: `c_1..c_n`,
//! `s_1..s_n` (64*n bytes); the verifier recomputes `A_i = s_i*H - c_i*(C - r_i*G)` and checks
//! `sum(c_i) == Hash(context, A_1..A_n)`.
//!
//! Hiding does not rest on a hardness assumption: `C` is perfectly hiding and the OR proof is
//! perfectly witness-indistinguishable, so a transcript is distributed identically for every
//! allowed role (statement only; the written proof is still to be done, see README.md).
//! Soundness rests on discrete logarithms and holds only against a classical prover.

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{Identity, VartimeMultiscalarMul};
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256, Sha512};
use std::sync::OnceLock;
use subtle::{ConditionallySelectable, ConstantTimeEq};

/// Largest allowed-role set accepted. Keeps proofs, and the work a peer can demand, bounded.
pub const MAX_ROLES: usize = 64;
pub const SCALAR_LEN: usize = 32;

const DST_CHALLENGE: &[u8] = b"zk-ead3/role-or-proof/v1";
const DST_SID: &[u8] = b"zk-ead3/session-id/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofError {
    /// Empty set, duplicate codes, or more than `MAX_ROLES`.
    BadPolicy,
    /// The prover's role is not in the verifier's set: nothing is sent.
    RoleNotInPolicy,
    BadLength,
    NonCanonicalScalar,
    /// The commitment does not open to the claimed secret, or is the identity point.
    BadCommitment,
    /// The proof does not verify.
    Invalid,
}

impl std::fmt::Display for ProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ProofError {}

/// The allowed roles a verifier accepts. Order matters: prover and verifier must agree on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolePolicy {
    roles: Vec<u64>,
}

impl RolePolicy {
    pub fn new(roles: Vec<u64>) -> Result<Self, ProofError> {
        if roles.is_empty() || roles.len() > MAX_ROLES {
            return Err(ProofError::BadPolicy);
        }
        let mut sorted = roles.clone();
        sorted.sort_unstable();
        sorted.dedup();
        if sorted.len() != roles.len() {
            return Err(ProofError::BadPolicy);
        }
        Ok(Self { roles })
    }

    /// Roles `1..=n`, the set used for the size and timing sweeps.
    pub fn first_n(n: usize) -> Result<Self, ProofError> {
        Self::new((1..=n as u64).collect())
    }

    pub fn roles(&self) -> &[u64] {
        &self.roles
    }

    pub fn len(&self) -> usize {
        self.roles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.roles.is_empty()
    }

    pub fn proof_len(&self) -> usize {
        2 * SCALAR_LEN * self.roles.len()
    }
}

/// What the device keeps after enrollment. The authority that approved the commitment also
/// knows the role; the gateway never does.
#[derive(Clone)]
pub struct RoleSecret {
    pub role: u64,
    pub blind: Scalar,
}

impl std::fmt::Debug for RoleSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RoleSecret { .. }")
    }
}

/// The second Pedersen generator, derived exactly as in ZK-ARCHE v2 (`attr_h`).
pub fn h_generator() -> RistrettoPoint {
    static H: OnceLock<RistrettoPoint> = OnceLock::new();
    *H.get_or_init(|| {
        let mut h = Sha512::new();
        h.update(b"ristretto-hash-to-point-v1");
        h.update(b"iot-auth/attr-h/v1");
        let mut wide = [0u8; 64];
        wide.copy_from_slice(&h.finalize());
        RistrettoPoint::from_uniform_bytes(&wide)
    })
}

pub fn random_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Scalar {
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

pub fn commit(role: u64, blind: &Scalar) -> RistrettoPoint {
    commit_with(&h_generator(), role, blind)
}

fn commit_with(h: &RistrettoPoint, role: u64, blind: &Scalar) -> RistrettoPoint {
    G * Scalar::from(role) + h * blind
}

/// Draws a fresh, independent blind and commits to `role`.
pub fn enroll<R: RngCore + CryptoRng>(rng: &mut R, role: u64) -> (RoleSecret, RistrettoPoint) {
    loop {
        let blind = random_scalar(rng);
        let c = commit(role, &blind);
        if c != RistrettoPoint::identity() {
            return (RoleSecret { role, blind }, c);
        }
    }
}

/// Session identifier both EDHOC peers can compute from the wire: `SHA-256(dst, m1, m2)`.
///
/// Given CRED_R, (message_1, message_2) determines TH_3 (message_2 carries G_Y and CIPHERTEXT_2,
/// which decrypts under the session's keys). Sessions with different TH_3 therefore get
/// different ids unless SHA-256 collides, so binding to it separates sessions at least as well
/// as binding to TH_3, without changing the EDHOC library's API. See docs/role-privacy.md §4.
pub fn session_id(message_1: &[u8], message_2: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in [DST_SID, message_1, message_2] {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

/// Everything the proof is bound to besides the commitment and the policy.
#[derive(Debug, Clone, Copy)]
pub struct ProofContext<'a> {
    pub session_id: &'a [u8; 32],
    /// The device's EDHOC credential (CRED_I), so a proof can't be moved to another device.
    pub device_cred: &'a [u8],
}

fn challenge(
    ctx: &ProofContext<'_>,
    commitment: &CompressedRistretto,
    policy: &RolePolicy,
    a_points: &[RistrettoPoint],
) -> Scalar {
    let mut h = Sha512::new();
    let mut put = |part: &[u8]| {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part);
    };
    put(DST_CHALLENGE);
    put(ctx.session_id);
    put(ctx.device_cred);
    put(commitment.as_bytes());
    put(&(policy.len() as u32).to_be_bytes());
    for r in policy.roles() {
        put(&r.to_be_bytes());
    }
    for a in a_points {
        put(a.compress().as_bytes());
    }
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&h.finalize());
    Scalar::from_bytes_mod_order_wide(&wide)
}

fn branch_targets(commitment: &RistrettoPoint, policy: &RolePolicy) -> Vec<RistrettoPoint> {
    policy
        .roles()
        .iter()
        .map(|r| commitment - G * Scalar::from(*r))
        .collect()
}

/// Proves that `commitment` opens to a role in `policy`. Returns `64 * policy.len()` bytes.
///
/// Every branch does the same group operations and the true branch is chosen with constant-time
/// selects, so the running time does not depend on which role the device holds.
pub fn prove<R: RngCore + CryptoRng>(
    rng: &mut R,
    policy: &RolePolicy,
    secret: &RoleSecret,
    commitment: &RistrettoPoint,
    ctx: &ProofContext<'_>,
) -> Result<Vec<u8>, ProofError> {
    prove_with(&h_generator(), rng, policy, secret, commitment, ctx)
}

/// The prover, for any second generator `h`. Randomness is drawn in a fixed order: `w`, then
/// `(c_sim, s_sim)` for every branch, the true one included (its pair is discarded). The
/// witness-indistinguishability test relies on this order.
fn prove_with<R: RngCore + CryptoRng>(
    h: &RistrettoPoint,
    rng: &mut R,
    policy: &RolePolicy,
    secret: &RoleSecret,
    commitment: &RistrettoPoint,
    ctx: &ProofContext<'_>,
) -> Result<Vec<u8>, ProofError> {
    let h = *h;
    if commit_with(&h, secret.role, &secret.blind) != *commitment
        || *commitment == RistrettoPoint::identity()
    {
        return Err(ProofError::BadCommitment);
    }
    if !policy.roles().contains(&secret.role) {
        return Err(ProofError::RoleNotInPolicy);
    }
    let n = policy.len();
    let is_true: Vec<subtle::Choice> = policy
        .roles()
        .iter()
        .map(|r| r.ct_eq(&secret.role))
        .collect();
    let y = branch_targets(commitment, policy);

    let w = random_scalar(rng);
    let mut c = Vec::with_capacity(n);
    let mut s = Vec::with_capacity(n);
    let mut a = Vec::with_capacity(n);
    for i in 0..n {
        let c_sim = random_scalar(rng);
        let s_sim = random_scalar(rng);
        // True branch: A = w*H (c = 0). Simulated branch: A = s*H - c*Y.
        let c_use = Scalar::conditional_select(&c_sim, &Scalar::ZERO, is_true[i]);
        let s_use = Scalar::conditional_select(&s_sim, &w, is_true[i]);
        a.push(h * s_use - y[i] * c_use);
        c.push(c_sim);
        s.push(s_sim);
    }

    let e = challenge(ctx, &commitment.compress(), policy, &a);
    let mut sum_sim = Scalar::ZERO;
    for i in 0..n {
        sum_sim += Scalar::conditional_select(&c[i], &Scalar::ZERO, is_true[i]);
    }
    let c_true = e - sum_sim;
    let s_true = w + c_true * secret.blind;

    let mut out = Vec::with_capacity(policy.proof_len());
    for i in 0..n {
        out.extend_from_slice(Scalar::conditional_select(&c[i], &c_true, is_true[i]).as_bytes());
    }
    for i in 0..n {
        out.extend_from_slice(Scalar::conditional_select(&s[i], &s_true, is_true[i]).as_bytes());
    }
    Ok(out)
}

fn read_scalar(bytes: &[u8]) -> Result<Scalar, ProofError> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| ProofError::BadLength)?;
    Option::from(Scalar::from_canonical_bytes(arr)).ok_or(ProofError::NonCanonicalScalar)
}

/// Checks a proof against the commitment the gateway holds for this device.
pub fn verify(
    policy: &RolePolicy,
    commitment: &RistrettoPoint,
    ctx: &ProofContext<'_>,
    proof: &[u8],
) -> Result<(), ProofError> {
    verify_with(&h_generator(), policy, commitment, ctx, proof)
}

fn verify_with(
    h: &RistrettoPoint,
    policy: &RolePolicy,
    commitment: &RistrettoPoint,
    ctx: &ProofContext<'_>,
    proof: &[u8],
) -> Result<(), ProofError> {
    let h = *h;
    if *commitment == RistrettoPoint::identity() {
        return Err(ProofError::BadCommitment);
    }
    let n = policy.len();
    if proof.len() != policy.proof_len() {
        return Err(ProofError::BadLength);
    }
    let (c_bytes, s_bytes) = proof.split_at(n * SCALAR_LEN);
    let c: Vec<Scalar> = c_bytes
        .chunks_exact(SCALAR_LEN)
        .map(read_scalar)
        .collect::<Result<_, _>>()?;
    let s: Vec<Scalar> = s_bytes
        .chunks_exact(SCALAR_LEN)
        .map(read_scalar)
        .collect::<Result<_, _>>()?;

    let y = branch_targets(commitment, policy);
    let a: Vec<RistrettoPoint> = (0..n)
        .map(|i| RistrettoPoint::vartime_multiscalar_mul([s[i], -c[i]], [h, y[i]]))
        .collect();
    let e = challenge(ctx, &commitment.compress(), policy, &a);
    let sum: Scalar = c.iter().sum();
    if bool::from(sum.ct_eq(&e)) {
        Ok(())
    } else {
        Err(ProofError::Invalid)
    }
}

#[cfg(test)]
mod witness_indistinguishability {
    //! Runs the bijection in docs/role-privacy.md (Lemma 2) on the real prover code.
    //! With a generator `H = t*G` whose logarithm `t` is known, one commitment opens to every
    //! role. A proof made with role k is then re-explained as one made with role k': the
    //! randomness that role k' would have needed is computed (the inverse map), and the prover,
    //! run with role k' on exactly that randomness, must output the same bytes. Since the map
    //! is a bijection for every witness, uniform randomness gives the same output distribution
    //! whatever role is held. This checks the construction; it is not itself the proof.
    use super::*;
    use std::collections::VecDeque;

    /// Hands the prover chosen scalars: 64 bytes whose wide reduction is exactly that scalar.
    struct Script(VecDeque<Scalar>);
    impl RngCore for Script {
        fn next_u32(&mut self) -> u32 {
            unimplemented!()
        }
        fn next_u64(&mut self) -> u64 {
            unimplemented!()
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            assert_eq!(dest.len(), 64, "the prover draws scalars only");
            let x = self.0.pop_front().expect("script exhausted");
            dest[..32].copy_from_slice(x.as_bytes());
            dest[32..].fill(0);
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl CryptoRng for Script {}

    fn rnd() -> Scalar {
        random_scalar(&mut rand::rngs::OsRng)
    }

    fn split(proof: &[u8], n: usize) -> (Vec<Scalar>, Vec<Scalar>) {
        let sc = |b: &[u8]| read_scalar(b).unwrap();
        let (c, s) = proof.split_at(n * SCALAR_LEN);
        (
            c.chunks(SCALAR_LEN).map(sc).collect(),
            s.chunks(SCALAR_LEN).map(sc).collect(),
        )
    }

    #[test]
    fn every_role_explains_every_proof_identically() {
        let policy = RolePolicy::new(vec![10, 20, 30, 40, 50]).unwrap();
        let roles = policy.roles().to_vec();
        let n = roles.len();
        let sid = [3u8; 32];
        let ctx = ProofContext {
            session_id: &sid,
            device_cred: b"cred",
        };
        for trial in 0..20 {
            let t = rnd();
            let h = G * t;
            let k = trial % n;
            let b = rnd();
            let c_pt = commit_with(&h, roles[k], &b);

            let mut script: VecDeque<Scalar> = (0..1 + 2 * n).map(|_| rnd()).collect();
            let proof = prove_with(
                &h,
                &mut Script(script.clone()),
                &policy,
                &RoleSecret {
                    role: roles[k],
                    blind: b,
                },
                &c_pt,
                &ctx,
            )
            .unwrap();
            assert_eq!(verify_with(&h, &policy, &c_pt, &ctx, &proof), Ok(()));
            let (c, s) = split(&proof, n);

            for k2 in 0..n {
                // The other opening of the same commitment: C = r_k2*G + b2*H.
                let b2 = b + (Scalar::from(roles[k]) - Scalar::from(roles[k2])) * t.invert();
                assert_eq!(commit_with(&h, roles[k2], &b2), c_pt);
                // Inverse map: w2 = s_k2 - c_k2*b2; simulated pairs are the proof's own.
                script.clear();
                script.push_back(s[k2] - c[k2] * b2);
                for i in 0..n {
                    if i == k2 {
                        script.extend([rnd(), rnd()]); // drawn and discarded by the prover
                    } else {
                        script.extend([c[i], s[i]]);
                    }
                }
                let again = prove_with(
                    &h,
                    &mut Script(script.clone()),
                    &policy,
                    &RoleSecret {
                        role: roles[k2],
                        blind: b2,
                    },
                    &c_pt,
                    &ctx,
                )
                .unwrap();
                assert_eq!(again, proof, "trial {trial}: role index {k} vs {k2}");
            }
        }
    }
}
