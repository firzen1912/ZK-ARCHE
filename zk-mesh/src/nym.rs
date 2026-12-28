//! Pseudonyms per (network, period, epoch) and operator unmasking from the escrow (design.md: "Pseudonym =
//! still itself", "Operator unmasking"). Recomputation follows draft-irtf-cfrg-bbs-per-verifier-linkability-05
//! §8.3.1 as zkryptium 0.9 implements it; `library_pseudonym` is the reference it is tested against.

use crate::credential::{
    nyms, to_messages, Bbs, DeviceCredential, DeviceId, EscrowEntry, IssuerPublic, NetworkId,
    Period, CREDENTIAL_HEADER,
};
use crate::MeshError;
use bls12_381_plus::{G1Affine, G1Projective, Scalar};
use zkryptium::bbsplus::ciphersuites::{BbsCiphersuite, Bls12381Sha256};
use zkryptium::bbsplus::commitment::BlindFactor;
use zkryptium::bbsplus::proof::{BlindProofGenInput, Disclosure};
use zkryptium::schemes::generics::BlindPoKSignature;

/// A pseudonym: compressed BLS12-381 G1 point.
pub type Pseudonym = [u8; 48];

/// The pseudonym context: a device shows one pseudonym per context.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Context {
    pub net: NetworkId,
    pub period: Period,
    pub epoch: u64,
}

impl Context {
    pub fn id(&self) -> Vec<u8> {
        let mut v = b"zk-mesh/ctx/v1".to_vec();
        v.extend_from_slice(&self.net.0);
        v.extend_from_slice(&self.period.0.to_be_bytes());
        v.extend_from_slice(&self.epoch.to_be_bytes());
        v
    }
}

/// Disclosure pattern shared by prover and verifier: network id and period shown, type and device hidden.
pub(crate) const DISCLOSURES: [Disclosure; 4] = [
    Disclosure::Disclose,
    Disclosure::Disclose,
    Disclosure::Hide,
    Disclosure::Hide,
];

/// pseudonym = OP * (sum_i s_i * z^i), OP = hash_to_curve_g1(context_id, API_ID_NYM).
pub fn compute_pseudonym(nym_secrets: &[[u8; 32]], ctx: &Context) -> Result<Pseudonym, MeshError> {
    if nym_secrets.is_empty() {
        return Err(MeshError::Credential("no nym secrets".into()));
    }
    let api = <Bls12381Sha256 as BbsCiphersuite>::API_ID_NYM;
    let cid = ctx.id();
    let op = G1Projective::hash::<<Bls12381Sha256 as BbsCiphersuite>::Expander>(&cid, api);
    let secrets: Vec<Scalar> = nym_secrets
        .iter()
        .map(|b| {
            Option::<Scalar>::from(Scalar::from_be_bytes(b))
                .ok_or_else(|| MeshError::Encoding("nym secret".into()))
        })
        .collect::<Result<_, _>>()?;
    let eval = if secrets.len() == 1 {
        secrets[0]
    } else {
        let z = zkryptium::utils::util::bbsplus_utils::hash_to_scalar::<Bls12381Sha256>(
            &cid,
            &[api, b"VECT_NYM_SECRETS".as_slice()].concat(),
        )?;
        secrets
            .iter()
            .rev()
            .fold(Scalar::ZERO, |acc, x| acc * z + x)
    };
    Ok(G1Affine::from(op * eval).to_compressed())
}

/// The operator's search: recompute every escrowed device's pseudonym for `ctx` and match.
pub fn unmask(escrow: &[EscrowEntry], p: &Pseudonym, ctx: &Context) -> Option<DeviceId> {
    escrow
        .iter()
        .find(|e| {
            compute_pseudonym(&e.nym_secrets, ctx)
                .map(|q| &q == p)
                .unwrap_or(false)
        })
        .map(|e| e.device)
}

/// The pseudonym zkryptium itself produces for this credential and context (reference for tests).
pub fn library_pseudonym(
    cred: &DeviceCredential,
    pk: &IssuerPublic,
    ctx: &Context,
) -> Result<Pseudonym, MeshError> {
    let (_proof, nym) = gen_proof(cred, pk, ctx, &[0u8; 32])?;
    Ok(nym)
}

/// Shared by `library_pseudonym` and the presentation module.
pub(crate) fn gen_proof(
    cred: &DeviceCredential,
    pk: &IssuerPublic,
    ctx: &Context,
    ph: &[u8; 32],
) -> Result<(Vec<u8>, Pseudonym), MeshError> {
    let key = pk.key()?;
    let blind = BlindFactor::from_bytes(&cred.secret_prover_blind)?;
    let (proof, nym, _info) = BlindPoKSignature::<Bbs>::proof_gen_with_nym(
        &key,
        &cred.signature,
        &nyms(&cred.nym_secrets)?,
        &ctx.id(),
        BlindProofGenInput {
            header: Some(CREDENTIAL_HEADER),
            ph: Some(ph),
            issuer_messages: &to_messages(&cred.messages),
            blind_messages: &[],
            issuer_message_disclosures: &DISCLOSURES,
            blind_message_disclosures: &[],
            secret_prover_blind: Some(&blind),
        },
    )?;
    let nb = nym.to_bytes();
    let nym: Pseudonym = nb
        .as_slice()
        .try_into()
        .map_err(|_| MeshError::Encoding("pseudonym length".into()))?;
    Ok((proof.to_bytes(), nym))
}
