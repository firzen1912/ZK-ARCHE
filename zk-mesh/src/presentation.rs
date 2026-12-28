//! Session-bound presentation: a BBS proof with pseudonym, disclosing only (network, period), bound to the
//! session by the presentation header `ph` (design.md: "Proof at login").
//!
//! Wire format (all integers big-endian):
//! `0x01 | period u32 | epoch u64 | pseudonym [48] | proof_len u16 | proof`.

use crate::credential::{
    to_messages, Bbs, DeviceCredential, IssuerPublic, NetworkId, Period, CREDENTIAL_HEADER,
    ISSUER_MESSAGES, NYM_SECRETS,
};
use crate::nym::{gen_proof, Context, Pseudonym, DISCLOSURES};
use crate::MeshError;
use zkryptium::bbsplus::proof::BlindProofVerifyInput;
use zkryptium::bbsplus::pseudonym::BBSplusPseudonym;
use zkryptium::schemes::generics::BlindPoKSignature;

/// A proof made in the previous epoch is still accepted this many seconds after the epoch boundary.
pub const EPOCH_GRACE_SECS: u64 = 60;
const VERSION: u8 = 1;
const MAX_PROOF: usize = 2048;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Presentation {
    pub proof: Vec<u8>,
    pub pseudonym: Pseudonym,
    pub period: Period,
    pub epoch: u64,
}

pub fn epoch_of(unix: u64, epoch_secs: u64) -> u64 {
    unix / epoch_secs
}

/// Device side: prove possession of a credential for `ctx`, bound to `ph`.
pub fn prove(
    cred: &DeviceCredential,
    pk: &IssuerPublic,
    ctx: &Context,
    ph: &[u8; 32],
) -> Result<Presentation, MeshError> {
    if cred.network() != ctx.net || cred.period() != ctx.period {
        return Err(MeshError::Credential(
            "credential is not for this network and period".into(),
        ));
    }
    let (proof, pseudonym) = gen_proof(cred, pk, ctx, ph)?;
    Ok(Presentation {
        proof,
        pseudonym,
        period: ctx.period,
        epoch: ctx.epoch,
    })
}

/// Verifier side. Accepts the current epoch, or the previous one within `EPOCH_GRACE_SECS` of the boundary,
/// and only periods listed in `periods`. Returns the verified pseudonym.
pub fn verify_at(
    pk: &IssuerPublic,
    net: NetworkId,
    periods: &[Period],
    now_unix: u64,
    epoch_secs: u64,
    ph: &[u8; 32],
    p: &Presentation,
) -> Result<Pseudonym, MeshError> {
    let now_epoch = epoch_of(now_unix, epoch_secs);
    let in_grace =
        p.epoch + 1 == now_epoch && now_unix - now_epoch * epoch_secs <= EPOCH_GRACE_SECS;
    if p.epoch != now_epoch && !in_grace {
        return Err(MeshError::Proof("epoch not current".into()));
    }
    if !periods.contains(&p.period) {
        return Err(MeshError::Proof("credential period not accepted".into()));
    }
    let ctx = Context {
        net,
        period: p.period,
        epoch: p.epoch,
    };
    let key = pk.key()?;
    let proof = BlindPoKSignature::<Bbs>::from_bytes(&p.proof, 0)?;
    let nym = BBSplusPseudonym::from_bytes(&p.pseudonym)?;
    let disclosed = to_messages(&[net.0.to_vec(), p.period.0.to_be_bytes().to_vec()]);
    proof
        .proof_verify_with_nym(
            &key,
            &nym,
            &ctx.id(),
            NYM_SECRETS,
            BlindProofVerifyInput {
                header: Some(CREDENTIAL_HEADER),
                ph: Some(ph),
                issuer_known_messages_no: ISSUER_MESSAGES,
                disclosed_messages: &disclosed,
                message_disclosures: &DISCLOSURES,
            },
        )
        .map_err(|e| MeshError::Proof(format!("{e:?}")))?;
    Ok(p.pseudonym)
}

impl Presentation {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(1 + 4 + 8 + 48 + 2 + self.proof.len());
        v.push(VERSION);
        v.extend_from_slice(&self.period.0.to_be_bytes());
        v.extend_from_slice(&self.epoch.to_be_bytes());
        v.extend_from_slice(&self.pseudonym);
        v.extend_from_slice(&(self.proof.len() as u16).to_be_bytes());
        v.extend_from_slice(&self.proof);
        v
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, MeshError> {
        let bad = |w: &str| MeshError::Encoding(format!("presentation: {w}"));
        if b.len() < 63 || b[0] != VERSION {
            return Err(bad("header"));
        }
        let period = Period(u32::from_be_bytes(b[1..5].try_into().unwrap()));
        let epoch = u64::from_be_bytes(b[5..13].try_into().unwrap());
        let pseudonym: Pseudonym = b[13..61].try_into().unwrap();
        let n = u16::from_be_bytes(b[61..63].try_into().unwrap()) as usize;
        if n > MAX_PROOF || b.len() != 63 + n {
            return Err(bad("length"));
        }
        Ok(Presentation {
            proof: b[63..].to_vec(),
            pseudonym,
            period,
            epoch,
        })
    }
}
