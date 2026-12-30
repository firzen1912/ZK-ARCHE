// Compile just the mesh modules involved in re-proof on Xtensa.
#[path = "../../src/credential.rs"]
pub mod credential;
#[path = "../../src/error.rs"]
mod error;
#[path = "../../src/nym.rs"]
pub mod nym;
#[path = "../../src/presentation.rs"]
pub mod presentation;
pub use error::MeshError;

use credential::{DeviceCredential, IssuerPublic};
use nym::{Context, Pseudonym};
use presentation::Presentation;
use sha2::{Digest, Sha256};

pub struct Device {
    cred: DeviceCredential,
    pk: IssuerPublic,
    ctx: Context,
}

impl Device {
    pub fn embedded() -> Self {
        let (cred, pk): (DeviceCredential, IssuerPublic) =
            serde_json::from_slice(include_bytes!(concat!(env!("OUT_DIR"), "/fixture.json")))
                .unwrap();
        let ctx = Context {
            net: cred.network(),
            period: cred.period(),
            epoch: 123,
        };
        Self { cred, pk, ctx }
    }

    pub fn nym(&self) -> Result<Pseudonym, MeshError> {
        nym::compute_pseudonym(&self.cred.nym_secrets, &self.ctx)
    }

    pub fn present(&self, ph: &[u8; 32]) -> Result<Presentation, MeshError> {
        presentation::prove(&self.cred, &self.pk, &self.ctx, ph)
    }
}

pub fn session_hash(round: u32) -> [u8; 32] {
    Sha256::digest(round.to_be_bytes()).into()
}

use credential::{nyms, to_messages, Bbs, CREDENTIAL_HEADER};
use zkryptium::bbsplus::commitment::BlindFactor;
use zkryptium::bbsplus::proof::{BlindProofGenInput, Disclosure};
use zkryptium::schemes::generics::BlindPoKSignature;

const NETWORK_ONLY: [Disclosure; 4] = [
    Disclosure::Disclose,
    Disclosure::Hide,
    Disclosure::Hide,
    Disclosure::Hide,
];

impl Device {
    // As in nym::gen_proof, with period hidden in the signed message vector.
    pub fn network_only(&self, ph: &[u8; 32]) -> Result<Presentation, MeshError> {
        let cred = &self.cred;
        if cred.network() != self.ctx.net || cred.period() != self.ctx.period {
            return Err(MeshError::Credential("context mismatch".into()));
        }
        let key = self.pk.key()?;
        let blind = BlindFactor::from_bytes(&cred.secret_prover_blind)?;
        let (proof, nym, _) = BlindPoKSignature::<Bbs>::proof_gen_with_nym(
            &key,
            &cred.signature,
            &nyms(&cred.nym_secrets)?,
            &self.ctx.id(),
            BlindProofGenInput {
                header: Some(CREDENTIAL_HEADER),
                ph: Some(ph),
                issuer_messages: &to_messages(&cred.messages),
                blind_messages: &[],
                issuer_message_disclosures: &NETWORK_ONLY,
                blind_message_disclosures: &[],
                secret_prover_blind: Some(&blind),
            },
        )?;
        Ok(Presentation {
            proof: proof.to_bytes(),
            pseudonym: nym.to_bytes().as_slice().try_into().unwrap(),
            period: self.ctx.period,
            epoch: self.ctx.epoch,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use credential::{ISSUER_MESSAGES, NYM_SECRETS};
    use zkryptium::bbsplus::{proof::BlindProofVerifyInput, pseudonym::BBSplusPseudonym};

    #[test]
    fn embedded_presentations_verify() {
        let d = Device::embedded();
        let ph = session_hash(3);
        let p = d.present(&ph).unwrap();
        let verify = |header| {
            presentation::verify_at(
                &d.pk,
                d.ctx.net,
                &[d.ctx.period],
                d.ctx.epoch * 60,
                60,
                header,
                &p,
            )
        };
        let nym = d.nym().unwrap();
        assert_eq!(verify(&ph).unwrap(), nym);
        assert!(verify(&session_hash(4)).is_err());

        let q = d.network_only(&ph).unwrap();
        assert_eq!(q.pseudonym, nym);
        let proof = BlindPoKSignature::<Bbs>::from_bytes(&q.proof, 0).unwrap();
        let check = |header: &[u8; 32]| {
            proof.proof_verify_with_nym(
                &d.pk.key().unwrap(),
                &BBSplusPseudonym::from_bytes(&q.pseudonym).unwrap(),
                &d.ctx.id(),
                NYM_SECRETS,
                BlindProofVerifyInput {
                    header: Some(CREDENTIAL_HEADER),
                    ph: Some(header),
                    issuer_known_messages_no: ISSUER_MESSAGES,
                    disclosed_messages: &to_messages(&[d.ctx.net.0.to_vec()]),
                    message_disclosures: &NETWORK_ONLY,
                },
            )
        };
        check(&ph).unwrap();
        assert!(check(&session_hash(4)).is_err());
        println!("mesh={} network_only={}", p.proof.len(), q.proof.len());
    }
}
