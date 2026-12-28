//! Owner/operator side: BBS credentials with pseudonym secrets, issued per (network, validity period),
//! with the pseudonym secrets escrowed by the operator (design.md: "Escrow", "Validity without range proofs").

use crate::MeshError;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zkryptium::bbsplus::ciphersuites::Bls12381Sha256;
use zkryptium::bbsplus::commitment::{BlindFactor, Message};
use zkryptium::bbsplus::keys::{BBSplusPublicKey, BBSplusSecretKey};
use zkryptium::bbsplus::pseudonym::{PseudonymSecret, VerifyFinalizeWithNymInput};
use zkryptium::bbsplus::signature::BBSplusSignature;
use zkryptium::keys::pair::KeyPair;
use zkryptium::schemes::algorithms::BBSplus;
use zkryptium::schemes::generics::{BlindSignature, Commitment};

pub(crate) type Bbs = BBSplus<Bls12381Sha256>;

/// Header bound into every credential signature.
pub const CREDENTIAL_HEADER: &[u8] = b"zk-mesh/cred/v1";
/// Same layout for every device type: [network_id, period, device_type, device_id].
pub const ISSUER_MESSAGES: usize = 4;
/// One pseudonym secret per credential.
pub const NYM_SECRETS: usize = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NetworkId(pub [u8; 16]);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceId(pub [u8; 16]);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceType(pub u16);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Period(pub u32);

/// The issuer's BBS public key (96-byte compressed G2), what every verifier holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerPublic(pub Vec<u8>);

impl IssuerPublic {
    pub(crate) fn key(&self) -> Result<BBSplusPublicKey, MeshError> {
        Ok(BBSplusPublicKey::from_bytes(&self.0)?)
    }
}

/// The operator's issuing key. Kept offline with the escrow.
#[derive(Serialize, Deserialize)]
pub struct Issuer {
    sk: Vec<u8>,
    pk: Vec<u8>,
}

/// What the operator keeps to unmask pseudonyms later.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowEntry {
    pub device: DeviceId,
    pub nym_secrets: Vec<[u8; 32]>,
}

/// What a device holds. `messages` are the raw attribute bytes in the fixed layout.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceCredential {
    pub(crate) signature: Vec<u8>,
    pub(crate) messages: Vec<Vec<u8>>,
    pub(crate) prover_nyms: Vec<[u8; 32]>,
    pub(crate) signer_nym_entropy: [u8; 32],
    pub(crate) secret_prover_blind: [u8; 32],
    pub(crate) nym_secrets: Vec<[u8; 32]>,
}

pub(crate) fn encode_messages(
    net: NetworkId,
    period: Period,
    ty: DeviceType,
    dev: DeviceId,
) -> Vec<Vec<u8>> {
    vec![
        net.0.to_vec(),
        period.0.to_be_bytes().to_vec(),
        ty.0.to_be_bytes().to_vec(),
        dev.0.to_vec(),
    ]
}

pub(crate) fn to_messages(raw: &[Vec<u8>]) -> Vec<Message> {
    raw.iter().map(|m| Message::hash(m.clone())).collect()
}

pub(crate) fn nyms(raw: &[[u8; 32]]) -> Result<Vec<PseudonymSecret>, MeshError> {
    raw.iter()
        .map(|b| PseudonymSecret::from_bytes(b).map_err(MeshError::from))
        .collect()
}

impl Issuer {
    pub fn generate() -> Issuer {
        let mut ikm = [0u8; 64];
        rand::rngs::OsRng.fill_bytes(&mut ikm);
        let kp = KeyPair::<Bbs>::generate(&ikm, None, None).expect("BBS key generation");
        Issuer {
            sk: kp.private_key().to_bytes().to_vec(),
            pk: kp.public_key().to_bytes().to_vec(),
        }
    }

    pub fn public(&self) -> IssuerPublic {
        IssuerPublic(self.pk.clone())
    }

    /// Issues a credential for one device, network and validity period, and returns the escrow entry.
    /// The operator chooses the prover part of the pseudonym secret itself so it can escrow it.
    pub fn issue(
        &self,
        dev: DeviceId,
        ty: DeviceType,
        net: NetworkId,
        period: Period,
    ) -> Result<(DeviceCredential, EscrowEntry), MeshError> {
        let sk = BBSplusSecretKey::from_bytes(&self.sk)?;
        let pk = BBSplusPublicKey::from_bytes(&self.pk)?;
        let raw = encode_messages(net, period, ty, dev);
        let messages = to_messages(&raw);
        let prover_nyms = PseudonymSecret::random_vec(NYM_SECRETS);
        let (commitment, blind): (Commitment<Bbs>, BlindFactor) =
            Commitment::<Bbs>::commit_with_nym(None, prover_nyms.clone())?;
        let entropy = PseudonymSecret::random();
        let sig = BlindSignature::<Bbs>::blind_sign_with_nym(
            &sk,
            &pk,
            Some(&commitment.to_bytes()),
            NYM_SECRETS,
            Some(CREDENTIAL_HEADER),
            &entropy,
            Some(&messages),
        )?;
        let nym_secrets = sig.verify_finalize_with_nym(
            &pk,
            prover_nyms.clone(),
            VerifyFinalizeWithNymInput {
                header: Some(CREDENTIAL_HEADER),
                messages: &messages,
                blind_messages: &[],
                signer_nym_entropy: Some(&entropy),
                secret_prover_blind: Some(&blind),
            },
        )?;
        let nym_secrets: Vec<[u8; 32]> = nym_secrets.iter().map(|s| s.to_bytes()).collect();
        let cred = DeviceCredential {
            signature: sig.to_bytes().to_vec(),
            messages: raw,
            prover_nyms: prover_nyms.iter().map(|s| s.to_bytes()).collect(),
            signer_nym_entropy: entropy.to_bytes(),
            secret_prover_blind: blind.to_bytes(),
            nym_secrets: nym_secrets.clone(),
        };
        Ok((
            cred,
            EscrowEntry {
                device: dev,
                nym_secrets,
            },
        ))
    }
}

impl DeviceCredential {
    /// Checks the signature against an issuer key (and that the stored nym secrets are the ones it yields).
    pub fn verify(&self, pk: &IssuerPublic) -> Result<(), MeshError> {
        let pk = pk.key()?;
        let sig = self.blind_signature()?;
        let entropy = PseudonymSecret::from_bytes(&self.signer_nym_entropy)?;
        let blind = BlindFactor::from_bytes(&self.secret_prover_blind)?;
        let got = sig.verify_finalize_with_nym(
            &pk,
            nyms(&self.prover_nyms)?,
            VerifyFinalizeWithNymInput {
                header: Some(CREDENTIAL_HEADER),
                messages: &to_messages(&self.messages),
                blind_messages: &[],
                signer_nym_entropy: Some(&entropy),
                secret_prover_blind: Some(&blind),
            },
        )?;
        let got: Vec<[u8; 32]> = got.iter().map(|s| s.to_bytes()).collect();
        if got != self.nym_secrets {
            return Err(MeshError::Credential(
                "nym secrets do not match the signature".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn blind_signature(&self) -> Result<BlindSignature<Bbs>, MeshError> {
        let bytes: [u8; BBSplusSignature::BYTES] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| MeshError::Encoding("signature length".into()))?;
        Ok(BlindSignature::<Bbs>::from_bytes(&bytes)?)
    }

    pub fn issuer_messages(&self) -> &[Vec<u8>] {
        &self.messages
    }

    pub fn nym_secrets(&self) -> Vec<[u8; 32]> {
        self.nym_secrets.clone()
    }

    pub fn network(&self) -> NetworkId {
        NetworkId(self.messages[0].as_slice().try_into().expect("layout"))
    }

    pub fn period(&self) -> Period {
        Period(u32::from_be_bytes(
            self.messages[1].as_slice().try_into().expect("layout"),
        ))
    }
}
