//! Named, owner-signed verifiers (design.md: "Verifiers are named infrastructure"). The operator signs each
//! verifier's record: its name, EDHOC credential (CRED_R) and gossip key. Devices only talk to verifiers whose
//! record the operator signed.

use crate::MeshError;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

const RECORD_LABEL: &[u8] = b"zk-mesh/verifier-record/v1";

/// The operator's Ed25519 key: signs verifier records and revocation lists.
#[derive(Clone, Serialize, Deserialize)]
pub struct Operator {
    sk: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorPublic(pub [u8; 32]);

impl Operator {
    pub fn generate() -> Self {
        Operator {
            sk: SigningKey::generate(&mut OsRng).to_bytes(),
        }
    }
    pub fn public(&self) -> OperatorPublic {
        OperatorPublic(SigningKey::from_bytes(&self.sk).verifying_key().to_bytes())
    }
    pub fn sign(&self, label: &[u8], body: &[u8]) -> Vec<u8> {
        SigningKey::from_bytes(&self.sk)
            .sign(&labelled(label, body))
            .to_bytes()
            .to_vec()
    }
}

impl OperatorPublic {
    pub fn verify(&self, label: &[u8], body: &[u8], sig: &[u8]) -> Result<(), MeshError> {
        verify_ed25519(&self.0, label, body, sig)
    }
}

pub(crate) fn labelled(label: &[u8], body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(label.len() + body.len() + 4);
    v.extend_from_slice(&(label.len() as u16).to_be_bytes());
    v.extend_from_slice(label);
    v.extend_from_slice(body);
    v
}

pub(crate) fn verify_ed25519(
    pk: &[u8; 32],
    label: &[u8],
    body: &[u8],
    sig: &[u8],
) -> Result<(), MeshError> {
    let key =
        VerifyingKey::from_bytes(pk).map_err(|_| MeshError::Signature("bad public key".into()))?;
    let sig: [u8; 64] = sig
        .try_into()
        .map_err(|_| MeshError::Signature("signature length".into()))?;
    key.verify_strict(&labelled(label, body), &Signature::from_bytes(&sig))
        .map_err(|_| MeshError::Signature("invalid signature".into()))
}

/// What everyone may know about a verifier, with the operator's signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierRecord {
    pub name: String,
    pub cred_r: Vec<u8>,
    pub gossip_key: [u8; 32],
    pub sig: Vec<u8>,
}

impl VerifierRecord {
    fn body(name: &str, cred_r: &[u8], gossip_key: &[u8; 32]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&(name.len() as u16).to_be_bytes());
        v.extend_from_slice(name.as_bytes());
        v.extend_from_slice(&(cred_r.len() as u16).to_be_bytes());
        v.extend_from_slice(cred_r);
        v.extend_from_slice(gossip_key);
        v
    }
    pub fn verify(&self, op: &OperatorPublic) -> Result<(), MeshError> {
        op.verify(
            RECORD_LABEL,
            &Self::body(&self.name, &self.cred_r, &self.gossip_key),
            &self.sig,
        )
    }
}

/// A verifier's secrets plus its signed record.
#[derive(Clone, Serialize, Deserialize)]
pub struct VerifierIdentity {
    pub name: String,
    pub r: [u8; 32],
    pub gossip_sk: [u8; 32],
    pub record: VerifierRecord,
}

impl VerifierIdentity {
    pub fn generate(name: &str, op: &Operator) -> Self {
        let (r, cred_r) = p256_ccs(0x0A);
        let gossip = SigningKey::generate(&mut OsRng);
        let gossip_key = gossip.verifying_key().to_bytes();
        let sig = op.sign(
            RECORD_LABEL,
            &VerifierRecord::body(name, &cred_r, &gossip_key),
        );
        VerifierIdentity {
            name: name.into(),
            r,
            gossip_sk: gossip.to_bytes(),
            record: VerifierRecord {
                name: name.into(),
                cred_r,
                gossip_key,
                sig,
            },
        }
    }

    pub fn sign_gossip(&self, label: &[u8], body: &[u8]) -> Vec<u8> {
        SigningKey::from_bytes(&self.gossip_sk)
            .sign(&labelled(label, body))
            .to_bytes()
            .to_vec()
    }
}

/// A fresh P-256 key and its CCS credential (kid `kid`), as RFC 9529 traces encode one.
pub fn p256_ccs(kid: u8) -> ([u8; 32], Vec<u8>) {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let sk = p256::SecretKey::random(&mut OsRng);
    let pt = sk.public_key().to_encoded_point(false);
    let (x, y) = (pt.x().expect("x"), pt.y().expect("y"));
    let mut c = vec![
        0xA2, 0x02, 0x60, 0x08, 0xA1, 0x01, 0xA5, 0x01, 0x02, 0x02, 0x41, kid, 0x20, 0x01, 0x21,
        0x58, 0x20,
    ];
    c.extend_from_slice(x);
    c.extend_from_slice(&[0x22, 0x58, 0x20]);
    c.extend_from_slice(y);
    let mut r = [0u8; 32];
    r.copy_from_slice(&sk.to_bytes());
    (r, c)
}
