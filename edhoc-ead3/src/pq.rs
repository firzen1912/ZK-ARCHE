//! Experimental E4b login. See docs/pq-variant.md for wire formats and limits.
use crate::flow::{self, Channel, FlowError, InitiatorConfig, ResponderConfig, VersionStore};
use crate::role_proof::{self, ProofContext, ProofError, RolePolicy, RoleSecret};
use curve25519_dalek::ristretto::RistrettoPoint;
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate},
    Ciphertext, EncodedSizeUser, KemCore, MlKem768,
};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

type Ek = <MlKem768 as KemCore>::EncapsulationKey;
pub(crate) const OFFER_LABEL: u16 = 20;
pub(crate) const RESPONSE_LABEL: u16 = 21;
pub(crate) const EXPORT_LABEL: u8 = 20;
const EK: usize = 1184;
const CT: usize = 1088;
pub(crate) const EXPORT_CONTEXT: &[u8] = b"ZK-ARCHE E4b exporter v1";

/// Only the local endpoint's operation times are populated.
#[derive(Default)]
pub struct Report {
    pub session_key: [u8; 32],
    pub msg_len: [usize; 4],
    pub keygen: Duration,
    pub encapsulate: Duration,
    pub decapsulate: Duration,
    pub total: Duration,
}

pub fn run_initiator(
    ch: &mut impl Channel,
    cfg: &InitiatorConfig,
    versions: &mut VersionStore,
) -> Result<Report, FlowError> {
    if cfg.role.is_none() {
        return Err(FlowError::Rejected("PQ requires a role"));
    }
    let mut exchange = Exchange::default();
    let (r, _) = flow::initiator_inner(ch, cfg, versions, Some(&mut exchange))?;
    Ok(Report {
        msg_len: r.msg_len,
        total: r.total,
        ..std::mem::take(&mut exchange.report)
    })
}
pub fn run_responder(ch: &mut impl Channel, cfg: &ResponderConfig) -> Result<Report, FlowError> {
    if cfg.policy.is_none() {
        return Err(FlowError::Rejected("PQ requires a policy"));
    }
    let mut exchange = Exchange::default();
    let (r, _) = flow::responder_inner(ch, cfg, Some(&mut exchange))?;
    Ok(Report {
        msg_len: r.msg_len,
        total: r.total,
        ..std::mem::take(&mut exchange.report)
    })
}

#[derive(Default)]
pub(crate) struct Exchange {
    report: Report,
    dk: Option<Box<<MlKem768 as KemCore>::DecapsulationKey>>,
    ek: Vec<u8>,
    ct: Vec<u8>,
    secret: [u8; 32],
    binding: [u8; 32],
}

impl Drop for Exchange {
    fn drop(&mut self) {
        flow::wipe(&mut self.secret);
        flow::wipe(&mut self.report.session_key);
    }
}

impl Exchange {
    pub fn offer(&mut self, policy: &[u8]) -> Vec<u8> {
        let start = Instant::now();
        let (dk, ek) = MlKem768::generate(&mut OsRng);
        self.report.keygen = start.elapsed();
        self.dk = Some(Box::new(dk));
        self.ek = ek.as_bytes().to_vec();
        [policy, &self.ek].concat()
    }
    pub fn split_offer(&mut self, wire: &mut Vec<u8>) -> Result<(), FlowError> {
        if wire.len() <= EK {
            return Err(FlowError::Rejected("missing PQ offer"));
        }
        self.ek = wire.split_off(wire.len() - EK);
        Ok(())
    }
    pub fn encapsulate(&mut self) -> Result<(), FlowError> {
        let bytes = self
            .ek
            .as_slice()
            .try_into()
            .map_err(|_| FlowError::Rejected("bad EK length"))?;
        let ek = Ek::from_bytes(bytes);
        if ek.as_bytes().as_slice() != self.ek {
            return Err(FlowError::Rejected("noncanonical EK"));
        }
        let start = Instant::now();
        let (ct, mut k) = ek
            .encapsulate(&mut OsRng)
            .map_err(|_| FlowError::Rejected("encapsulation"))?;
        self.report.encapsulate = start.elapsed();
        self.ct = ct.to_vec();
        self.secret.copy_from_slice(&k);
        flow::wipe(&mut k);
        Ok(())
    }
    pub fn response(&self, proof: &[u8]) -> Vec<u8> {
        [proof, &self.ct].concat()
    }
    pub fn decapsulate(&mut self, wire: &mut Vec<u8>, n: usize) -> Result<(), FlowError> {
        if wire.len() != CT + proof_len(n) {
            return Err(FlowError::Rejected("bad PQ response length"));
        }
        self.ct = wire.split_off(proof_len(n));
        let ct: &Ciphertext<MlKem768> = self
            .ct
            .as_slice()
            .try_into()
            .map_err(|_| FlowError::Rejected("bad CT length"))?;
        let dk = self
            .dk
            .take()
            .ok_or(FlowError::Rejected("missing decapsulation key"))?;
        let start = Instant::now();
        let mut k = dk
            .decapsulate(ct)
            .map_err(|_| FlowError::Rejected("decapsulation"))?;
        self.report.decapsulate = start.elapsed();
        self.secret.copy_from_slice(&k);
        flow::wipe(&mut k);
        Ok(())
    }
    pub fn proof_sid(&mut self, sid: [u8; 32]) -> [u8; 32] {
        let kem_id = Sha256::new()
            .chain_update(b"ZK-ARCHE ML-KEM-768 v1")
            .chain_update(&self.ek)
            .chain_update(&self.ct)
            .finalize();
        self.binding = Sha256::new()
            .chain_update(b"ZK-ARCHE E4b v1")
            .chain_update(sid)
            .chain_update(kem_id)
            .finalize()
            .into();
        // Implicit rejection yields a different secret. Require proof under that secret's context.
        let mut out = [0; 32];
        Hkdf::<Sha256>::new(Some(&self.binding), &self.secret)
            .expand(b"E4b proof v1", &mut out)
            .unwrap();
        out
    }
    pub fn finish(&mut self, exporter: &[u8]) {
        let mut ikm = [0; 64];
        ikm[..32].copy_from_slice(exporter);
        ikm[32..].copy_from_slice(&self.secret);
        Hkdf::<Sha256>::new(Some(&self.binding), &ikm)
            .expand(b"E4b application v1", &mut self.report.session_key)
            .unwrap();
        flow::wipe(&mut ikm);
        flow::wipe(&mut self.secret);
    }
}

fn proof_len(n: usize) -> usize {
    64 * n
}
pub(crate) fn max_m3(n: usize) -> usize {
    64 + 4 + CT + proof_len(n)
}

/// Largest role set the PQ variant carries: the ML-KEM ciphertext and a standard 64-byte-per-role proof must fit
/// lakers' 2048-byte message_3 together. Larger sets are refused rather than proven with a different, unreviewed
/// construction (an earlier draft used a 128-bit-challenge OR proof for 15-16 roles; it was removed).
pub const MAX_PQ_ROLES: usize = 14;

pub(crate) fn prove(
    p: &RolePolicy,
    secret: &RoleSecret,
    c: &RistrettoPoint,
    ctx: &ProofContext,
) -> Result<Vec<u8>, ProofError> {
    if p.len() > MAX_PQ_ROLES {
        return Err(ProofError::BadPolicy);
    }
    role_proof::prove(&mut OsRng, p, secret, c, ctx)
}

pub(crate) fn verify(
    p: &RolePolicy,
    c: &RistrettoPoint,
    ctx: &ProofContext,
    proof: &[u8],
) -> Result<(), ProofError> {
    if p.len() > MAX_PQ_ROLES {
        return Err(ProofError::BadPolicy);
    }
    role_proof::verify(p, c, ctx, proof)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_fields_and_changed_ciphertext_before_edhoc_sealing() {
        let mut gateway = Exchange::default();
        let mut device = Exchange::default();
        assert!(device.split_offer(&mut vec![1; 128]).is_err());
        let mut offer = gateway.offer(b"policy");
        device.split_offer(&mut offer).unwrap();
        device.encapsulate().unwrap();
        let p = RolePolicy::first_n(MAX_PQ_ROLES).unwrap();
        let (secret, c) = role_proof::enroll(&mut OsRng, 8);
        let sid = device.proof_sid([1; 32]);
        let ctx = ProofContext {
            session_id: &sid,
            device_cred: b"cred",
        };
        let mut proof = prove(&p, &secret, &c, &ctx).unwrap();
        assert!(gateway.decapsulate(&mut proof, p.len()).is_err());
        let mut response = device.response(&proof);
        *response.last_mut().unwrap() ^= 1;
        gateway.decapsulate(&mut response, p.len()).unwrap();
        let other = gateway.proof_sid([1; 32]);
        assert!(verify(
            &p,
            &c,
            &ProofContext {
                session_id: &other,
                ..ctx
            },
            &response
        )
        .is_err());
        proof[0] ^= 1;
        assert!(verify(&p, &c, &ctx, &proof).is_err());
    }
}
