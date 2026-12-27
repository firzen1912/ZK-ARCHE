//! EDHOC (RFC 9528, method 3, suite 2) with the role proof in EAD_3.
//!
//! Message order is plain EDHOC: m1, m2, m3 (with EAD_3), m4. The responder sends message_4
//! only after MAC_3 *and* the role proof verify, so message_4 doubles as "admitted". The same
//! code runs without the proof (`role: None` / `policy: None`) as the baseline.

use crate::role_proof::{self, ProofContext, ProofError, RolePolicy, RoleSecret};
use curve25519_dalek::ristretto::RistrettoPoint;
use lakers::{
    credential_check_or_fetch, Credential, CredentialTransfer, EADItem, EDHOCMethod, EDHOCSuite,
    EdhocInitiator, EdhocMessageBuffer, EdhocResponder,
};
use rand::rngs::OsRng;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

/// EAD label for the role proof. PLACEHOLDER for experiments only: not registered with IANA.
/// lakers 0.8 encodes only labels 0..=23. Sent as critical: a gateway that doesn't understand
/// it must abort rather than admit the device without checking the role.
pub const EAD_LABEL_ROLE_PROOF: u16 = 23;
/// Largest transport frame accepted (bytes).
pub const MAX_FRAME: usize = 4096;
/// Largest allowed-role set usable inside EDHOC. The patched lakers holds messages up to
/// 2048 bytes; a proof is 64 bytes per role, so 16 roles (message_3 = 1049 B) leave room
/// for the credential-by-value case. The proof itself allows up to `role_proof::MAX_ROLES`.
pub const MAX_EDHOC_ROLES: usize = 16;
/// message_3 without EAD_3 is about 19 bytes with a kid; this is a generous ceiling for the
/// non-proof part, used to reject oversized messages before parsing them.
const M3_BASE_CEILING: usize = 64;

/// Largest message_3 the gateway will parse for this policy.
pub fn max_message_3(policy: Option<&RolePolicy>) -> usize {
    M3_BASE_CEILING + policy.map_or(0, |p| 4 + p.proof_len())
}

fn check_policy(policy: Option<&RolePolicy>) -> Result<(), FlowError> {
    match policy {
        Some(p) if p.len() > MAX_EDHOC_ROLES => {
            Err(FlowError::Rejected("role set too large for EDHOC"))
        }
        _ => Ok(()),
    }
}

#[derive(Debug)]
pub enum FlowError {
    Io(io::Error),
    Edhoc(String),
    Proof(ProofError),
    /// Protocol or policy violation, e.g. a missing or unexpected EAD_3, or an unknown device.
    Rejected(&'static str),
}

impl std::fmt::Display for FlowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FlowError::Io(e) => write!(f, "io: {e}"),
            FlowError::Edhoc(e) => write!(f, "edhoc: {e}"),
            FlowError::Proof(e) => write!(f, "role proof: {e}"),
            FlowError::Rejected(e) => write!(f, "rejected: {e}"),
        }
    }
}
impl std::error::Error for FlowError {}
impl From<io::Error> for FlowError {
    fn from(e: io::Error) -> Self {
        FlowError::Io(e)
    }
}
impl From<ProofError> for FlowError {
    fn from(e: ProofError) -> Self {
        FlowError::Proof(e)
    }
}

fn edhoc<E: std::fmt::Debug>(what: &'static str) -> impl FnOnce(E) -> FlowError {
    move |e| FlowError::Edhoc(format!("{what}: {e:?}"))
}

/// A reliable, message-oriented channel.
pub trait Channel {
    fn send(&mut self, msg: &[u8]) -> io::Result<()>;
    fn recv(&mut self) -> io::Result<Vec<u8>>;
}

/// Length-prefixed frames (2-byte big-endian length) over any byte stream, e.g. TCP.
pub struct Framed<S>(pub S);

impl<S: Read + Write> Channel for Framed<S> {
    fn send(&mut self, msg: &[u8]) -> io::Result<()> {
        let len = u16::try_from(msg.len())
            .ok()
            .filter(|l| (*l as usize) <= MAX_FRAME)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
        let mut buf = Vec::with_capacity(2 + msg.len());
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(msg);
        self.0.write_all(&buf)?;
        self.0.flush()
    }

    fn recv(&mut self) -> io::Result<Vec<u8>> {
        let mut len = [0u8; 2];
        self.0.read_exact(&mut len)?;
        let len = u16::from_be_bytes(len) as usize;
        if len > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame too large",
            ));
        }
        let mut msg = vec![0u8; len];
        self.0.read_exact(&mut msg)?;
        Ok(msg)
    }
}

/// Wraps a proof as an EAD item: label, then the proof as a CBOR byte string (RFC 9528 3.8:
/// ead_value is a bstr; lakers copies the value verbatim, so the header is added here).
pub fn encode_ead3(proof: &[u8]) -> Result<EADItem, FlowError> {
    let mut value = Vec::with_capacity(proof.len() + 3);
    match proof.len() {
        0..=23 => value.push(0x40 | proof.len() as u8),
        24..=255 => value.extend_from_slice(&[0x58, proof.len() as u8]),
        256..=65535 => {
            value.push(0x59);
            value.extend_from_slice(&(proof.len() as u16).to_be_bytes());
        }
        _ => return Err(FlowError::Rejected("proof too large for EAD_3")),
    }
    value.extend_from_slice(proof);
    let buf = EdhocMessageBuffer::new_from_slice(&value).map_err(edhoc("EAD_3 buffer"))?;
    Ok(EADItem {
        label: EAD_LABEL_ROLE_PROOF,
        is_critical: true,
        value: Some(buf),
    })
}

/// Inverse of [`encode_ead3`]; insists on the label, criticality and a minimal bstr header.
pub fn decode_ead3(item: &EADItem) -> Result<Vec<u8>, FlowError> {
    if item.label != EAD_LABEL_ROLE_PROOF || !item.is_critical {
        return Err(FlowError::Rejected("unexpected EAD_3 item"));
    }
    let v = item
        .value
        .as_ref()
        .ok_or(FlowError::Rejected("empty EAD_3"))?
        .as_slice();
    let (len, hdr) = match v.first() {
        Some(b @ 0x40..=0x57) => ((*b & 0x1f) as usize, 1),
        Some(0x58) if v.len() >= 2 && v[1] >= 24 => (v[1] as usize, 2),
        Some(0x59) if v.len() >= 3 => {
            let l = u16::from_be_bytes([v[1], v[2]]) as usize;
            if l < 256 {
                return Err(FlowError::Rejected("non-minimal EAD_3 length"));
            }
            (l, 3)
        }
        _ => return Err(FlowError::Rejected("EAD_3 is not a byte string")),
    };
    if v.len() != hdr + len {
        return Err(FlowError::Rejected("EAD_3 length mismatch"));
    }
    Ok(v[hdr..].to_vec())
}

/// What the device brings to a role-gated gateway.
#[derive(Clone, Debug)]
pub struct RoleClaim {
    pub policy: RolePolicy,
    pub secret: RoleSecret,
    pub commitment: RistrettoPoint,
}

pub struct InitiatorConfig {
    /// Static P-256 private key and its CCS credential.
    pub i: [u8; 32],
    pub cred_i: Vec<u8>,
    /// The gateway's credential, known in advance.
    pub cred_r: Vec<u8>,
    pub role: Option<RoleClaim>,
}

/// One enrolled device as the gateway sees it. `commitment` was approved by the enrollment
/// authority (not checked in this prototype: the registry is trusted, see README.md).
#[derive(Clone, Debug)]
pub struct DeviceRecord {
    pub cred_i: Vec<u8>,
    pub commitment: Option<RistrettoPoint>,
}

/// Enrolled devices, keyed by ID_CRED_I as sent by reference (kid). Lookup is O(1).
#[derive(Clone, Debug, Default)]
pub struct Registry {
    by_kid: HashMap<Vec<u8>, DeviceRecord>,
}

impl Registry {
    pub fn insert(&mut self, rec: DeviceRecord) -> Result<(), FlowError> {
        let cred = Credential::parse_ccs(&rec.cred_i).map_err(edhoc("parse CRED_I"))?;
        let kid = cred.by_kid().map_err(edhoc("CRED_I kid"))?;
        let key = kid.as_full_value().to_vec();
        if self.by_kid.contains_key(&key) {
            return Err(FlowError::Rejected("duplicate kid"));
        }
        self.by_kid.insert(key, rec);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.by_kid.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_kid.is_empty()
    }
}

pub struct ResponderConfig {
    pub r: [u8; 32],
    pub cred_r: Vec<u8>,
    pub registry: Registry,
    /// `Some`: admit only devices proving a role in this set. `None`: plain EDHOC.
    pub policy: Option<RolePolicy>,
}

/// Sizes are of the EDHOC messages themselves, without transport framing.
#[derive(Clone, Debug, Default)]
pub struct InitiatorReport {
    pub msg_len: [usize; 4],
    /// Encoded EAD_3 item (label + bstr header + proof); 0 without a proof.
    pub ead3_len: usize,
    pub prove: Duration,
    pub total: Duration,
    pub exporter: [u8; 16],
}

#[derive(Clone, Debug, Default)]
pub struct ResponderReport {
    pub msg_len: [usize; 4],
    pub ead3_len: usize,
    pub verify: Duration,
    pub total: Duration,
    pub exporter: [u8; 16],
}

fn crypto() -> lakers_crypto_rustcrypto::Crypto<OsRng> {
    lakers_crypto_rustcrypto::Crypto::new(OsRng)
}

pub fn run_initiator(
    ch: &mut impl Channel,
    cfg: &InitiatorConfig,
) -> Result<InitiatorReport, FlowError> {
    check_policy(cfg.role.as_ref().map(|c| &c.policy))?;
    let start = Instant::now();
    let mut rep = InitiatorReport::default();
    let cred_i = Credential::parse_ccs(&cfg.cred_i).map_err(edhoc("parse CRED_I"))?;
    let cred_r = Credential::parse_ccs(&cfg.cred_r).map_err(edhoc("parse CRED_R"))?;

    let initiator = EdhocInitiator::new(crypto(), EDHOCMethod::StatStat, EDHOCSuite::CipherSuite2);
    let (initiator, m1) = initiator
        .prepare_message_1(None, &None)
        .map_err(edhoc("message_1"))?;
    ch.send(m1.as_slice())?;
    rep.msg_len[0] = m1.len;

    let m2_raw = ch.recv()?;
    rep.msg_len[1] = m2_raw.len();
    let m2 = EdhocMessageBuffer::new_from_slice(&m2_raw).map_err(edhoc("message_2 buffer"))?;
    let (mut initiator, _c_r, id_cred_r, ead_2) = initiator
        .parse_message_2(&m2)
        .map_err(edhoc("parse message_2"))?;
    if ead_2.is_some() {
        return Err(FlowError::Rejected("unexpected EAD_2"));
    }
    let valid_cred_r =
        credential_check_or_fetch(Some(cred_r), id_cred_r).map_err(edhoc("CRED_R"))?;
    initiator
        .set_identity(cfg.i, cred_i)
        .map_err(edhoc("set_identity"))?;
    let initiator = initiator
        .verify_message_2(valid_cred_r)
        .map_err(edhoc("verify message_2"))?;

    let ead_3 = match &cfg.role {
        None => None,
        Some(claim) => {
            let t = Instant::now();
            let sid = role_proof::session_id(m1.as_slice(), &m2_raw);
            let ctx = ProofContext {
                session_id: &sid,
                device_cred: &cfg.cred_i,
            };
            let proof = role_proof::prove(
                &mut OsRng,
                &claim.policy,
                &claim.secret,
                &claim.commitment,
                &ctx,
            )?;
            let item = encode_ead3(&proof)?;
            rep.prove = t.elapsed();
            rep.ead3_len = 1 + item.value.as_ref().map_or(0, |v| v.len);
            Some(item)
        }
    };
    let (initiator, m3, _prk_out) = initiator
        .prepare_message_3(CredentialTransfer::ByReference, &ead_3)
        .map_err(edhoc("message_3"))?;
    ch.send(m3.as_slice())?;
    rep.msg_len[2] = m3.len;

    let m4_raw = ch.recv()?;
    rep.msg_len[3] = m4_raw.len();
    let m4 = EdhocMessageBuffer::new_from_slice(&m4_raw).map_err(edhoc("message_4 buffer"))?;
    let (mut done, ead_4) = initiator
        .process_message_4(&m4)
        .map_err(edhoc("process message_4"))?;
    if ead_4.is_some() {
        return Err(FlowError::Rejected("unexpected EAD_4"));
    }
    let exp = done.edhoc_exporter(0, &[], 16);
    rep.exporter.copy_from_slice(&exp[..16]);
    rep.total = start.elapsed();
    Ok(rep)
}

pub fn run_responder(
    ch: &mut impl Channel,
    cfg: &ResponderConfig,
) -> Result<ResponderReport, FlowError> {
    check_policy(cfg.policy.as_ref())?;
    let m1_raw = ch.recv()?;
    // Timed from the first message, like the initiator's clock starts before sending it.
    let start = Instant::now();
    let mut rep = ResponderReport::default();
    rep.msg_len[0] = m1_raw.len();
    let cred_r = Credential::parse_ccs(&cfg.cred_r).map_err(edhoc("parse CRED_R"))?;
    let responder = EdhocResponder::new(crypto(), EDHOCMethod::StatStat, cfg.r, cred_r);

    let m1 = EdhocMessageBuffer::new_from_slice(&m1_raw).map_err(edhoc("message_1 buffer"))?;
    let (responder, _c_i, ead_1) = responder
        .process_message_1(&m1)
        .map_err(edhoc("message_1"))?;
    if ead_1.is_some() {
        return Err(FlowError::Rejected("unexpected EAD_1"));
    }
    let (responder, m2) = responder
        .prepare_message_2(CredentialTransfer::ByReference, None, &None)
        .map_err(edhoc("message_2"))?;
    ch.send(m2.as_slice())?;
    rep.msg_len[1] = m2.len;

    let m3_raw = ch.recv()?;
    rep.msg_len[2] = m3_raw.len();
    // Bounded before lakers sees it: lakers copies EAD_3 into fixed buffers.
    if m3_raw.len() > max_message_3(cfg.policy.as_ref()) {
        return Err(FlowError::Rejected("message_3 too long"));
    }
    let m3 = EdhocMessageBuffer::new_from_slice(&m3_raw).map_err(edhoc("message_3 buffer"))?;
    let (responder, id_cred_i, ead_3) = responder
        .parse_message_3(&m3)
        .map_err(edhoc("parse message_3"))?;
    if !id_cred_i.reference_only() {
        return Err(FlowError::Rejected("ID_CRED_I must be a kid"));
    }
    let record = cfg
        .registry
        .by_kid
        .get(id_cred_i.as_full_value())
        .ok_or(FlowError::Rejected("unknown device"))?;
    let cred_i = Credential::parse_ccs(&record.cred_i).map_err(edhoc("parse CRED_I"))?;
    let valid_cred_i =
        credential_check_or_fetch(Some(cred_i), id_cred_i).map_err(edhoc("CRED_I"))?;
    // MAC_3 covers EAD_3, so the proof is checked only after the device is authenticated.
    let (responder, _prk_out) = responder
        .verify_message_3(valid_cred_i)
        .map_err(edhoc("verify message_3"))?;

    match (&cfg.policy, &ead_3) {
        (None, None) => {}
        (None, Some(_)) => return Err(FlowError::Rejected("unexpected EAD_3")),
        (Some(_), None) => return Err(FlowError::Rejected("missing role proof")),
        (Some(policy), Some(item)) => {
            let t = Instant::now();
            let proof = decode_ead3(item)?;
            rep.ead3_len = 1 + item.value.as_ref().map_or(0, |v| v.len);
            let commitment = record
                .commitment
                .ok_or(FlowError::Rejected("device has no role commitment"))?;
            let sid = role_proof::session_id(&m1_raw, m2.as_slice());
            let ctx = ProofContext {
                session_id: &sid,
                device_cred: &record.cred_i,
            };
            role_proof::verify(policy, &commitment, &ctx, &proof)?;
            rep.verify = t.elapsed();
        }
    }

    let (mut done, m4) = responder
        .prepare_message_4(&None)
        .map_err(edhoc("message_4"))?;
    ch.send(m4.as_slice())?;
    rep.msg_len[3] = m4.len;
    let exp = done.edhoc_exporter(0, &[], 16);
    rep.exporter.copy_from_slice(&exp[..16]);
    rep.total = start.elapsed();
    Ok(rep)
}
