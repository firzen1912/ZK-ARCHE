//! Anonymous EDHOC login (design.md: "Anonymous EDHOC initiator"). EDHOC is unmodified (method 3, suite 2).
//! The device uses a fresh P-256 key and CCS per session, sent by value, so EDHOC carries no device identifier;
//! it authenticates by a BBS presentation in EAD_3 whose header binds message_1, message_2 and that CRED_I.
//! The verifier is named and authenticated normally against its operator-signed record.

use crate::credential::{DeviceCredential, IssuerPublic, NetworkId, Period};
use crate::nym::{Context, Pseudonym};
use crate::presentation::{epoch_of, prove, verify_at, Presentation};
use crate::verifier_id::{p256_ccs, OperatorPublic, VerifierIdentity, VerifierRecord};
use crate::MeshError;
use lakers::{
    credential_check_or_fetch, Credential, CredentialTransfer, EADItem, EDHOCMethod, EDHOCSuite,
    EdhocInitiator, EdhocMessageBuffer, EdhocResponder,
};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::time::Instant;
use zk_ead3::flow::Channel;

/// EAD label of the presentation (lakers 0.8 encodes labels up to 23; 20-23 are used by zk-ead3).
pub const EAD_LABEL_PRESENTATION: u16 = 19;
/// Upper bound on message_3 accepted by a verifier: CRED_I by value plus a presentation, with margin.
pub const MAX_MESSAGE_3: usize = 1024;
const MAX_MESSAGE: usize = 2048;

pub struct DeviceSide {
    pub issuer: IssuerPublic,
    pub net: NetworkId,
    pub verifier: VerifierRecord,
    pub operator: OperatorPublic,
    pub epoch_secs: u64,
}

pub struct VerifierSide {
    pub identity: VerifierIdentity,
    pub issuer: IssuerPublic,
    pub net: NetworkId,
    pub periods: Vec<Period>,
    pub epoch_secs: u64,
}

#[derive(Debug, Clone)]
pub struct LoginOutcome {
    pub pseudonym: Pseudonym,
    /// Payload sizes for EDHOC messages 1–4 and the admission frame.
    pub msg_len: [usize; 5],
    pub cred_i: Vec<u8>,
    pub prove_us: u64,
    pub total_us: u64,
}

#[derive(Debug, Clone)]
pub struct VerifierOutcome {
    pub context: Context,
    pub pseudonym: Pseudonym,
    pub verify_us: u64,
}

fn crypto() -> lakers_crypto_rustcrypto::Crypto<OsRng> {
    lakers_crypto_rustcrypto::Crypto::new(OsRng)
}

fn edhoc<E: std::fmt::Debug>(what: &'static str) -> impl FnOnce(E) -> MeshError {
    move |e| MeshError::Edhoc(format!("{what}: {e:?}"))
}

fn valid_p256_x(x: &[u8; 32]) -> bool {
    let mut sec1 = [0u8; 33];
    sec1[0] = 0x02;
    sec1[1..].copy_from_slice(x);
    p256::PublicKey::from_sec1_bytes(&sec1).is_ok()
}

/// SHA-256("zk-mesh/ph/v1" || len-prefixed message_1, message_2, CRED_I).
pub fn session_binding(m1: &[u8], m2: &[u8], cred_i: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"zk-mesh/ph/v1");
    for part in [m1, m2, cred_i] {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

fn encode_ead(data: &[u8]) -> Result<EADItem, MeshError> {
    let mut value = Vec::with_capacity(data.len() + 3);
    match data.len() {
        0..=23 => value.push(0x40 | data.len() as u8),
        24..=255 => value.extend_from_slice(&[0x58, data.len() as u8]),
        256..=65535 => {
            value.push(0x59);
            value.extend_from_slice(&(data.len() as u16).to_be_bytes());
        }
        _ => return Err(MeshError::Encoding("EAD too large".into())),
    }
    value.extend_from_slice(data);
    let buf = EdhocMessageBuffer::new_from_slice(&value).map_err(edhoc("EAD buffer"))?;
    Ok(EADItem {
        label: EAD_LABEL_PRESENTATION,
        is_critical: true,
        value: Some(buf),
    })
}

fn decode_ead(item: &EADItem) -> Result<Vec<u8>, MeshError> {
    let bad = |w: &str| MeshError::Encoding(format!("EAD_3: {w}"));
    if item.label != EAD_LABEL_PRESENTATION || !item.is_critical {
        return Err(bad("unexpected item"));
    }
    let v = item.value.as_ref().ok_or_else(|| bad("empty"))?.as_slice();
    let (len, hdr) = match v.first() {
        Some(b @ 0x40..=0x57) => ((*b & 0x1f) as usize, 1),
        Some(0x58) if v.len() >= 2 && v[1] >= 24 => (v[1] as usize, 2),
        Some(0x59) if v.len() >= 3 && u16::from_be_bytes([v[1], v[2]]) >= 256 => {
            (u16::from_be_bytes([v[1], v[2]]) as usize, 3)
        }
        _ => return Err(bad("not a minimal byte string")),
    };
    if v.len() != hdr + len {
        return Err(bad("length mismatch"));
    }
    Ok(v[hdr..].to_vec())
}

/// A valid message_1 from a throwaway initiator (for tests and the flood scenario).
pub fn fresh_message_1() -> Result<Vec<u8>, MeshError> {
    let (_i, m1) = EdhocInitiator::new(crypto(), EDHOCMethod::StatStat, EDHOCSuite::CipherSuite2)
        .prepare_message_1(None, &None)
        .map_err(edhoc("message_1"))?;
    Ok(m1.as_slice().to_vec())
}

/// Device side of one login.
pub fn device_login(
    ch: &mut impl Channel,
    cred: &DeviceCredential,
    side: &DeviceSide,
    now_unix: u64,
) -> Result<LoginOutcome, MeshError> {
    let start = Instant::now();
    side.verifier.verify(&side.operator)?;
    let pinned_r = Credential::parse_ccs(&side.verifier.cred_r).map_err(edhoc("parse CRED_R"))?;
    let mut kid = [0u8; 1];
    OsRng.fill_bytes(&mut kid);
    let (i, cred_i_bytes) = p256_ccs(kid[0] & 0x17);
    let cred_i = Credential::parse_ccs(&cred_i_bytes).map_err(edhoc("parse CRED_I"))?;
    let mut msg_len = [0usize; 5];

    let (initiator, m1) =
        EdhocInitiator::new(crypto(), EDHOCMethod::StatStat, EDHOCSuite::CipherSuite2)
            .prepare_message_1(None, &None)
            .map_err(edhoc("message_1"))?;
    ch.send(m1.as_slice())?;
    msg_len[0] = m1.len;

    let m2_raw = ch.recv()?;
    msg_len[1] = m2_raw.len();
    if m2_raw.len() > MAX_MESSAGE {
        return Err(MeshError::Edhoc("message_2 too long".into()));
    }
    let m2 = EdhocMessageBuffer::new_from_slice(&m2_raw).map_err(edhoc("message_2 buffer"))?;
    let (g_y, _) = lakers_shared::parse_message_2(&m2).map_err(edhoc("parse message_2"))?;
    if !valid_p256_x(&g_y) {
        return Err(MeshError::Edhoc("G_Y is not a P-256 point".into()));
    }
    let (mut initiator, _c_r, id_cred_r, ead_2) = initiator
        .parse_message_2(&m2)
        .map_err(edhoc("parse message_2"))?;
    if ead_2.is_some() {
        return Err(MeshError::Edhoc("unexpected EAD_2".into()));
    }
    let valid_r = credential_check_or_fetch(Some(pinned_r), id_cred_r)
        .map_err(edhoc("verifier credential"))?;
    initiator
        .set_identity(i, cred_i)
        .map_err(edhoc("set_identity"))?;
    let initiator = initiator
        .verify_message_2(valid_r)
        .map_err(edhoc("verify message_2"))?;

    let t = Instant::now();
    let ph = session_binding(m1.as_slice(), &m2_raw, &cred_i_bytes);
    let ctx = Context {
        net: side.net,
        period: cred.period(),
        epoch: epoch_of(now_unix, side.epoch_secs),
    };
    let pres = prove(cred, &side.issuer, &ctx, &ph)?;
    let prove_us = t.elapsed().as_micros() as u64;
    let ead_3 = Some(encode_ead(&pres.to_bytes())?);
    let (initiator, m3, _prk) = initiator
        .prepare_message_3(CredentialTransfer::ByValue, &ead_3)
        .map_err(edhoc("message_3"))?;
    ch.send(m3.as_slice())?;
    msg_len[2] = m3.len;

    let m4_raw = ch.recv()?;
    msg_len[3] = m4_raw.len();
    if m4_raw.len() > MAX_MESSAGE {
        return Err(MeshError::Edhoc("message_4 too long".into()));
    }
    let m4 = EdhocMessageBuffer::new_from_slice(&m4_raw).map_err(edhoc("message_4 buffer"))?;
    let (_done, ead_4) = initiator
        .process_message_4(&m4)
        .map_err(edhoc("process message_4"))?;
    if ead_4.is_some() {
        return Err(MeshError::Edhoc("unexpected EAD_4".into()));
    }
    receive_admission(ch)?;
    msg_len[4] = 1;
    Ok(LoginOutcome {
        pseudonym: pres.pseudonym,
        msg_len,
        cred_i: cred_i_bytes,
        prove_us,
        total_us: start.elapsed().as_micros() as u64,
    })
}

// Application admission follows EDHOC message_4. Missing or unknown results fail closed.
pub(crate) fn receive_admission(ch: &mut impl Channel) -> Result<(), MeshError> {
    match ch.recv()?.as_slice() {
        [1] => Ok(()),
        [0] => Err(MeshError::Refused),
        _ => Err(MeshError::Encoding("invalid admission result".into())),
    }
}

pub(crate) fn send_admission(ch: &mut impl Channel, accepted: bool) -> std::io::Result<()> {
    ch.send(&[u8::from(accepted)])
}

/// Verifier side of one login. Nothing in EAD_3 is examined before MAC_3 authenticates the session.
pub fn verifier_accept(
    ch: &mut impl Channel,
    side: &VerifierSide,
    now_unix: u64,
) -> Result<Pseudonym, MeshError> {
    verifier_accept_timed(ch, side, now_unix).map(|o| o.pseudonym)
}

pub fn verifier_accept_timed(
    ch: &mut impl Channel,
    side: &VerifierSide,
    now_unix: u64,
) -> Result<VerifierOutcome, MeshError> {
    let outcome = verify_login(ch, side, now_unix)?;
    send_admission(ch, true)?;
    Ok(outcome)
}

/// Complete EDHOC and verify the proof. The node must decide admission separately.
pub(crate) fn verify_login(
    ch: &mut impl Channel,
    side: &VerifierSide,
    now_unix: u64,
) -> Result<VerifierOutcome, MeshError> {
    let m1_raw = ch.recv()?;
    if m1_raw.len() > MAX_MESSAGE {
        return Err(MeshError::Edhoc("message_1 too long".into()));
    }
    let cred_r =
        Credential::parse_ccs(&side.identity.record.cred_r).map_err(edhoc("parse CRED_R"))?;
    let responder = EdhocResponder::new(crypto(), EDHOCMethod::StatStat, side.identity.r, cred_r);
    let m1 = EdhocMessageBuffer::new_from_slice(&m1_raw).map_err(edhoc("message_1 buffer"))?;
    let (_, _, g_x, _, _) =
        lakers_shared::parse_message_1(&m1).map_err(edhoc("parse message_1"))?;
    if !valid_p256_x(&g_x) {
        return Err(MeshError::Edhoc("G_X is not a P-256 point".into()));
    }
    let (responder, _c_i, ead_1) = responder
        .process_message_1(&m1)
        .map_err(edhoc("message_1"))?;
    if ead_1.is_some() {
        return Err(MeshError::Edhoc("unexpected EAD_1".into()));
    }
    let (responder, m2) = responder
        .prepare_message_2(CredentialTransfer::ByReference, None, &None)
        .map_err(edhoc("message_2"))?;
    ch.send(m2.as_slice())?;

    let m3_raw = ch.recv()?;
    if m3_raw.len() > MAX_MESSAGE_3 {
        return Err(MeshError::Edhoc("message_3 too long".into()));
    }
    let m3 = EdhocMessageBuffer::new_from_slice(&m3_raw).map_err(edhoc("message_3 buffer"))?;
    let (responder, id_cred_i, ead_3) = responder
        .parse_message_3(&m3)
        .map_err(edhoc("parse message_3"))?;
    if id_cred_i.reference_only() {
        return Err(MeshError::Edhoc(
            "device credential must be sent by value".into(),
        ));
    }
    let valid_i = credential_check_or_fetch(None, id_cred_i).map_err(edhoc("device credential"))?;
    let cred_i_bytes = valid_i.bytes.as_slice().to_vec();
    let (responder, _prk) = responder
        .verify_message_3(valid_i)
        .map_err(edhoc("verify message_3"))?;

    let t = Instant::now();
    let item = ead_3.ok_or_else(|| MeshError::Proof("missing presentation in EAD_3".into()))?;
    let pres = Presentation::from_bytes(&decode_ead(&item)?)?;
    let ph = session_binding(&m1_raw, m2.as_slice(), &cred_i_bytes);
    let nym = verify_at(
        &side.issuer,
        side.net,
        &side.periods,
        now_unix,
        side.epoch_secs,
        &ph,
        &pres,
    )?;
    let verify_us = t.elapsed().as_micros() as u64;

    let (_done, m4) = responder
        .prepare_message_4(&None)
        .map_err(edhoc("message_4"))?;
    ch.send(m4.as_slice())?;
    Ok(VerifierOutcome {
        context: Context {
            net: side.net,
            period: pres.period,
            epoch: pres.epoch,
        },
        pseudonym: nym,
        verify_us,
    })
}
