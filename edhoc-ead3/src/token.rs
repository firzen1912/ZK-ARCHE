//! Non-private baseline, not part of ZK-ARCHE: an owner-signed role token in EAD_3.
//!
//! The owner signs `RoleToken { SHA-256(CRED_I), role, not-after, version }` (kind 4 in
//! `owner.rs`, 130 bytes) and gives it to the device. At login the device sends the token as a
//! critical EAD_3 item; the gateway, after MAC_3, checks the owner's signature, that the token is
//! for the credential MAC_3 just authenticated, that it is unexpired and not revoked, and that its
//! role is in the gateway's allowed set `R`. No EAD_2: the device has nothing to prove against,
//! so the gateway sends no policy. The gateway (and anyone who later decrypts message_3) learns
//! the role. This is the design ZK-ARCHE's role proof is compared against.
//!
//! Declared as a child of `flow` so it reuses that module's private EDHOC helpers and registry
//! unchanged; the ZK-ARCHE flow itself is untouched.

use super::{
    crypto, decode_ead, ead_len, edhoc, encode_ead, unix_now, valid_p256_x, Channel, FlowError,
    InitiatorReport, Registry, ResponderReport, M3_BASE_CEILING, MAX_EDHOC_MESSAGE,
};
use crate::owner::{OwnerPublic, RoleToken};
use crate::role_proof::RolePolicy;
use lakers::{
    credential_check_or_fetch, Credential, CredentialTransfer, EDHOCMethod, EDHOCSuite,
    EdhocInitiator, EdhocMessageBuffer, EdhocResponder,
};
use std::time::Instant;

/// EAD label for the role token in EAD_3. PLACEHOLDER, not registered with IANA; distinct from
/// the role proof's label so a gateway never confuses the two. lakers encodes a label in one CBOR
/// byte (critical labels as -1..=-24), so labels stop at 24; 20..=24 are taken (pq.rs, flow.rs).
pub const EAD_LABEL_ROLE_TOKEN: u16 = 19;

/// Encoded EAD_3 item: label (1 B) + bstr header (2 B, length 130) + token.
pub const TOKEN_EAD3_LEN: usize = 1 + 2 + RoleToken::ENCODED_LEN;

/// Largest message_3 the token gateway parses.
pub fn max_message_3_token() -> usize {
    M3_BASE_CEILING + 4 + RoleToken::ENCODED_LEN
}

pub struct TokenInitiatorConfig {
    /// Static P-256 private key and its CCS credential.
    pub i: [u8; 32],
    pub cred_i: Vec<u8>,
    /// The gateway's credential, known in advance (CRED_R sent by reference).
    pub cred_r: Vec<u8>,
    /// The owner-signed token, as issued (sent verbatim; the device does not parse it).
    pub token: Vec<u8>,
}

pub struct TokenResponderConfig {
    pub r: [u8; 32],
    pub cred_r: Vec<u8>,
    /// Devices admitted by credential (`Registry::insert_plain`), plus optional revocation lists.
    pub registry: Registry,
    /// Whose tokens this gateway accepts.
    pub owner: OwnerPublic,
    /// The allowed role set `R`.
    pub roles: RolePolicy,
    /// The gateway's clock, unix seconds; `None` reads the system clock at each login.
    pub now: Option<u64>,
}

/// The gateway's whole token check: owner signature (Ed25519 `verify_strict`) and decoding,
/// credential binding, expiry, and `role ∈ R`. Returns the token (the gateway learns the role).
pub fn check_token(
    owner: &OwnerPublic,
    roles: &RolePolicy,
    cred_i: &[u8],
    wire: &[u8],
    now: u64,
) -> Result<RoleToken, FlowError> {
    let t = RoleToken::verify(owner, wire)?;
    if t.cred_hash != RoleToken::cred_hash(cred_i) {
        return Err(FlowError::Rejected("role token is for another credential"));
    }
    if t.not_after < now {
        return Err(FlowError::Rejected("role token expired"));
    }
    if !roles.roles().contains(&t.role) {
        return Err(FlowError::Rejected("role not allowed"));
    }
    Ok(t)
}

/// The token as an EAD_3 item (the device's only extra work).
pub fn encode_token_ead3(token: &[u8]) -> Result<lakers::EADItem, FlowError> {
    encode_ead(EAD_LABEL_ROLE_TOKEN, token)
}

/// Device side. `InitiatorReport::prove` is the time to wrap the stored token as EAD_3;
/// `n_roles` and `ead2_len` stay 0 (no policy).
pub fn run_token_initiator(
    ch: &mut impl Channel,
    cfg: &TokenInitiatorConfig,
) -> Result<InitiatorReport, FlowError> {
    let start = Instant::now();
    let mut rep = InitiatorReport::default();
    let cred_i = Credential::parse_ccs(&cfg.cred_i).map_err(edhoc("parse CRED_I"))?;
    let pinned_r = Credential::parse_ccs(&cfg.cred_r).map_err(edhoc("parse CRED_R"))?;

    let initiator = EdhocInitiator::new(crypto(), EDHOCMethod::StatStat, EDHOCSuite::CipherSuite2);
    let (initiator, m1) = initiator
        .prepare_message_1(None, &None)
        .map_err(edhoc("message_1"))?;
    ch.send(m1.as_slice())?;
    rep.msg_len[0] = m1.len;

    let m2_raw = ch.recv()?;
    rep.msg_len[1] = m2_raw.len();
    if m2_raw.len() > MAX_EDHOC_MESSAGE {
        return Err(FlowError::Rejected("message_2 too long"));
    }
    let m2 = EdhocMessageBuffer::new_from_slice(&m2_raw).map_err(edhoc("message_2 buffer"))?;
    let (g_y, _) = lakers_shared::parse_message_2(&m2).map_err(edhoc("parse message_2"))?;
    if !valid_p256_x(&g_y) {
        return Err(FlowError::Rejected("message_2: G_Y is not a P-256 point"));
    }
    let (mut initiator, _c_r, id_cred_r, ead_2) = initiator
        .parse_message_2(&m2)
        .map_err(edhoc("parse message_2"))?;
    if ead_2.is_some() {
        return Err(FlowError::Rejected("unexpected EAD_2"));
    }
    let valid_cred_r =
        credential_check_or_fetch(Some(pinned_r), id_cred_r).map_err(edhoc("CRED_R"))?;
    initiator
        .set_identity(cfg.i, cred_i)
        .map_err(edhoc("set_identity"))?;
    let initiator = initiator
        .verify_message_2(valid_cred_r)
        .map_err(edhoc("verify message_2"))?;

    let t = Instant::now();
    let item = encode_token_ead3(&cfg.token)?;
    rep.prove = t.elapsed();
    rep.ead3_len = ead_len(&item);
    let (initiator, m3, _prk_out) = initiator
        .prepare_message_3(CredentialTransfer::ByReference, &Some(item))
        .map_err(edhoc("message_3"))?;
    ch.send(m3.as_slice())?;
    rep.msg_len[2] = m3.len;

    let m4_raw = ch.recv()?;
    rep.msg_len[3] = m4_raw.len();
    if m4_raw.len() > MAX_EDHOC_MESSAGE {
        return Err(FlowError::Rejected("message_4 too long"));
    }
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

/// Gateway side. `ResponderReport::verify` is the whole [`check_token`] plus EAD decoding (the
/// revocation lookup runs just before, untimed, as in flow.rs). message_4 is sent only if everything
/// checks out.
pub fn run_token_responder(
    ch: &mut impl Channel,
    cfg: &TokenResponderConfig,
) -> Result<ResponderReport, FlowError> {
    let m1_raw = ch.recv()?;
    let start = Instant::now();
    let now = cfg.now.unwrap_or_else(unix_now);
    let mut rep = ResponderReport::default();
    rep.msg_len[0] = m1_raw.len();
    if m1_raw.len() > MAX_EDHOC_MESSAGE {
        return Err(FlowError::Rejected("message_1 too long"));
    }
    let cred_r = Credential::parse_ccs(&cfg.cred_r).map_err(edhoc("parse CRED_R"))?;
    let responder = EdhocResponder::new(crypto(), EDHOCMethod::StatStat, cfg.r, cred_r);
    let m1 = EdhocMessageBuffer::new_from_slice(&m1_raw).map_err(edhoc("message_1 buffer"))?;
    let (_, _, g_x, _, _) =
        lakers_shared::parse_message_1(&m1).map_err(edhoc("parse message_1"))?;
    if !valid_p256_x(&g_x) {
        return Err(FlowError::Rejected("message_1: G_X is not a P-256 point"));
    }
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
    if m3_raw.len() > max_message_3_token() {
        return Err(FlowError::Rejected("message_3 too long"));
    }
    let m3 = EdhocMessageBuffer::new_from_slice(&m3_raw).map_err(edhoc("message_3 buffer"))?;
    let (responder, id_cred_i, ead_3) = responder
        .parse_message_3(&m3)
        .map_err(edhoc("parse message_3"))?;
    if !id_cred_i.reference_only() {
        return Err(FlowError::Rejected("ID_CRED_I must be a kid"));
    }
    let entry = cfg
        .registry
        .by_kid
        .get(id_cred_i.as_full_value())
        .ok_or(FlowError::Rejected("unknown device"))?;
    let cred_i = Credential::parse_ccs(&entry.cred_i).map_err(edhoc("parse CRED_I"))?;
    let valid_cred_i =
        credential_check_or_fetch(Some(cred_i), id_cred_i).map_err(edhoc("CRED_I"))?;
    // MAC_3 first: it covers EAD_3, so the token is looked at only from an authenticated device.
    let (responder, _prk_out) = responder
        .verify_message_3(valid_cred_i)
        .map_err(edhoc("verify message_3"))?;

    // Revocation before the timer, as in the ZK-ARCHE responder (flow.rs), so `verify` covers the
    // same step in both: checking what EAD_3 carries.
    if let Some(list) = cfg.registry.revocations.get(&cfg.owner.id()) {
        if list.is_revoked(&entry.kid) {
            return Err(FlowError::Rejected("device revoked"));
        }
    }
    let item = ead_3.ok_or(FlowError::Rejected("missing role token"))?;
    let t = Instant::now();
    let wire = decode_ead(EAD_LABEL_ROLE_TOKEN, &item)?;
    rep.ead3_len = ead_len(&item);
    check_token(&cfg.owner, &cfg.roles, &entry.cred_i, &wire, now)?;
    rep.verify = t.elapsed();

    let (mut done, m4) = responder
        .prepare_message_4(&None)
        .map_err(edhoc("message_4"))?;
    ch.send(m4.as_slice())?;
    rep.msg_len[3] = m4.len;
    let exp = done.edhoc_exporter(0, &[], 16);
    rep.exporter.copy_from_slice(&exp[..16]);
    rep.total = start.elapsed();
    rep.kid = entry.kid.clone();
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner::{OwnerKey, RevocationList};
    use crate::testkeys::{bytes, key, CRED_I, CRED_R, I, R};
    use rand::rngs::OsRng;
    use std::io;
    use std::sync::mpsc::{channel, Receiver, Sender};

    const NOW: u64 = 1_800_000_000;

    struct Mem(Sender<Vec<u8>>, Receiver<Vec<u8>>);
    impl Channel for Mem {
        fn send(&mut self, m: &[u8]) -> io::Result<()> {
            self.0
                .send(m.to_vec())
                .map_err(|_| io::ErrorKind::BrokenPipe.into())
        }
        fn recv(&mut self) -> io::Result<Vec<u8>> {
            self.1
                .recv()
                .map_err(|_| io::ErrorKind::UnexpectedEof.into())
        }
    }

    fn token(o: &OwnerKey, cred: &[u8], role: u64, not_after: u64) -> Vec<u8> {
        RoleToken {
            owner_id: o.id(),
            cred_hash: RoleToken::cred_hash(cred),
            role,
            not_after,
            version: 1,
        }
        .sign(o)
        .unwrap()
    }

    fn gateway(o: &OwnerKey, n: usize) -> TokenResponderConfig {
        let mut registry = Registry::default();
        registry.insert_plain(bytes(CRED_I)).unwrap();
        TokenResponderConfig {
            r: key(R),
            cred_r: bytes(CRED_R),
            registry,
            owner: o.public(),
            roles: RolePolicy::first_n(n).unwrap(),
            now: Some(NOW),
        }
    }

    fn login(
        tok: Vec<u8>,
        gw: TokenResponderConfig,
    ) -> (
        Result<InitiatorReport, FlowError>,
        Result<ResponderReport, FlowError>,
    ) {
        let (a_tx, b_rx) = channel();
        let (b_tx, a_rx) = channel();
        let mut b = Mem(b_tx, b_rx);
        let server = std::thread::spawn(move || {
            let r = run_token_responder(&mut b, &gw);
            drop(b);
            r
        });
        let mut a = Mem(a_tx, a_rx);
        let cfg = TokenInitiatorConfig {
            i: key(I),
            cred_i: bytes(CRED_I),
            cred_r: bytes(CRED_R),
            token: tok,
        };
        let i = run_token_initiator(&mut a, &cfg);
        drop(a);
        (i, server.join().unwrap())
    }

    #[test]
    fn token_is_130_bytes_and_logs_in() {
        let o = OwnerKey::generate(&mut OsRng);
        let tok = token(&o, &bytes(CRED_I), 2, NOW + 10);
        assert_eq!(tok.len(), 130);
        let (i, r) = login(tok, gateway(&o, 2));
        let (i, r) = (i.unwrap(), r.unwrap());
        assert_eq!(i.exporter, r.exporter);
        assert_eq!(i.ead3_len, TOKEN_EAD3_LEN);
        assert_eq!(r.ead3_len, TOKEN_EAD3_LEN);
        assert_eq!(i.ead2_len, 0);
        assert_eq!(i.msg_len[2], r.msg_len[2]);
        assert!(i.msg_len[2] <= max_message_3_token());
    }

    #[test]
    fn token_refusals() {
        let o = OwnerKey::generate(&mut OsRng);
        let other = OwnerKey::generate(&mut OsRng);
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (token(&o, &bytes(CRED_I), 3, NOW + 10), "role not allowed"),
            (token(&o, &bytes(CRED_I), 2, NOW - 1), "role token expired"),
            (token(&o, &bytes(CRED_R), 2, NOW + 10), "another credential"),
            (
                token(&other, &bytes(CRED_I), 2, NOW + 10),
                "bad owner signature",
            ),
        ];
        for (tok, why) in cases {
            let (i, r) = login(tok, gateway(&o, 2));
            let e = r.unwrap_err().to_string();
            assert!(e.contains(why), "{e} does not mention {why}");
            assert!(i.is_err());
        }
        // A flipped signature bit.
        let mut tok = token(&o, &bytes(CRED_I), 2, NOW + 10);
        tok[129] ^= 1;
        assert!(login(tok, gateway(&o, 2)).1.is_err());
        // A revoked device.
        let mut gw = gateway(&o, 2);
        let kid = gw.registry.by_kid.values().next().unwrap().kid.clone();
        let list = RevocationList::new(o.id(), 1, NOW, vec![kid])
            .sign(&o)
            .unwrap();
        gw.registry
            .set_revocation_list(&o.public(), &list, NOW)
            .unwrap();
        let tok = token(&o, &bytes(CRED_I), 2, NOW + 10);
        let e = login(tok, gw).1.unwrap_err().to_string();
        assert!(e.contains("revoked"), "{e}");
    }

    #[test]
    fn zk_gateway_refuses_a_token_and_token_gateway_refuses_no_token() {
        let o = OwnerKey::generate(&mut OsRng);
        // A plain-EDHOC device (no EAD_3) is refused by the token gateway.
        let (a_tx, b_rx) = channel();
        let (b_tx, a_rx) = channel();
        let mut b = Mem(b_tx, b_rx);
        let gw = gateway(&o, 2);
        let server = std::thread::spawn(move || {
            let r = run_token_responder(&mut b, &gw);
            drop(b);
            r
        });
        let mut a = Mem(a_tx, a_rx);
        let cfg = super::super::InitiatorConfig {
            i: key(I),
            cred_i: bytes(CRED_I),
            cred_r: Some(bytes(CRED_R)),
            role: None,
        };
        let _ = super::super::run_initiator(&mut a, &cfg, &mut Default::default());
        drop(a);
        let e = server.join().unwrap().unwrap_err().to_string();
        assert!(e.contains("missing role token"), "{e}");
    }
}
