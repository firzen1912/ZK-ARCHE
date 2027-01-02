//! EDHOC (RFC 9528, method 3, suite 2) with the owner-signed policy in EAD_2 and the role proof
//! in EAD_3 (design §4.4).
//!
//! Message order is plain EDHOC: m1, m2 (with EAD_2), m3 (with EAD_3), m4. The responder sends
//! message_4 only after MAC_3, the device's record, revocation and the role proof all check out,
//! so message_4 doubles as "admitted". The same code runs without policy and proof
//! (`role: None` / `policy: None`) as the plain-EDHOC baseline.

use crate::owner::{self, DeviceRecord, OwnerError, OwnerId, OwnerPublic, Policy, RevocationList};
use crate::pq;
use crate::role_proof::{self, ProofContext, ProofError, RolePolicy, RoleSecret};
use curve25519_dalek::ristretto::RistrettoPoint;
use lakers::{
    credential_check_or_fetch, Credential, CredentialTransfer, EADItem, EDHOCMethod, EDHOCSuite,
    EdhocInitiator, EdhocMessageBuffer, EdhocResponder,
};
use rand::rngs::OsRng;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Non-private baseline (owner-signed role token in EAD_3), for comparison only: src/token.rs.
#[path = "token.rs"]
pub mod token;

/// EAD label for the owner-signed policy in EAD_2. PLACEHOLDER, not registered with IANA.
/// Critical: a device that doesn't understand it must abort.
pub const EAD_LABEL_POLICY: u16 = 22;
/// EAD label for the role proof in EAD_3. PLACEHOLDER for experiments only: not registered with
/// IANA. lakers 0.8 encodes only labels 0..=23. Sent as critical: a gateway that doesn't
/// understand it must abort rather than admit the device without checking the role.
pub const EAD_LABEL_ROLE_PROOF: u16 = 23;
/// EAD_4 label of the responder's own role proof in a device-to-device (peer) login
/// ([`run_peer_initiator`] / [`run_peer_responder`]); not used by device-to-gateway logins.
pub const EAD_LABEL_PEER_PROOF: u16 = 24;
/// Largest transport frame accepted (bytes).
pub const MAX_FRAME: usize = 4096;
/// Largest allowed-role set usable inside EDHOC: the largest policy an owner signs. With 16
/// roles message_2 is about 310 bytes and message_3 about 1049, inside the patched lakers'
/// 2048-byte buffers. The proof itself allows up to `role_proof::MAX_ROLES`.
pub const MAX_EDHOC_ROLES: usize = owner::MAX_POLICY_ROLES;
/// Largest message lakers will hold (patched buffers). Checked before handing a message over.
pub const MAX_EDHOC_MESSAGE: usize = lakers_shared::MAX_MESSAGE_SIZE_LEN;
/// Default for [`RoleClaim::k_min`] (builder's call): a device refuses policies with fewer
/// roles, so a gateway can't learn a role exactly from a one-role policy.
pub const DEFAULT_K_MIN: usize = 2;
/// How far in the future a revocation list's issued-at may lie (gateway clock skew).
pub const MAX_CLOCK_SKEW: u64 = 300;
/// message_3 without EAD_3 is about 19 bytes with a kid; this is a generous ceiling for the
/// non-proof part, used to reject oversized messages before parsing them.
const M3_BASE_CEILING: usize = 64;

/// Largest message_3 the gateway will parse for a policy of `n_roles` roles (0: no proof).
pub fn max_message_3(n_roles: usize) -> usize {
    M3_BASE_CEILING + if n_roles == 0 { 0 } else { 4 + 64 * n_roles }
}

#[derive(Debug)]
pub enum FlowError {
    Io(io::Error),
    Edhoc(String),
    Proof(ProofError),
    Owner(OwnerError),
    /// Protocol or policy violation, e.g. a missing or unexpected EAD item, or an unknown device.
    Rejected(&'static str),
}

impl std::fmt::Display for FlowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FlowError::Io(e) => write!(f, "io: {e}"),
            FlowError::Edhoc(e) => write!(f, "edhoc: {e}"),
            FlowError::Proof(e) => write!(f, "role proof: {e}"),
            FlowError::Owner(e) => write!(f, "owner object: {e}"),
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
impl From<OwnerError> for FlowError {
    fn from(e: OwnerError) -> Self {
        FlowError::Owner(e)
    }
}

fn edhoc<E: std::fmt::Debug>(what: &'static str) -> impl FnOnce(E) -> FlowError {
    move |e| FlowError::Edhoc(format!("{what}: {e:?}"))
}

/// Unix seconds from the system clock.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// lakers-crypto-rustcrypto 0.8 panics ("Public key is not a good point") when a peer's ephemeral
/// x-coordinate is not on P-256, which would let one bad message crash a gateway or device. Every
/// received G_X / G_Y is therefore checked here, before lakers performs any key agreement with it.
fn valid_p256_x(x: &[u8; 32]) -> bool {
    let mut sec1 = [0u8; 33];
    sec1[0] = 0x02;
    sec1[1..].copy_from_slice(x);
    p256::PublicKey::from_sec1_bytes(&sec1).is_ok()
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

/// Wraps bytes as a critical EAD item: label, then the value as a CBOR byte string (RFC 9528
/// 3.8: ead_value is a bstr; lakers copies the value verbatim, so the header is added here).
fn encode_ead(label: u16, data: &[u8]) -> Result<EADItem, FlowError> {
    let mut value = Vec::with_capacity(data.len() + 3);
    match data.len() {
        0..=23 => value.push(0x40 | data.len() as u8),
        24..=255 => value.extend_from_slice(&[0x58, data.len() as u8]),
        256..=65535 => {
            value.push(0x59);
            value.extend_from_slice(&(data.len() as u16).to_be_bytes());
        }
        _ => return Err(FlowError::Rejected("EAD value too large")),
    }
    value.extend_from_slice(data);
    let buf = EdhocMessageBuffer::new_from_slice(&value).map_err(edhoc("EAD buffer"))?;
    Ok(EADItem {
        label,
        is_critical: true,
        value: Some(buf),
    })
}

/// Inverse of [`encode_ead`]; insists on the label, criticality and a minimal bstr header.
fn decode_ead(label: u16, item: &EADItem) -> Result<Vec<u8>, FlowError> {
    if item.label != label || !item.is_critical {
        return Err(FlowError::Rejected("unexpected EAD item"));
    }
    let v = item
        .value
        .as_ref()
        .ok_or(FlowError::Rejected("empty EAD item"))?
        .as_slice();
    let (len, hdr) = match v.first() {
        Some(b @ 0x40..=0x57) => ((*b & 0x1f) as usize, 1),
        Some(0x58) if v.len() >= 2 && v[1] >= 24 => (v[1] as usize, 2),
        Some(0x59) if v.len() >= 3 => {
            let l = u16::from_be_bytes([v[1], v[2]]) as usize;
            if l < 256 {
                return Err(FlowError::Rejected("non-minimal EAD length"));
            }
            (l, 3)
        }
        _ => return Err(FlowError::Rejected("EAD value is not a byte string")),
    };
    if v.len() != hdr + len {
        return Err(FlowError::Rejected("EAD length mismatch"));
    }
    Ok(v[hdr..].to_vec())
}

/// The role proof as EAD_3.
pub fn encode_ead3(proof: &[u8]) -> Result<EADItem, FlowError> {
    encode_ead(EAD_LABEL_ROLE_PROOF, proof)
}

pub fn decode_ead3(item: &EADItem) -> Result<Vec<u8>, FlowError> {
    decode_ead(EAD_LABEL_ROLE_PROOF, item)
}

/// The owner-signed policy as EAD_2.
pub fn encode_ead2(policy: &[u8]) -> Result<EADItem, FlowError> {
    encode_ead(EAD_LABEL_POLICY, policy)
}

pub fn decode_ead2(item: &EADItem) -> Result<Vec<u8>, FlowError> {
    decode_ead(EAD_LABEL_POLICY, item)
}

fn ead_len(item: &EADItem) -> usize {
    1 + item.value.as_ref().map_or(0, |v| v.len)
}

/// What a device keeps from enrollment to log in to a role-gated network.
#[derive(Clone, Debug)]
pub struct RoleClaim {
    pub secret: RoleSecret,
    pub commitment: RistrettoPoint,
    /// The owner's public key: policies must carry its signature.
    pub owner: OwnerPublic,
    /// Fewest roles a policy may have for this device to prove against it.
    pub k_min: usize,
}

/// Highest policy version the device has accepted per (owner, network). Kept in flash on a
/// real device; a policy with a lower version is refused, so a gateway can't replay an older
/// policy (or rotate through several) to narrow down a role.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VersionStore {
    seen: HashMap<(OwnerId, u64), u64>,
}

impl VersionStore {
    pub fn get(&self, owner: &OwnerId, network: u64) -> Option<u64> {
        self.seen.get(&(*owner, network)).copied()
    }

    /// Refuses `version` if a higher one was accepted for this network; else records it.
    pub fn check_and_update(
        &mut self,
        owner: &OwnerId,
        network: u64,
        version: u64,
    ) -> Result<(), FlowError> {
        let slot = self.seen.entry((*owner, network)).or_insert(version);
        if version < *slot {
            return Err(FlowError::Rejected("policy older than one already seen"));
        }
        *slot = version;
        Ok(())
    }

    /// Fixed-size rows: owner id (8), network id (8), version (8), all big-endian.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut rows: Vec<_> = self.seen.iter().collect();
        rows.sort();
        let mut out = Vec::with_capacity(24 * rows.len());
        for ((o, n), v) in rows {
            out.extend_from_slice(o);
            out.extend_from_slice(&n.to_be_bytes());
            out.extend_from_slice(&v.to_be_bytes());
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, FlowError> {
        if !b.len().is_multiple_of(24) {
            return Err(FlowError::Rejected("version store length"));
        }
        let mut seen = HashMap::new();
        for row in b.chunks_exact(24) {
            let o: OwnerId = row[..8].try_into().expect("8 bytes");
            let n = u64::from_be_bytes(row[8..16].try_into().expect("8 bytes"));
            let v = u64::from_be_bytes(row[16..].try_into().expect("8 bytes"));
            if seen.insert((o, n), v).is_some() {
                return Err(FlowError::Rejected("version store duplicate"));
            }
        }
        Ok(Self { seen })
    }
}

pub struct InitiatorConfig {
    /// Static P-256 private key and its CCS credential.
    pub i: [u8; 32],
    pub cred_i: Vec<u8>,
    /// `Some`: the gateway's credential, known in advance (CRED_R sent by reference).
    /// `None`: a gateway never met before, which must send CRED_R by value and is trusted only
    /// because the owner-signed policy names it (needs `role`).
    pub cred_r: Option<Vec<u8>>,
    /// `Some`: expect an owner-signed policy in EAD_2 and prove the role in EAD_3.
    /// `None`: plain EDHOC.
    pub role: Option<RoleClaim>,
}

/// One enrolled device as the gateway sees it.
#[derive(Clone, Debug)]
struct Enrolled {
    cred_i: Vec<u8>,
    /// Raw kid bytes from CRED_I, as listed in revocation lists.
    kid: Vec<u8>,
    /// `None` for a baseline-only device added with [`Registry::insert_plain`].
    record: Option<DeviceRecord>,
}

/// Enrolled devices, keyed by ID_CRED_I as sent by reference (kid), plus the newest revocation
/// list per owner. Owner signatures are checked when entries are added (at sync), not per login.
#[derive(Clone, Debug, Default)]
pub struct Registry {
    by_kid: HashMap<Vec<u8>, Enrolled>,
    revocations: HashMap<OwnerId, RevocationList>,
}

fn kid_of(cred_i: &[u8]) -> Result<(Vec<u8>, Vec<u8>), FlowError> {
    let cred = Credential::parse_ccs(cred_i).map_err(edhoc("parse CRED_I"))?;
    let id = cred.by_kid().map_err(edhoc("CRED_I kid"))?;
    let raw = cred
        .kid
        .as_ref()
        .ok_or(FlowError::Rejected("CRED_I has no kid"))?
        .as_slice()
        .to_vec();
    Ok((id.as_full_value().to_vec(), raw))
}

impl Registry {
    /// Baseline only: a device admitted by its credential alone (plain EDHOC, no role, no owner).
    pub fn insert_plain(&mut self, cred_i: Vec<u8>) -> Result<(), FlowError> {
        let (key, kid) = kid_of(&cred_i)?;
        if self.by_kid.contains_key(&key) {
            return Err(FlowError::Rejected("duplicate kid"));
        }
        self.by_kid.insert(
            key,
            Enrolled {
                cred_i,
                kid,
                record: None,
            },
        );
        Ok(())
    }

    /// Adds an owner-signed device record after checking the signature and that it is unexpired
    /// at `now`. A record for a kid already enrolled replaces it only with a higher version.
    pub fn insert_signed(
        &mut self,
        owner: &OwnerPublic,
        record: &[u8],
        now: u64,
    ) -> Result<(), FlowError> {
        let rec = DeviceRecord::verify(owner, record)?;
        if rec.not_after < now {
            return Err(FlowError::Rejected("device record expired"));
        }
        let (key, kid) = kid_of(&rec.cred_i)?;
        if let Some(old) = self.by_kid.get(&key) {
            match &old.record {
                Some(o) if o.owner_id == rec.owner_id && o.version < rec.version => {}
                _ => return Err(FlowError::Rejected("duplicate kid or stale record")),
            }
        }
        self.by_kid.insert(
            key,
            Enrolled {
                cred_i: rec.cred_i.clone(),
                kid,
                record: Some(rec),
            },
        );
        Ok(())
    }

    /// Installs an owner-signed revocation list after checking the signature, that its sequence
    /// number is higher than the list held, and that it isn't issued in the future.
    pub fn set_revocation_list(
        &mut self,
        owner: &OwnerPublic,
        list: &[u8],
        now: u64,
    ) -> Result<(), FlowError> {
        let list = RevocationList::verify(owner, list)?;
        if list.issued_at > now.saturating_add(MAX_CLOCK_SKEW) {
            return Err(FlowError::Rejected("revocation list issued in the future"));
        }
        if let Some(old) = self.revocations.get(&list.owner_id) {
            if list.sequence <= old.sequence {
                return Err(FlowError::Rejected("revocation list not newer"));
            }
        }
        self.revocations.insert(list.owner_id, list);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.by_kid.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_kid.is_empty()
    }
}

/// The owner-signed policy a gateway sends, checked once when the gateway loads it.
#[derive(Clone, Debug)]
pub struct GatewayPolicy {
    wire: Vec<u8>,
    policy: Policy,
}

impl GatewayPolicy {
    /// Checks the owner's signature, that the policy names `cred_r` (this gateway), and that
    /// it is unexpired at `now`.
    pub fn new(
        owner: &OwnerPublic,
        wire: Vec<u8>,
        cred_r: &[u8],
        now: u64,
    ) -> Result<Self, FlowError> {
        let policy = Policy::verify(owner, &wire)?;
        if policy.gateway != owner::gateway_id(cred_r) {
            return Err(FlowError::Rejected("policy names another gateway"));
        }
        if policy.not_after < now {
            return Err(FlowError::Rejected("policy expired"));
        }
        Ok(Self { wire, policy })
    }

    /// Skips every check: sends `wire` as EAD_2 whatever it holds, and verifies proofs against
    /// `policy`. Only for tests that play a malicious gateway.
    #[doc(hidden)]
    pub fn unchecked(wire: Vec<u8>, policy: Policy) -> Self {
        Self { wire, policy }
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn wire(&self) -> &[u8] {
        &self.wire
    }
}

pub struct ResponderConfig {
    pub r: [u8; 32],
    pub cred_r: Vec<u8>,
    pub registry: Registry,
    /// `Some`: send this policy in EAD_2 and admit only devices proving a role in it.
    /// `None`: plain EDHOC.
    pub policy: Option<GatewayPolicy>,
    /// Send CRED_R by value in message_2 (for devices that have never met this gateway).
    pub cred_r_by_value: bool,
    /// The gateway's clock, unix seconds; `None` reads the system clock at each login.
    pub now: Option<u64>,
    /// `Some(s)`: require, for signed devices, a revocation list from their owner issued at
    /// most `s` seconds ago. `None`: apply a list if one is installed, whatever its age.
    pub max_revocation_age: Option<u64>,
}

impl ResponderConfig {
    /// A gateway with the RFC 9529 test credentials and no owner checks (the baseline).
    pub fn plain(r: [u8; 32], cred_r: Vec<u8>, registry: Registry) -> Self {
        Self {
            r,
            cred_r,
            registry,
            policy: None,
            cred_r_by_value: false,
            now: None,
            max_revocation_age: None,
        }
    }
}

/// Sizes are of the EDHOC messages themselves, without transport framing.
#[derive(Clone, Debug, Default)]
pub struct InitiatorReport {
    pub msg_len: [usize; 4],
    /// Encoded EAD_2 item (label + bstr header + signed policy); 0 without a policy.
    pub ead2_len: usize,
    /// Encoded EAD_3 item (label + bstr header + proof); 0 without a proof.
    pub ead3_len: usize,
    /// Roles in the policy received; 0 without a policy.
    pub n_roles: usize,
    /// Owner-signature check and decoding of the policy.
    pub policy_check: Duration,
    pub prove: Duration,
    pub total: Duration,
    pub exporter: [u8; 16],
    /// Peer logins only: size of EAD_4 (the responder's role proof) and its verification time.
    pub ead4_len: usize,
    pub peer_verify: Duration,
}

#[derive(Clone, Debug, Default)]
pub struct ResponderReport {
    pub msg_len: [usize; 4],
    pub ead2_len: usize,
    pub ead3_len: usize,
    pub verify: Duration,
    pub total: Duration,
    pub exporter: [u8; 16],
    /// Raw kid of the enrolled record this login matched (logging only; set after the clock stops).
    pub kid: Vec<u8>,
    /// Peer logins only: size of EAD_4 (this responder's own role proof) and the time to make it.
    pub ead4_len: usize,
    pub prove4: Duration,
}

/// Device-to-device (peer) login, responder side: makes the responder's own role proof for EAD_4 from
/// (session id, the responder's CRED_R, the policy's roles). [`honest_peer_prover`] is the real one;
/// tests and negative experiments can pass a different one.
pub type PeerProver<'a> = &'a dyn Fn(&[u8; 32], &[u8], &RolePolicy) -> Result<Vec<u8>, FlowError>;

/// The responder proves its own enrolled role (claim) is in the policy, bound to this session and its
/// CRED_R (so the initiator's proof, bound to CRED_I, can't be reflected back).
pub fn honest_peer_prover(
    claim: &RoleClaim,
) -> impl Fn(&[u8; 32], &[u8], &RolePolicy) -> Result<Vec<u8>, FlowError> + '_ {
    move |sid, cred_r, roles| {
        let ctx = ProofContext {
            session_id: sid,
            device_cred: cred_r,
        };
        Ok(role_proof::prove(
            &mut OsRng,
            roles,
            &claim.secret,
            &claim.commitment,
            &ctx,
        )?)
    }
}

/// Device-to-device (peer) login, initiator side: the responder's owner-signed record (enrolled with
/// its CRED_R as the credential) and the owner it must belong to.
pub struct PeerCheck {
    pub record: DeviceRecord,
}

impl PeerCheck {
    /// Checks the owner's signature on the responder's record.
    pub fn new(owner: &OwnerPublic, record_wire: &[u8]) -> Result<Self, FlowError> {
        Ok(PeerCheck {
            record: DeviceRecord::verify(owner, record_wire)?,
        })
    }
}

/// Mutual (device-to-device) login, initiator side: [`run_initiator`] plus the responder's role proof
/// in EAD_4, verified against `peer`'s record commitment and the same owner-signed policy the responder
/// sent in EAD_2 (which also names the responder's CRED_R). Both devices thus prove role membership
/// under one owner policy in ONE EDHOC session. Fails if EAD_4 is missing or does not verify.
pub fn run_peer_initiator(
    ch: &mut impl Channel,
    cfg: &InitiatorConfig,
    versions: &mut VersionStore,
    peer: &PeerCheck,
) -> Result<InitiatorReport, FlowError> {
    if cfg.role.is_none() {
        return Err(FlowError::Rejected("peer login needs a role"));
    }
    initiator_inner_peer(ch, cfg, versions, None, Some(peer)).map(|(rep, _)| rep)
}

/// Mutual (device-to-device) login, responder side: [`run_responder`] (verifies the initiator's
/// record and role proof) plus this responder's own role proof in EAD_4 from `prover`.
pub fn run_peer_responder(
    ch: &mut impl Channel,
    cfg: &ResponderConfig,
    prover: PeerProver,
) -> Result<ResponderReport, FlowError> {
    if cfg.policy.is_none() {
        return Err(FlowError::Rejected("peer login needs a policy"));
    }
    responder_inner_peer(ch, cfg, None, Some(prover)).map(|(rep, _)| rep)
}

fn crypto() -> lakers_crypto_rustcrypto::Crypto<OsRng> {
    lakers_crypto_rustcrypto::Crypto::new(OsRng)
}

pub fn run_initiator(
    ch: &mut impl Channel,
    cfg: &InitiatorConfig,
    versions: &mut VersionStore,
) -> Result<InitiatorReport, FlowError> {
    run_initiator_session(ch, cfg, versions).map(|(rep, _)| rep)
}

/// [`run_initiator`], also returning the device's [`DeviceSession`] for on-demand re-proofs
/// (design §4.4b). The session is derived after the report's clock stops, so login timings are
/// the same as without it.
pub fn run_initiator_session(
    ch: &mut impl Channel,
    cfg: &InitiatorConfig,
    versions: &mut VersionStore,
) -> Result<(InitiatorReport, DeviceSession), FlowError> {
    initiator_inner(ch, cfg, versions, None)
}

pub(crate) fn initiator_inner(
    ch: &mut impl Channel,
    cfg: &InitiatorConfig,
    versions: &mut VersionStore,
    pq: Option<&mut pq::Exchange>,
) -> Result<(InitiatorReport, DeviceSession), FlowError> {
    initiator_inner_peer(ch, cfg, versions, pq, None)
}

fn initiator_inner_peer(
    ch: &mut impl Channel,
    cfg: &InitiatorConfig,
    versions: &mut VersionStore,
    mut pq: Option<&mut pq::Exchange>,
    peer: Option<&PeerCheck>,
) -> Result<(InitiatorReport, DeviceSession), FlowError> {
    let start = Instant::now();
    let mut rep = InitiatorReport::default();
    let cred_i = Credential::parse_ccs(&cfg.cred_i).map_err(edhoc("parse CRED_I"))?;
    let pinned_r = match &cfg.cred_r {
        Some(c) => Some(Credential::parse_ccs(c).map_err(edhoc("parse CRED_R"))?),
        None if cfg.role.is_none() => {
            return Err(FlowError::Rejected(
                "no CRED_R and no owner to vouch for one",
            ))
        }
        None => None,
    };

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

    // The policy's signature is checked before trusting a CRED_R that came by value: the
    // owner vouches for the gateway. MAC_2 then proves the peer holds that CRED_R's key.
    let policy = match (&cfg.role, &ead_2) {
        (None, None) => None,
        (None, Some(_)) => return Err(FlowError::Rejected("unexpected EAD_2")),
        (Some(_), None) => return Err(FlowError::Rejected("missing policy in EAD_2")),
        (Some(claim), Some(item)) => {
            let t = Instant::now();
            rep.ead2_len = ead_len(item);
            let mut wire = if pq.is_some() {
                decode_ead(pq::OFFER_LABEL, item)?
            } else {
                decode_ead2(item)?
            };
            if let Some(x) = &mut pq {
                x.split_offer(&mut wire)?;
            }
            let p = Policy::verify(&claim.owner, &wire)?;
            rep.policy_check = t.elapsed();
            Some(p)
        }
    };
    let valid_cred_r = credential_check_or_fetch(pinned_r, id_cred_r).map_err(edhoc("CRED_R"))?;
    let cred_r_bytes = valid_cred_r.bytes.as_slice().to_vec();
    // Mutual login: a responder presenting the initiator's own credential could send back the
    // initiator's EAD_3 proof as its EAD_4 proof (both bound to the same credential), so refuse it.
    // Found with the ProVerif model formal/zkarche_mutual.pv (fixed: zkarche_mutual_fix_noself.pv).
    if peer.is_some() && cred_r_bytes == cfg.cred_i {
        return Err(FlowError::Rejected("peer presents our own credential"));
    }
    if let Some(p) = &policy {
        if p.gateway != owner::gateway_id(valid_cred_r.bytes.as_slice()) {
            return Err(FlowError::Rejected("policy names another gateway"));
        }
    }
    initiator
        .set_identity(cfg.i, cred_i)
        .map_err(edhoc("set_identity"))?;
    let initiator = initiator
        .verify_message_2(valid_cred_r)
        .map_err(edhoc("verify message_2"))?;

    let ead_3 = match (&cfg.role, &policy) {
        (Some(claim), Some(p)) => {
            // No dates: a device has no trustworthy clock. Versions instead; recorded as soon
            // as the policy is accepted, so a gateway that aborts after seeing the proof can't
            // then fall back to an older policy.
            if p.roles.len() < claim.k_min {
                return Err(FlowError::Rejected("policy has fewer than k_min roles"));
            }
            versions.check_and_update(&p.owner_id, p.network_id, p.version)?;
            rep.n_roles = p.roles.len();
            let t = Instant::now();
            let sid = role_proof::session_id(m1.as_slice(), &m2_raw);
            let sid = if let Some(x) = &mut pq {
                x.encapsulate()?;
                x.proof_sid(sid)
            } else {
                sid
            };
            let ctx = ProofContext {
                session_id: &sid,
                device_cred: &cfg.cred_i,
            };
            // Refuses (nothing sent) if the role isn't in the set.
            let item = if let Some(x) = &pq {
                let proof = pq::prove(&p.roles, &claim.secret, &claim.commitment, &ctx)?;
                encode_ead(pq::RESPONSE_LABEL, &x.response(&proof))?
            } else {
                let proof = role_proof::prove(
                    &mut OsRng,
                    &p.roles,
                    &claim.secret,
                    &claim.commitment,
                    &ctx,
                )?;
                encode_ead3(&proof)?
            };
            rep.prove = t.elapsed();
            rep.ead3_len = ead_len(&item);
            Some(item)
        }
        _ => None,
    };
    let (initiator, m3, _prk_out) = initiator
        .prepare_message_3(CredentialTransfer::ByReference, &ead_3)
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
    match (peer, &ead_4, &policy) {
        (None, None, _) => {}
        (None, Some(_), _) => return Err(FlowError::Rejected("unexpected EAD_4")),
        (Some(_), None, _) => return Err(FlowError::Rejected("missing peer role proof")),
        (Some(_), Some(_), None) => return Err(FlowError::Rejected("peer login without policy")),
        (Some(pc), Some(item), Some(p)) => {
            // The responder's record must be for the CRED_R MAC_2 authenticated, of the policy's owner.
            let t = Instant::now();
            rep.ead4_len = ead_len(item);
            let proof = decode_ead(EAD_LABEL_PEER_PROOF, item)?;
            if pc.record.owner_id != p.owner_id {
                return Err(FlowError::Rejected("peer of another owner"));
            }
            if pc.record.cred_i != cred_r_bytes {
                return Err(FlowError::Rejected("peer record is for another credential"));
            }
            let sid = role_proof::session_id(m1.as_slice(), &m2_raw);
            let ctx = ProofContext {
                session_id: &sid,
                device_cred: &cred_r_bytes,
            };
            role_proof::verify(&p.roles, &pc.record.commitment, &ctx, &proof)?;
            rep.peer_verify = t.elapsed();
        }
    }
    if let Some(x) = pq {
        let mut exp = done.edhoc_exporter(pq::EXPORT_LABEL, pq::EXPORT_CONTEXT, 32);
        x.finish(&exp[..32]);
        wipe(&mut exp);
    } else {
        let exp = done.edhoc_exporter(0, &[], 16);
        rep.exporter.copy_from_slice(&exp[..16]);
    }
    rep.total = start.elapsed();
    let session = DeviceSession {
        keys: ReproofKeys::derive(|label, ctx, len| done.edhoc_exporter(label, ctx, len)),
        login_sid: role_proof::session_id(m1.as_slice(), &m2_raw),
        cred_i: cfg.cred_i.clone(),
        policy: policy.map(|p| p.roles),
        last_counter: 0,
    };
    Ok((rep, session))
}

pub fn run_responder(
    ch: &mut impl Channel,
    cfg: &ResponderConfig,
) -> Result<ResponderReport, FlowError> {
    run_responder_session(ch, cfg).map(|(rep, _)| rep)
}

/// [`run_responder`], also returning the gateway's [`GatewaySession`] for on-demand re-proofs
/// (design §4.4b). Derived after the report's clock stops.
pub fn run_responder_session(
    ch: &mut impl Channel,
    cfg: &ResponderConfig,
) -> Result<(ResponderReport, GatewaySession), FlowError> {
    responder_inner(ch, cfg, None)
}

pub(crate) fn responder_inner(
    ch: &mut impl Channel,
    cfg: &ResponderConfig,
    pq: Option<&mut pq::Exchange>,
) -> Result<(ResponderReport, GatewaySession), FlowError> {
    responder_inner_peer(ch, cfg, pq, None)
}

fn responder_inner_peer(
    ch: &mut impl Channel,
    cfg: &ResponderConfig,
    mut pq: Option<&mut pq::Exchange>,
    prover: Option<PeerProver>,
) -> Result<(ResponderReport, GatewaySession), FlowError> {
    let m1_raw = ch.recv()?;
    // Timed from the first message, like the initiator's clock starts before sending it.
    let start = Instant::now();
    let now = cfg.now.unwrap_or_else(unix_now);
    let mut rep = ResponderReport::default();
    rep.msg_len[0] = m1_raw.len();
    if m1_raw.len() > MAX_EDHOC_MESSAGE {
        return Err(FlowError::Rejected("message_1 too long"));
    }
    let ead_2 = match &cfg.policy {
        None => None,
        Some(gp) => {
            if gp.policy.not_after < now {
                return Err(FlowError::Rejected("policy expired"));
            }
            let item = if let Some(x) = &mut pq {
                encode_ead(pq::OFFER_LABEL, &x.offer(&gp.wire))?
            } else {
                encode_ead2(&gp.wire)?
            };
            rep.ead2_len = ead_len(&item);
            Some(item)
        }
    };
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
    let transfer = if cfg.cred_r_by_value {
        CredentialTransfer::ByValue
    } else {
        CredentialTransfer::ByReference
    };
    // The patched lakers refuses a message_2 too large for its buffers instead of mis-encoding
    // its length (see lakers-0.8.0-zk-ead3.patch).
    let (responder, m2) = responder
        .prepare_message_2(transfer, None, &ead_2)
        .map_err(edhoc("message_2"))?;
    ch.send(m2.as_slice())?;
    rep.msg_len[1] = m2.len;

    let m3_raw = ch.recv()?;
    rep.msg_len[2] = m3_raw.len();
    // Bounded before lakers sees it: lakers copies EAD_3 into fixed buffers.
    let n_roles = cfg.policy.as_ref().map_or(0, |p| p.policy.roles.len());
    let limit = if pq.is_some() {
        pq::max_m3(n_roles)
    } else {
        max_message_3(n_roles)
    };
    if m3_raw.len() > limit {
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
    // 1. MAC_3. It covers EAD_3, so nothing else is looked at before the device is authenticated.
    let (responder, _prk_out) = responder
        .verify_message_3(valid_cred_i)
        .map_err(edhoc("verify message_3"))?;

    // 2. The device's record is unexpired, and 3. its kid is not revoked.
    if let Some(rec) = &entry.record {
        if rec.not_after < now {
            return Err(FlowError::Rejected("device record expired"));
        }
        match (
            cfg.registry.revocations.get(&rec.owner_id),
            cfg.max_revocation_age,
        ) {
            (None, Some(_)) => return Err(FlowError::Rejected("no revocation list")),
            (Some(list), Some(age)) if now.saturating_sub(list.issued_at) > age => {
                return Err(FlowError::Rejected("revocation list too old"))
            }
            _ => {}
        }
        if let Some(list) = cfg.registry.revocations.get(&rec.owner_id) {
            if list.is_revoked(&entry.kid) {
                return Err(FlowError::Rejected("device revoked"));
            }
        }
    }

    // 4. The role proof, against the device's commitment and the policy this gateway sent.
    match (&cfg.policy, &ead_3) {
        (None, None) => {}
        (None, Some(_)) => return Err(FlowError::Rejected("unexpected EAD_3")),
        (Some(_), None) => return Err(FlowError::Rejected("missing role proof")),
        (Some(gp), Some(item)) => {
            let t = Instant::now();
            let mut proof = if pq.is_some() {
                decode_ead(pq::RESPONSE_LABEL, item)?
            } else {
                decode_ead3(item)?
            };
            rep.ead3_len = ead_len(item);
            let rec = entry
                .record
                .as_ref()
                .ok_or(FlowError::Rejected("device has no signed record"))?;
            if rec.owner_id != gp.policy.owner_id {
                return Err(FlowError::Rejected("device of another owner"));
            }
            let sid = role_proof::session_id(&m1_raw, m2.as_slice());
            let sid = if let Some(x) = &mut pq {
                x.decapsulate(&mut proof, n_roles)?;
                x.proof_sid(sid)
            } else {
                sid
            };
            let ctx = ProofContext {
                session_id: &sid,
                device_cred: &entry.cred_i,
            };
            if pq.is_some() {
                pq::verify(&gp.policy.roles, &rec.commitment, &ctx, &proof)?;
            } else {
                role_proof::verify(&gp.policy.roles, &rec.commitment, &ctx, &proof)?;
            }
            rep.verify = t.elapsed();
        }
    }

    let ead_4 = match (prover, &cfg.policy) {
        (Some(prove), Some(gp)) => {
            let t = Instant::now();
            let sid = role_proof::session_id(&m1_raw, m2.as_slice());
            let item = encode_ead(
                EAD_LABEL_PEER_PROOF,
                &prove(&sid, &cfg.cred_r, &gp.policy.roles)?,
            )?;
            rep.prove4 = t.elapsed();
            rep.ead4_len = ead_len(&item);
            Some(item)
        }
        _ => None,
    };
    let (mut done, m4) = responder
        .prepare_message_4(&ead_4)
        .map_err(edhoc("message_4"))?;
    ch.send(m4.as_slice())?;
    rep.msg_len[3] = m4.len;
    if let Some(x) = pq {
        let mut exp = done.edhoc_exporter(pq::EXPORT_LABEL, pq::EXPORT_CONTEXT, 32);
        x.finish(&exp[..32]);
        wipe(&mut exp);
    } else {
        let exp = done.edhoc_exporter(0, &[], 16);
        rep.exporter.copy_from_slice(&exp[..16]);
    }
    rep.total = start.elapsed();
    rep.kid = entry.kid.clone();
    let role = match (&cfg.policy, &entry.record) {
        (Some(gp), Some(rec)) => Some(GatewayRole {
            policy: gp.policy.roles.clone(),
            commitment: rec.commitment,
        }),
        _ => None,
    };
    let session = GatewaySession {
        keys: ReproofKeys::derive(|label, ctx, len| done.edhoc_exporter(label, ctx, len)),
        login_sid: role_proof::session_id(&m1_raw, m2.as_slice()),
        cred_i: entry.cred_i.clone(),
        role,
        counter: 0,
        pending: None,
    };
    Ok((rep, session))
}

// ---- On-demand re-proof (design §4.4b) ----
//
// After message_4 both sides derive, from the EDHOC exporter, a 32-byte MAC key and a 32-byte
// binder. At any later time the gateway sends REPROVE_REQ and the device answers with a fresh
// role proof for the policy it accepted at login, bound to this session, the counter and the
// gateway's nonce. No new handshake.
//
//   REPROVE_REQ  = 0x01 || counter (u64 BE) || nonce_g (32)            || tag (32)   73 bytes
//   REPROVE_RESP = 0x02 || counter (u64 BE) || proof (64 n)            || tag (32)   41 + 64 n
//   tag(REQ)  = HMAC-SHA256(k, REQ without tag)
//   tag(RESP) = HMAC-SHA256(k, RESP without tag || nonce_g)
//   sid'      = SHA-256(len-prefixed: DST_REPROOF_SID, login sid, binder, counter, nonce_g)

/// EDHOC exporter label for the re-proof keys. PLACEHOLDER, not registered with IANA (RFC 9528
/// §10.1; lakers encodes exporter labels as a one-byte CBOR uint, so 0..=23). Label 0 is used
/// only for the 16-byte test exporter in the reports.
pub const EXPORTER_LABEL_REPROOF: u8 = 21;
/// Exporter context for the re-proof keys (domain separation within the label).
const EXPORTER_CONTEXT_REPROOF: &[u8] = b"ZK-ARCHE re-proof v1";
const DST_REPROOF_SID: &[u8] = b"ZK-ARCHE re-proof sid v1";
const REPROVE_REQ: u8 = 0x01;
const REPROVE_RESP: u8 = 0x02;
const TAG_LEN: usize = 32;
const NONCE_LEN: usize = 32;
/// Size of a REPROVE_REQ message.
pub const REPROVE_REQ_LEN: usize = 1 + 8 + NONCE_LEN + TAG_LEN;

/// Size of a REPROVE_RESP message for a policy of `n_roles` roles.
pub const fn reprove_resp_len(n_roles: usize) -> usize {
    1 + 8 + 64 * n_roles + TAG_LEN
}

fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut h = Sha256::new();
    h.update(ipad);
    for p in parts {
        h.update(p);
    }
    let inner = h.finalize();
    let mut h = Sha256::new();
    h.update(opad);
    h.update(inner);
    h.finalize().into()
}

fn tag_ok(expected: &[u8; 32], got: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    got.len() == TAG_LEN && bool::from(expected.ct_eq(got))
}

/// Overwrites `buf` with zeros in a way the compiler won't drop (best effort; no `zeroize`
/// crate, which is not a direct dependency).
pub(crate) fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned &mut u8.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Secrets both ends derive from the EDHOC exporter. Wiped on drop.
struct ReproofKeys {
    /// HMAC-SHA256 key for REPROVE_REQ / REPROVE_RESP.
    mac: [u8; 32],
    /// Secret value hashed into each re-proof's session id, so only the two session ends can
    /// check (or link to a device) a re-proof seen on the wire.
    binder: [u8; 32],
}

impl ReproofKeys {
    fn derive<B: AsMut<[u8]>>(mut exporter: impl FnMut(u8, &[u8], usize) -> B) -> Self {
        let mut out = exporter(EXPORTER_LABEL_REPROOF, EXPORTER_CONTEXT_REPROOF, 64);
        let o = out.as_mut();
        let mut keys = Self {
            mac: [0; 32],
            binder: [0; 32],
        };
        keys.mac.copy_from_slice(&o[..32]);
        keys.binder.copy_from_slice(&o[32..64]);
        wipe(o);
        keys
    }

    fn sid(&self, login_sid: &[u8; 32], counter: u64, nonce: &[u8; NONCE_LEN]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for part in [
            DST_REPROOF_SID,
            login_sid,
            &self.binder,
            &counter.to_be_bytes(),
            nonce,
        ] {
            h.update((part.len() as u32).to_be_bytes());
            h.update(part);
        }
        h.finalize().into()
    }
}

impl Drop for ReproofKeys {
    fn drop(&mut self) {
        wipe(&mut self.mac);
        wipe(&mut self.binder);
    }
}

impl std::fmt::Debug for ReproofKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReproofKeys(..)")
    }
}

/// What the gateway checks re-proofs against: the policy it sent at login and the device's
/// commitment from its owner-signed record.
#[derive(Clone, Debug)]
struct GatewayRole {
    policy: role_proof::RolePolicy,
    commitment: RistrettoPoint,
}

/// The gateway's end of an admitted session, from [`run_responder_session`].
#[derive(Debug)]
pub struct GatewaySession {
    keys: ReproofKeys,
    login_sid: [u8; 32],
    cred_i: Vec<u8>,
    /// `None` for plain EDHOC: no re-proof possible.
    role: Option<GatewayRole>,
    /// Counter of the last request sent (0: none yet).
    counter: u64,
    /// Counter and nonce of the request awaiting an answer.
    pending: Option<(u64, [u8; NONCE_LEN])>,
}

/// The device's end of an admitted session, from [`run_initiator_session`].
#[derive(Debug)]
pub struct DeviceSession {
    keys: ReproofKeys,
    login_sid: [u8; 32],
    cred_i: Vec<u8>,
    /// The owner-signed policy accepted at login; `None` for plain EDHOC.
    policy: Option<role_proof::RolePolicy>,
    /// Highest request counter answered (0: none yet). Requests must exceed it.
    last_counter: u64,
}

/// Sizes and times of one re-proof, from either end.
#[derive(Clone, Debug, Default)]
pub struct ReproveReport {
    pub counter: u64,
    pub req_len: usize,
    pub resp_len: usize,
    /// Device: proving. Gateway: verifying the proof (after the tag).
    pub crypto: Duration,
    /// Gateway: request built to response checked (one round trip). Device: request received
    /// to response sent.
    pub total: Duration,
}

impl GatewaySession {
    /// The login's session id `SHA-256(m1, m2)`.
    pub fn login_sid(&self) -> &[u8; 32] {
        &self.login_sid
    }

    /// Whether this session has a policy and commitment to check re-proofs against.
    pub fn can_reprove(&self) -> bool {
        self.role.is_some()
    }

    /// Requests sent so far.
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Builds the next REPROVE_REQ (fresh counter and nonce). A request still pending is
    /// abandoned: its answer will no longer be accepted.
    pub fn request(&mut self) -> Result<Vec<u8>, FlowError> {
        use rand::RngCore;
        if self.role.is_none() {
            return Err(FlowError::Rejected("no role policy in this session"));
        }
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or(FlowError::Rejected("re-proof counter exhausted"))?;
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let mut msg = Vec::with_capacity(REPROVE_REQ_LEN);
        msg.push(REPROVE_REQ);
        msg.extend_from_slice(&self.counter.to_be_bytes());
        msg.extend_from_slice(&nonce);
        let tag = hmac_sha256(&self.keys.mac, &[&msg]);
        msg.extend_from_slice(&tag);
        self.pending = Some((self.counter, nonce));
        Ok(msg)
    }

    /// Checks a REPROVE_RESP against the pending request: tag, counter, then the role proof
    /// against the device's commitment and the login policy. Returns the time spent verifying
    /// the proof. The pending request is consumed whatever the outcome.
    pub fn check_response(&mut self, resp: &[u8]) -> Result<Duration, FlowError> {
        let role = self
            .role
            .as_ref()
            .ok_or(FlowError::Rejected("no role policy in this session"))?;
        let (counter, nonce) = self
            .pending
            .take()
            .ok_or(FlowError::Rejected("no re-proof request pending"))?;
        if resp.len() != reprove_resp_len(role.policy.len()) || resp[0] != REPROVE_RESP {
            return Err(FlowError::Rejected("malformed re-proof response"));
        }
        let (body, tag) = resp.split_at(resp.len() - TAG_LEN);
        if !tag_ok(&hmac_sha256(&self.keys.mac, &[body, &nonce]), tag) {
            return Err(FlowError::Rejected("bad re-proof tag"));
        }
        let got = u64::from_be_bytes(body[1..9].try_into().expect("8 bytes"));
        if got != counter {
            return Err(FlowError::Rejected("re-proof counter mismatch"));
        }
        let t = Instant::now();
        let sid = self.keys.sid(&self.login_sid, counter, &nonce);
        let ctx = ProofContext {
            session_id: &sid,
            device_cred: &self.cred_i,
        };
        role_proof::verify(&role.policy, &role.commitment, &ctx, &body[9..])?;
        Ok(t.elapsed())
    }

    /// Wraps `proof` as a REPROVE_RESP for `counter`, tagged under this session's key and the
    /// pending nonce, with no proof made or checked. Only for tests that play an attacker who
    /// holds the session key.
    #[doc(hidden)]
    pub fn seal_response_unchecked(&self, counter: u64, proof: &[u8]) -> Vec<u8> {
        let nonce = self.pending.map(|(_, n)| n).unwrap_or_default();
        seal_response(&self.keys, counter, proof, &nonce)
    }
}

fn seal_response(
    keys: &ReproofKeys,
    counter: u64,
    proof: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(1 + 8 + proof.len() + TAG_LEN);
    msg.push(REPROVE_RESP);
    msg.extend_from_slice(&counter.to_be_bytes());
    msg.extend_from_slice(proof);
    let tag = hmac_sha256(&keys.mac, &[&msg, nonce]);
    msg.extend_from_slice(&tag);
    msg
}

impl DeviceSession {
    /// The login's session id `SHA-256(m1, m2)`.
    pub fn login_sid(&self) -> &[u8; 32] {
        &self.login_sid
    }

    /// Highest request counter answered.
    pub fn last_counter(&self) -> u64 {
        self.last_counter
    }

    /// Answers a REPROVE_REQ: checks its tag and that its counter is higher than any answered,
    /// then proves `claim`'s role against the policy accepted at login. Returns the response
    /// and the time spent proving. Nothing is sent back for a refused request.
    pub fn answer(
        &mut self,
        req: &[u8],
        claim: &RoleClaim,
    ) -> Result<(Vec<u8>, Duration), FlowError> {
        let policy = self
            .policy
            .as_ref()
            .ok_or(FlowError::Rejected("no role policy in this session"))?;
        if req.len() != REPROVE_REQ_LEN || req[0] != REPROVE_REQ {
            return Err(FlowError::Rejected("malformed re-proof request"));
        }
        let (body, tag) = req.split_at(req.len() - TAG_LEN);
        if !tag_ok(&hmac_sha256(&self.keys.mac, &[body]), tag) {
            return Err(FlowError::Rejected("bad re-proof tag"));
        }
        let counter = u64::from_be_bytes(body[1..9].try_into().expect("8 bytes"));
        if counter <= self.last_counter {
            return Err(FlowError::Rejected("re-proof counter not increasing"));
        }
        let nonce: [u8; NONCE_LEN] = body[9..].try_into().expect("32 bytes");
        // Recorded before proving, like the policy version at login: a request is answered once.
        self.last_counter = counter;
        let t = Instant::now();
        let sid = self.keys.sid(&self.login_sid, counter, &nonce);
        let ctx = ProofContext {
            session_id: &sid,
            device_cred: &self.cred_i,
        };
        let proof = role_proof::prove(&mut OsRng, policy, &claim.secret, &claim.commitment, &ctx)?;
        let prove = t.elapsed();
        Ok((seal_response(&self.keys, counter, &proof, &nonce), prove))
    }
}

/// Gateway: asks the admitted device for a fresh role proof over `ch` and checks it. An error
/// means the device at the other end could not prove its role now: the caller should end the
/// session.
pub fn gateway_reprove(
    ch: &mut impl Channel,
    session: &mut GatewaySession,
) -> Result<ReproveReport, FlowError> {
    let start = Instant::now();
    let req = session.request()?;
    ch.send(&req)?;
    let resp = ch.recv()?;
    let crypto = session.check_response(&resp)?;
    Ok(ReproveReport {
        counter: session.counter,
        req_len: req.len(),
        resp_len: resp.len(),
        crypto,
        total: start.elapsed(),
    })
}

/// Device: waits for one REPROVE_REQ on `ch` and answers it with a fresh proof for `claim`.
pub fn device_answer_reprove(
    ch: &mut impl Channel,
    session: &mut DeviceSession,
    claim: &RoleClaim,
) -> Result<ReproveReport, FlowError> {
    let req = ch.recv()?;
    let start = Instant::now();
    let (resp, crypto) = session.answer(&req, claim)?;
    ch.send(&resp)?;
    Ok(ReproveReport {
        counter: session.last_counter,
        req_len: req.len(),
        resp_len: resp.len(),
        crypto,
        total: start.elapsed(),
    })
}
