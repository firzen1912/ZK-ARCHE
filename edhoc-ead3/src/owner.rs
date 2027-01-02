//! Owner signatures (design §4.1–4.3): the owner's Ed25519 key and the three objects it signs.
//!
//! * [`DeviceRecord`]: a device's CRED_I and role commitment `C`, made at enrollment.
//! * [`Policy`]: one gateway's allowed roles for one network, sent by that gateway in EAD_2.
//! * [`RevocationList`]: kids the owner has revoked.
//!
//! All three are public. The coordination service can withhold or delay them, never forge them.
//!
//! # Encoding (deterministic; the signature covers the exact bytes)
//!
//! `object = kind (1 B) || format = 1 (1 B) || fields || Ed25519 signature (64 B)`, where the
//! signature is over `"zk-ead3/owner-signature/v1" || kind || format || fields`. Integers are
//! big-endian `u64`; variable-length fields carry a length prefix (stated per field). Decoding is
//! strict: exact lengths, no trailing bytes, canonical points, sorted lists. Verification uses
//! `verify_strict` (no small-order keys, canonical signatures).
//!
//! | kind | fields |
//! |---|---|
//! | 1 record | owner id (8), CRED_I (u16 length + bytes, 1..=192), C (32, ristretto255), not-after, version |
//! | 2 policy | owner id (8), network id, gateway id (32), version, not-after, role count (u8, 1..=16), roles (u64 each) |
//! | 3 revocation | owner id (8), sequence, issued-at, kid count (u32), kids (u8 length + bytes, 1..=16 each, strictly ascending) |
//! | 4 role token | owner id (8), SHA-256(CRED_I) (32), role, not-after, version |
//!
//! Kind 4 is not part of ZK-ARCHE: it is the non-private baseline ([`RoleToken`], `flow::token`),
//! a signed statement of a device's role that the device shows in EAD_3. 130 bytes.
//!
//! Times are unix seconds. The owner id is the first 8 bytes of
//! `SHA-256("zk-ead3/owner-id/v1" || owner public key)`: a label for lookups, not a security
//! boundary (every object is checked against the full public key). The gateway id is the full
//! `SHA-256(CRED_R)`: 32 bytes rather than all of CRED_R keeps EAD_2 small, and the full hash
//! keeps collision resistance at 128 bits. A policy is `131 + 8 * roles` bytes (259 for 16).

use crate::role_proof::RolePolicy;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::traits::Identity;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

pub const OWNER_ID_LEN: usize = 8;
pub type OwnerId = [u8; OWNER_ID_LEN];
pub const GATEWAY_ID_LEN: usize = 32;
pub type GatewayId = [u8; GATEWAY_ID_LEN];
pub const SIGNATURE_LEN: usize = 64;
/// Largest CRED_I in a record (lakers' credential buffer).
pub const MAX_CRED_LEN: usize = 192;
/// Largest kid (lakers' kid buffer).
pub const MAX_KID_LEN: usize = 16;
/// Largest role set an owner can sign. It keeps message_2 and message_3 within the patched
/// lakers buffers; the role proof itself allows more (`role_proof::MAX_ROLES`).
pub const MAX_POLICY_ROLES: usize = 16;

const DST_SIGNATURE: &[u8] = b"zk-ead3/owner-signature/v1";
const DST_OWNER_ID: &[u8] = b"zk-ead3/owner-id/v1";
const FORMAT_V1: u8 = 1;
const KIND_RECORD: u8 = 1;
const KIND_POLICY: u8 = 2;
const KIND_REVOCATION: u8 = 3;
const KIND_ROLE_TOKEN: u8 = 4;
const HEADER_LEN: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerError {
    /// Malformed, non-canonical or truncated bytes, or the wrong kind of object.
    Encoding(&'static str),
    /// The owner's signature does not verify.
    BadSignature,
    /// Signed by, or naming, a different owner.
    WrongOwner,
    /// Well-formed but not signable, e.g. an empty or oversized role set.
    Invalid(&'static str),
}

impl std::fmt::Display for OwnerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OwnerError::Encoding(e) => write!(f, "encoding: {e}"),
            OwnerError::BadSignature => f.write_str("bad owner signature"),
            OwnerError::WrongOwner => f.write_str("wrong owner"),
            OwnerError::Invalid(e) => write!(f, "invalid: {e}"),
        }
    }
}
impl std::error::Error for OwnerError {}

/// The gateway identifier a policy names: `SHA-256(CRED_R)`.
pub fn gateway_id(cred_r: &[u8]) -> GatewayId {
    Sha256::digest(cred_r).into()
}

fn signed_message(body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DST_SIGNATURE.len() + body.len());
    m.extend_from_slice(DST_SIGNATURE);
    m.extend_from_slice(body);
    m
}

/// The owner's offline signing key.
pub struct OwnerKey(SigningKey);

impl std::fmt::Debug for OwnerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnerKey { .. }")
    }
}

impl OwnerKey {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self(SigningKey::generate(rng))
    }

    pub fn from_bytes(secret: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(secret))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn public(&self) -> OwnerPublic {
        OwnerPublic(self.0.verifying_key())
    }

    pub fn id(&self) -> OwnerId {
        self.public().id()
    }

    /// Appends the signature over `body` (which starts with kind and format).
    fn seal(&self, mut body: Vec<u8>) -> Vec<u8> {
        let sig = self.0.sign(&signed_message(&body));
        body.extend_from_slice(&sig.to_bytes());
        body
    }
}

/// The owner's public key, given to devices at enrollment and to gateways.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerPublic(VerifyingKey);

impl OwnerPublic {
    /// Accepts only a canonical encoding of a point that is not of small order.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, OwnerError> {
        let vk = VerifyingKey::from_bytes(bytes)
            .map_err(|_| OwnerError::Encoding("owner public key"))?;
        // VerifyingKey::to_bytes returns the input bytes, so canonicity is checked on the point itself:
        // y >= p encodings of valid points would otherwise be accepted.
        let canonical = curve25519_dalek::edwards::CompressedEdwardsY(*bytes)
            .decompress()
            .map(|p| p.compress().to_bytes() == *bytes)
            .unwrap_or(false);
        if vk.is_weak() || !canonical {
            return Err(OwnerError::Encoding("owner public key"));
        }
        Ok(Self(vk))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn id(&self) -> OwnerId {
        let mut h = Sha256::new();
        h.update(DST_OWNER_ID);
        h.update(self.0.as_bytes());
        let d = h.finalize();
        let mut id = [0u8; OWNER_ID_LEN];
        id.copy_from_slice(&d[..OWNER_ID_LEN]);
        id
    }

    /// Checks kind, format and signature; returns the fields.
    fn open<'a>(&self, wire: &'a [u8], kind: u8) -> Result<Reader<'a>, OwnerError> {
        if wire.len() < HEADER_LEN + SIGNATURE_LEN {
            return Err(OwnerError::Encoding("too short"));
        }
        let (body, sig) = wire.split_at(wire.len() - SIGNATURE_LEN);
        if body[0] != kind {
            return Err(OwnerError::Encoding("wrong object kind"));
        }
        if body[1] != FORMAT_V1 {
            return Err(OwnerError::Encoding("unknown format"));
        }
        let sig = Signature::from_bytes(sig.try_into().expect("64 bytes"));
        self.0
            .verify_strict(&signed_message(body), &sig)
            .map_err(|_| OwnerError::BadSignature)?;
        let mut r = Reader(&body[HEADER_LEN..]);
        if r.array::<OWNER_ID_LEN>()? != self.id() {
            return Err(OwnerError::WrongOwner);
        }
        Ok(r)
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], OwnerError> {
        if self.0.len() < n {
            return Err(OwnerError::Encoding("truncated"));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], OwnerError> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }
    fn u8(&mut self) -> Result<u8, OwnerError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, OwnerError> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn u32(&mut self) -> Result<u32, OwnerError> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, OwnerError> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn finish(self) -> Result<(), OwnerError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(OwnerError::Encoding("trailing bytes"))
        }
    }
}

fn header(kind: u8, owner: &OwnerKey, owner_id: &OwnerId) -> Result<Vec<u8>, OwnerError> {
    if owner.id() != *owner_id {
        return Err(OwnerError::WrongOwner);
    }
    let mut b = Vec::with_capacity(512);
    b.extend_from_slice(&[kind, FORMAT_V1]);
    b.extend_from_slice(owner_id);
    Ok(b)
}

fn read_commitment(bytes: [u8; 32]) -> Result<RistrettoPoint, OwnerError> {
    let p = CompressedRistretto(bytes)
        .decompress()
        .ok_or(OwnerError::Encoding("commitment is not a canonical point"))?;
    if p == RistrettoPoint::identity() || p.compress().to_bytes() != bytes {
        return Err(OwnerError::Encoding("commitment is not a canonical point"));
    }
    Ok(p)
}

/// One enrolled device: its EDHOC credential and role commitment, signed by the owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRecord {
    pub owner_id: OwnerId,
    pub cred_i: Vec<u8>,
    pub commitment: RistrettoPoint,
    /// Unix seconds; checked by gateways only.
    pub not_after: u64,
    pub version: u64,
}

impl DeviceRecord {
    pub fn sign(&self, owner: &OwnerKey) -> Result<Vec<u8>, OwnerError> {
        if self.cred_i.is_empty() || self.cred_i.len() > MAX_CRED_LEN {
            return Err(OwnerError::Invalid("CRED_I length"));
        }
        if self.commitment == RistrettoPoint::identity() {
            return Err(OwnerError::Invalid("identity commitment"));
        }
        let mut b = header(KIND_RECORD, owner, &self.owner_id)?;
        b.extend_from_slice(&(self.cred_i.len() as u16).to_be_bytes());
        b.extend_from_slice(&self.cred_i);
        b.extend_from_slice(self.commitment.compress().as_bytes());
        b.extend_from_slice(&self.not_after.to_be_bytes());
        b.extend_from_slice(&self.version.to_be_bytes());
        Ok(owner.seal(b))
    }

    pub fn verify(owner: &OwnerPublic, wire: &[u8]) -> Result<Self, OwnerError> {
        let mut r = owner.open(wire, KIND_RECORD)?;
        let cred_len = r.u16()? as usize;
        if cred_len == 0 || cred_len > MAX_CRED_LEN {
            return Err(OwnerError::Encoding("CRED_I length"));
        }
        let cred_i = r.take(cred_len)?.to_vec();
        let commitment = read_commitment(r.array()?)?;
        let not_after = r.u64()?;
        let version = r.u64()?;
        r.finish()?;
        Ok(Self {
            owner_id: owner.id(),
            cred_i,
            commitment,
            not_after,
            version,
        })
    }
}

/// One gateway's allowed roles on one network, signed by the owner. Order matters: the role
/// proof is over this exact list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub owner_id: OwnerId,
    pub network_id: u64,
    /// `SHA-256(CRED_R)` of the one gateway allowed to send this policy.
    pub gateway: GatewayId,
    pub version: u64,
    /// Unix seconds; checked by gateways only (devices have no trustworthy clock).
    pub not_after: u64,
    pub roles: RolePolicy,
}

impl Policy {
    /// Encoded size for `n` roles.
    pub const fn encoded_len(n: usize) -> usize {
        HEADER_LEN + OWNER_ID_LEN + 8 + GATEWAY_ID_LEN + 8 + 8 + 1 + 8 * n + SIGNATURE_LEN
    }

    pub fn sign(&self, owner: &OwnerKey) -> Result<Vec<u8>, OwnerError> {
        let n = self.roles.len();
        if n == 0 || n > MAX_POLICY_ROLES {
            return Err(OwnerError::Invalid("role count"));
        }
        let mut b = header(KIND_POLICY, owner, &self.owner_id)?;
        b.extend_from_slice(&self.network_id.to_be_bytes());
        b.extend_from_slice(&self.gateway);
        b.extend_from_slice(&self.version.to_be_bytes());
        b.extend_from_slice(&self.not_after.to_be_bytes());
        b.push(n as u8);
        for r in self.roles.roles() {
            b.extend_from_slice(&r.to_be_bytes());
        }
        let wire = owner.seal(b);
        debug_assert_eq!(wire.len(), Self::encoded_len(n));
        Ok(wire)
    }

    pub fn verify(owner: &OwnerPublic, wire: &[u8]) -> Result<Self, OwnerError> {
        let mut r = owner.open(wire, KIND_POLICY)?;
        let network_id = r.u64()?;
        let gateway = r.array()?;
        let version = r.u64()?;
        let not_after = r.u64()?;
        let n = r.u8()? as usize;
        if n == 0 || n > MAX_POLICY_ROLES {
            return Err(OwnerError::Encoding("role count"));
        }
        let roles = (0..n).map(|_| r.u64()).collect::<Result<Vec<_>, _>>()?;
        r.finish()?;
        let roles = RolePolicy::new(roles).map_err(|_| OwnerError::Encoding("duplicate roles"))?;
        Ok(Self {
            owner_id: owner.id(),
            network_id,
            gateway,
            version,
            not_after,
            roles,
        })
    }
}

/// Revoked device kids (raw kid bytes, as in CRED_I), signed by the owner. A gateway accepts a
/// list only with a higher sequence number than the one it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationList {
    pub owner_id: OwnerId,
    pub sequence: u64,
    /// Unix seconds; gateways refuse lists older than their setting.
    pub issued_at: u64,
    /// Strictly ascending (byte order). [`RevocationList::new`] sorts and deduplicates.
    pub revoked: Vec<Vec<u8>>,
}

impl RevocationList {
    pub fn new(owner_id: OwnerId, sequence: u64, issued_at: u64, mut kids: Vec<Vec<u8>>) -> Self {
        kids.sort();
        kids.dedup();
        Self {
            owner_id,
            sequence,
            issued_at,
            revoked: kids,
        }
    }

    pub fn is_revoked(&self, kid: &[u8]) -> bool {
        self.revoked
            .binary_search_by(|k| k.as_slice().cmp(kid))
            .is_ok()
    }

    pub fn sign(&self, owner: &OwnerKey) -> Result<Vec<u8>, OwnerError> {
        if self.revoked.len() > u32::MAX as usize {
            return Err(OwnerError::Invalid("too many kids"));
        }
        if self.revoked.windows(2).any(|w| w[0] >= w[1]) {
            return Err(OwnerError::Invalid("kids not strictly ascending"));
        }
        let mut b = header(KIND_REVOCATION, owner, &self.owner_id)?;
        b.extend_from_slice(&self.sequence.to_be_bytes());
        b.extend_from_slice(&self.issued_at.to_be_bytes());
        b.extend_from_slice(&(self.revoked.len() as u32).to_be_bytes());
        for k in &self.revoked {
            if k.is_empty() || k.len() > MAX_KID_LEN {
                return Err(OwnerError::Invalid("kid length"));
            }
            b.push(k.len() as u8);
            b.extend_from_slice(k);
        }
        Ok(owner.seal(b))
    }

    pub fn verify(owner: &OwnerPublic, wire: &[u8]) -> Result<Self, OwnerError> {
        let mut r = owner.open(wire, KIND_REVOCATION)?;
        let sequence = r.u64()?;
        let issued_at = r.u64()?;
        let count = r.u32()? as usize;
        // Each kid takes at least 2 bytes: bounds the allocation by the input size.
        if count > r.0.len() / 2 {
            return Err(OwnerError::Encoding("kid count"));
        }
        let mut revoked: Vec<Vec<u8>> = Vec::with_capacity(count);
        for _ in 0..count {
            let len = r.u8()? as usize;
            if len == 0 || len > MAX_KID_LEN {
                return Err(OwnerError::Encoding("kid length"));
            }
            let k = r.take(len)?.to_vec();
            if revoked.last().is_some_and(|prev| *prev >= k) {
                return Err(OwnerError::Encoding("kids not strictly ascending"));
            }
            revoked.push(k);
        }
        r.finish()?;
        Ok(Self {
            owner_id: owner.id(),
            sequence,
            issued_at,
            revoked,
        })
    }
}

/// Non-private baseline, not part of ZK-ARCHE: the owner signs "the device with this CRED_I has
/// role `role`". The device sends it in EAD_3 and the gateway reads the role in the clear. It is
/// bound to the credential (by its SHA-256), not to a session: EDHOC's MAC_3 shows that the
/// sender holds that credential's key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleToken {
    pub owner_id: OwnerId,
    /// `SHA-256(CRED_I)` of the device the token is for.
    pub cred_hash: [u8; 32],
    pub role: u64,
    /// Unix seconds; checked by gateways only.
    pub not_after: u64,
    pub version: u64,
}

impl RoleToken {
    /// Encoded size: header, owner id, credential hash, three u64, signature.
    pub const ENCODED_LEN: usize = HEADER_LEN + OWNER_ID_LEN + 32 + 8 + 8 + 8 + SIGNATURE_LEN;

    /// `SHA-256(CRED_I)`, the credential binding a token carries.
    pub fn cred_hash(cred_i: &[u8]) -> [u8; 32] {
        Sha256::digest(cred_i).into()
    }

    pub fn sign(&self, owner: &OwnerKey) -> Result<Vec<u8>, OwnerError> {
        let mut b = header(KIND_ROLE_TOKEN, owner, &self.owner_id)?;
        b.extend_from_slice(&self.cred_hash);
        b.extend_from_slice(&self.role.to_be_bytes());
        b.extend_from_slice(&self.not_after.to_be_bytes());
        b.extend_from_slice(&self.version.to_be_bytes());
        let wire = owner.seal(b);
        debug_assert_eq!(wire.len(), Self::ENCODED_LEN);
        Ok(wire)
    }

    pub fn verify(owner: &OwnerPublic, wire: &[u8]) -> Result<Self, OwnerError> {
        if wire.len() != Self::ENCODED_LEN {
            return Err(OwnerError::Encoding("role token length"));
        }
        let mut r = owner.open(wire, KIND_ROLE_TOKEN)?;
        let cred_hash = r.array()?;
        let role = r.u64()?;
        let not_after = r.u64()?;
        let version = r.u64()?;
        r.finish()?;
        Ok(Self {
            owner_id: owner.id(),
            cred_hash,
            role,
            not_after,
            version,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn policy_size_formula_matches() {
        let k = OwnerKey::generate(&mut OsRng);
        for n in 1..=MAX_POLICY_ROLES {
            let p = Policy {
                owner_id: k.id(),
                network_id: 1,
                gateway: [0; 32],
                version: 1,
                not_after: 0,
                roles: RolePolicy::first_n(n).unwrap(),
            };
            assert_eq!(p.sign(&k).unwrap().len(), Policy::encoded_len(n));
        }
    }

    /// Signs arbitrary fields, so strict decoding is tested on correctly signed bad encodings.
    fn seal_raw(k: &OwnerKey, kind: u8, fields: &[u8]) -> Vec<u8> {
        let mut b = vec![kind, FORMAT_V1];
        b.extend_from_slice(&k.id());
        b.extend_from_slice(fields);
        k.seal(b)
    }

    fn record(k: &OwnerKey) -> DeviceRecord {
        let (_, c) = crate::role_proof::enroll(&mut OsRng, 1);
        DeviceRecord {
            owner_id: k.id(),
            cred_i: vec![0xa2, 0x02, 0x60],
            commitment: c,
            not_after: 7,
            version: 1,
        }
    }

    #[test]
    fn signed_but_non_canonical_encodings_are_refused() {
        let k = OwnerKey::generate(&mut OsRng);
        let pk = k.public();

        // Record: trailing byte; identity and non-canonical commitments; empty CRED_I.
        let wire = record(&k).sign(&k).unwrap();
        let fields = &wire[2 + OWNER_ID_LEN..wire.len() - SIGNATURE_LEN];
        let mut f = fields.to_vec();
        f.push(0);
        assert_eq!(
            DeviceRecord::verify(&pk, &seal_raw(&k, KIND_RECORD, &f)),
            Err(OwnerError::Encoding("trailing bytes"))
        );
        let c_at = 2 + 3;
        for bad in [[0u8; 32], [0xff; 32]] {
            let mut f = fields.to_vec();
            f[c_at..c_at + 32].copy_from_slice(&bad);
            assert!(matches!(
                DeviceRecord::verify(&pk, &seal_raw(&k, KIND_RECORD, &f)),
                Err(OwnerError::Encoding(_))
            ));
        }
        assert!(DeviceRecord::verify(&pk, &seal_raw(&k, KIND_RECORD, &[0, 0])).is_err());

        // Policy: zero roles, 17 roles, duplicate roles.
        let policy_fields = |roles: &[u64]| {
            let mut f = vec![0u8; 8 + 32 + 8 + 8];
            f.push(roles.len() as u8);
            for r in roles {
                f.extend_from_slice(&r.to_be_bytes());
            }
            f
        };
        assert!(Policy::verify(&pk, &seal_raw(&k, KIND_POLICY, &policy_fields(&[1, 2]))).is_ok());
        for roles in [&[][..], &(1..=17).collect::<Vec<u64>>()[..], &[3, 3][..]] {
            assert!(matches!(
                Policy::verify(&pk, &seal_raw(&k, KIND_POLICY, &policy_fields(roles))),
                Err(OwnerError::Encoding(_))
            ));
        }

        // Revocation list: unsorted, duplicate, empty and oversized kids; inflated count.
        let rl_fields = |count: u32, kids: &[&[u8]]| {
            let mut f = vec![0u8; 16];
            f.extend_from_slice(&count.to_be_bytes());
            for kid in kids {
                f.push(kid.len() as u8);
                f.extend_from_slice(kid);
            }
            f
        };
        let ok = rl_fields(2, &[&[1], &[2]]);
        assert!(RevocationList::verify(&pk, &seal_raw(&k, KIND_REVOCATION, &ok)).is_ok());
        for f in [
            rl_fields(2, &[&[2], &[1]]),
            rl_fields(2, &[&[1], &[1]]),
            rl_fields(1, &[&[]]),
            rl_fields(1, &[&[7; 17]]),
            rl_fields(3, &[&[1], &[2]]),
            rl_fields(u32::MAX, &[]),
        ] {
            assert!(matches!(
                RevocationList::verify(&pk, &seal_raw(&k, KIND_REVOCATION, &f)),
                Err(OwnerError::Encoding(_))
            ));
        }
    }

    #[test]
    fn owner_public_key_must_be_canonical_and_not_weak() {
        let k = OwnerKey::generate(&mut OsRng);
        assert_eq!(
            OwnerPublic::from_bytes(&k.public().to_bytes()),
            Ok(k.public())
        );
        // identity point (small order)
        let mut id = [0u8; 32];
        id[0] = 1;
        assert!(OwnerPublic::from_bytes(&id).is_err());
    }
}
