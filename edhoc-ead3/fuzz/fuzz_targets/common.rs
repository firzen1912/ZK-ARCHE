//! Shared fixture: a fixed owner key (fuzzing only) and the commitment for role 2.
#![allow(dead_code)]
use zk_ead3::owner::{OwnerKey, OwnerPublic};

pub const OWNER_SEED: [u8; 32] = [0x42; 32];
pub const DST_SIGNATURE: &[u8] = b"zk-ead3/owner-signature/v1";

pub fn owner() -> OwnerKey {
    OwnerKey::from_bytes(&OWNER_SEED)
}

pub fn owner_pub() -> OwnerPublic {
    owner().public()
}

/// Signs `body` the way the owner does, so the fuzzer reaches the field decoders.
pub fn sign_raw(body: &[u8]) -> Vec<u8> {
    use ed25519_dalek::{Signer, SigningKey};
    let sk = SigningKey::from_bytes(&OWNER_SEED);
    let mut m = DST_SIGNATURE.to_vec();
    m.extend_from_slice(body);
    let mut w = body.to_vec();
    w.extend_from_slice(&sk.sign(&m).to_bytes());
    w
}
