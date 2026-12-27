//! EAD_3 decoder, then the role-proof verifier on whatever it yields (a random proof must
//! never verify). Input: byte 0 = flags (bit 0 critical; bit 1 set: label 23, else label =
//! flags >> 2), rest = EAD value.
#![no_main]
use lakers::{EADItem, EdhocMessageBuffer};
use libfuzzer_sys::fuzz_target;
use zk_ead3::flow::{decode_ead3, EAD_LABEL_ROLE_PROOF};
use zk_ead3::role_proof::{commit, verify, ProofContext, RolePolicy};

fuzz_target!(|data: &[u8]| {
    let Some((&flags, value)) = data.split_first() else { return };
    let Ok(buf) = EdhocMessageBuffer::new_from_slice(value) else { return };
    let item = EADItem {
        label: if flags & 2 != 0 { EAD_LABEL_ROLE_PROOF } else { (flags >> 2) as u16 },
        is_critical: flags & 1 != 0,
        value: Some(buf),
    };
    if let Ok(proof) = decode_ead3(&item) {
        let n = (proof.len() / 64).clamp(1, 16);
        let policy = RolePolicy::first_n(n).unwrap();
        let c = commit(2, &curve25519_dalek::Scalar::from(7u64));
        let sid = [9u8; 32];
        let ctx = ProofContext { session_id: &sid, device_cred: b"cred" };
        assert!(verify(&policy, &c, &ctx, &proof).is_err(), "random proof verified");
    }
});
