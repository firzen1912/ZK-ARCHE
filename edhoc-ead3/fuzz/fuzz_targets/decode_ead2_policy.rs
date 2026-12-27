//! EAD_2 decoder followed by the owner-policy decoder, as the device runs them.
//! Input: byte 0 = mode. Mode bit 0 clear: the rest is the EAD_2 value (bstr header + policy),
//! checked against the fixture owner's key. Mode bit 0 set: the rest is a policy body that the
//! harness signs with the fixture owner key and wraps in a minimal bstr, so the field decoder
//! behind the signature is reached.
#![no_main]
#[path = "common.rs"]
mod common;
use lakers::{EADItem, EdhocMessageBuffer};
use libfuzzer_sys::fuzz_target;
use zk_ead3::flow::{decode_ead2, encode_ead2, EAD_LABEL_POLICY};
use zk_ead3::owner::Policy;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    let pk = common::owner_pub();
    let item = if mode & 1 == 0 {
        let Ok(buf) = EdhocMessageBuffer::new_from_slice(rest) else { return };
        EADItem { label: EAD_LABEL_POLICY, is_critical: mode & 2 == 0, value: Some(buf) }
    } else {
        let Ok(item) = encode_ead2(&common::sign_raw(rest)) else { return };
        item
    };
    if let Ok(wire) = decode_ead2(&item) {
        if let Ok(p) = Policy::verify(&pk, &wire) {
            // Whatever decodes must re-encode to the same bytes (strict, canonical decoding).
            assert_eq!(p.sign(&common::owner()).unwrap(), wire, "non-canonical policy accepted");
        }
    }
});
