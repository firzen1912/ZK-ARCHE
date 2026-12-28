//! Owner object decoders: device record, policy, revocation list.
//! Input: byte 0 = mode. Bits 0..1 pick the decoder (0 record, 1 policy, 2/3 revocation);
//! bit 2 set: the rest is a body the harness signs with the fixture owner key (reaches the field
//! decoders); clear: the rest is taken as a signed wire object as is.
#![no_main]
#[path = "common.rs"]
mod common;
use libfuzzer_sys::fuzz_target;
use zk_ead3::owner::{DeviceRecord, Policy, RevocationList};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    let o = common::owner();
    let pk = o.public();
    let wire = if mode & 4 != 0 { common::sign_raw(rest) } else { rest.to_vec() };
    // Anything accepted must be exactly what the owner would have signed.
    match mode & 3 {
        0 => {
            if let Ok(r) = DeviceRecord::verify(&pk, &wire) {
                assert_eq!(r.sign(&o).unwrap(), wire, "non-canonical record accepted");
            }
        }
        1 => {
            if let Ok(p) = Policy::verify(&pk, &wire) {
                assert_eq!(p.sign(&o).unwrap(), wire, "non-canonical policy accepted");
            }
        }
        _ => {
            if let Ok(l) = RevocationList::verify(&pk, &wire) {
                assert_eq!(l.sign(&o).unwrap(), wire, "non-canonical revocation list accepted");
            }
        }
    }
});
