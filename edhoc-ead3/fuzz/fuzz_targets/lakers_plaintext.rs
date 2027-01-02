//! The vendored lakers message and plaintext parsers (message_1, message_2, and the decrypted
//! PLAINTEXT_2/3/4, whose ID_CRED goes through `CBORDecoder::any_as_encoded`). Byte 0 picks the
//! parser; the rest is the input. None may panic.
#![no_main]
use lakers::{
    decode_plaintext_2, decode_plaintext_3, decode_plaintext_4, parse_message_1, parse_message_2,
    CBORDecoder, EdhocMessageBuffer,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else { return };
    if sel % 6 == 5 {
        let _ = CBORDecoder::new(rest).any_as_encoded();
        return;
    }
    let Ok(buf) = EdhocMessageBuffer::new_from_slice(rest) else { return };
    match sel % 6 {
        0 => drop(parse_message_1(&buf)),
        1 => drop(parse_message_2(&buf)),
        2 => drop(decode_plaintext_2(&buf)),
        3 => drop(decode_plaintext_3(&buf)),
        _ => drop(decode_plaintext_4(&buf)),
    }
});
