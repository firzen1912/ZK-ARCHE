# Experimental ML-KEM-768 login (G8 / E4b)

Select `pq::run_initiator` and `pq::run_responder` on both peers. Use the
32-byte `Report::session_key` for the application. The existing `flow`
entry points retain classic behavior. Selection is local and mismatches
abort. Never retry automatically in classic mode. The experiment covers
login only and exposes no re-proof session.

## Four messages

[EDHOC](https://www.rfc-editor.org/rfc/rfc9528.html) method 3, suite 2,
its key schedule and lakers stay unchanged. Each extension is one critical
EAD item with one minimally encoded CBOR byte string. All new labels are
local placeholders.

1. The device sends ordinary message_1.
2. The gateway generates a fresh [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final)
   key pair using the OS RNG. EAD_2 (label 20) contains the owner-signed
   policy followed by the 1,184-byte encapsulation key EK. The owner signs
   only the policy. MAC_2 authenticates the whole item. Fresh keys limit
   exposure from later gateway compromise at the cost of key generation
   per attempt, even for unauthenticated clients.
3. After the usual policy, gateway, MAC, minimum-set and version checks,
   the device checks EK by decoding and re-encoding it, then encapsulates
   to obtain ciphertext CT and secret K. EAD_3 (label 21) contains the
   role proof followed by the 1,088-byte CT. The gateway checks MAC_3,
   enrollment and revocation before decapsulation and proof verification.
   Fixed suffix sizes and exact policy and proof lengths delimit the fields.
4. Only successful admission triggers ordinary message_4. The gateway
   derives the application key after sending it and the device after
   verifying it. Message_4 provides no independent hybrid key confirmation.

## Binding and key derivation

H denotes SHA-256. HKDF uses SHA-256, takes salt, input key material and
info in that order, and returns 32 bytes. Strings are ASCII without NUL.
The EDHOC identifier D uses the existing length-prefixed session hash.

```text
D = role_proof::session_id(message_1, message_2)
M = H("ZK-ARCHE ML-KEM-768 v1" || EK || CT)
B = H("ZK-ARCHE E4b v1" || D || M)
proof_sid = HKDF(B, K, "E4b proof v1")
E = EDHOC_Exporter(20, "ZK-ARCHE E4b exporter v1", 32)
session_key = HKDF(B, E || K, "E4b application v1")
```

The proof uses proof_sid and CRED_I. ML-KEM implicit rejection can return
a substitute secret. A proof generated with a different secret will then
fail even if the ciphertext arrived inside an authenticated message.

## Fitting the 2,048-byte buffer

Through 14 roles the ordinary 64-byte-per-role proof fits next to the ML-KEM-768 ciphertext. At 15 roles the proof
and ciphertext alone reach 2,048 bytes, and at 16 they exceed it, so the PQ variant **refuses** policies larger than
`MAX_PQ_ROLES` = 14 (`ProofError::BadPolicy`). The classic, non-PQ path still supports 16 roles.

An earlier draft of this experiment substituted a different, compact OR proof (128-bit XOR challenges) for 15-16
roles. It was removed on December 27: it was not covered by the privacy argument, the C port, the shared test
vectors or the ProVerif model, and the paper uses only reviewed constructions.

## Security scope

The intended benefit is confidentiality of application traffic recorded
today if a future quantum attacker recovers the classical exporter.
This assumes authenticated peers during login, continued secrecy of K,
secure HKDF extraction and suitable application encryption. The ephemeral
decapsulation key is discarded. No guarantee covers all memory copies,
endpoint compromise, side channels or active quantum attackers.
The combiner is experimental and lacks a formal review.

Message_3 still encrypts the device identity under EDHOC's classical ECDH
schedule. Later recovery of those keys can expose the identity. Protecting
it would require additional protection in place before message_3 is
encrypted. Authentication, owner signatures and role-proof soundness
remain classical. Related IETF work includes draft-ietf-lake-pqsuites and
draft-ietf-lake-authkem-edhoc. This experiment defines its own wire format.

## Host measurement

Run from the project root with a release build.

```sh
cargo test --release --test pq -- --ignored --exact pq_bench --nocapture | grep -E '^[24],'
```

Headerless CSV columns in order are roles, iteration, added message_2
bytes, added message_3 bytes, keygen ns, encapsulate ns, decapsulate ns,
classic login ns and PQ login ns. Sizes exclude transport framing and
include CBOR length changes. KEM timers cover the individual library calls.
Login time is the device's elapsed time from setup through message_4 and
key derivation, including in-process channel scheduling. Each pair runs
classic then PQ with the same signed fixture and credentials by reference.
One warm-up pair per size precedes ten recorded pairs. These host samples
do not estimate radio or embedded performance.
