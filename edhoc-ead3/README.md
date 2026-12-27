# edhoc-ead3: ZK-ARCHE role proof inside EDHOC

Research prototype for the SMARTCOMP 2027 paper. A device logs in with standard EDHOC
(RFC 9528, method 3, cipher suite 2) and proves in **EAD_3** that its enrolled role is one of the
roles the gateway allows, without saying which. Not production code; not reviewed; not a
standard. The EAD label (23) is a placeholder, not registered with IANA.

The `rust/` and `c/` folders of this repository hold the legacy ZK-ARCHE v2 implementations.
This folder doesn't change them; it reuses only v2's second generator `H` (same derivation).

## Design

| | |
|---|---|
| Enrollment | Authority picks role `r`, a fresh random blind `b` (independent of the device key) and gives the gateway `C = r*G + b*H` (ristretto255) |
| Proof | OR composition (Cramer-Damgard-Schoenmakers) of Schnorr proofs that `C - r_i*G` is a multiple of `H` for some allowed `r_i`. Wire: `c_1..c_n, s_1..s_n`, **64 bytes per allowed role** |
| Binding | Challenge hashes a session id `SHA-256(message_1, message_2)` (which fixes TH_3 given CRED_R), CRED_I, `C` and the ordered role list. No change to the EDHOC library's API is needed |
| Placement | EAD_3, critical, inside message_3: encrypted, and covered by MAC_3. The gateway checks the proof only after MAC_3 verifies, and sends message_4 only if it holds |
| Constant time | Every branch of the prover does the same operations; the true branch is chosen with constant-time selects |

### Claimed, and the evidence still owed

1. **Role privacy that doesn't depend on a hardness assumption** ("everlasting privacy"): `C` is
   perfectly hiding and the OR proof is perfectly witness-indistinguishable, so a recorded login is
   distributed identically for every allowed role, even for an attacker who later breaks EDHOC's
   key exchange. *Draft written argument: [docs/role-privacy.md](docs/role-privacy.md), not yet
   checked by a person; its Lemma 2 bijection is also run on the real prover by a test.*
2. **Soundness** only against a classical prover (discrete logarithms). A quantum attacker could
   forge live logins; recorded ones still keep the role.
3. Not hidden: which device it is (the gateway looks it up by kid), and anything later behaviour reveals.
4. Not done: the authority's signature over `C` (the gateway registry is trusted here), a formal
   model, the C version, post-quantum key exchange.
5. Known EDHOC gaps (from review): only one EAD item per message, so EAD padding (RFC 9528
   3.8.1) is rejected rather than ignored; a rejected login closes the connection without an
   EDHOC error message (section 6); up to 16 roles fit (`MAX_EDHOC_ROLES`).

## lakers patch

lakers 0.8.0 (newest release; `main` unchanged here) assumes messages under 256 bytes: it writes
the CBOR length of CIPHERTEXT_3 and of the KDF context in one byte, so a message_3 with a
proof for 2 or more roles is mis-encoded. `lakers-0.8.0-zk-ead3.patch` (applied in `vendor/`)
adds the 2-byte form (0x59), accepts only minimal lengths and checks bounds when decoding, and
adds buffer features sized so no message_3 up to 2048 bytes can overflow them. The gateway also
refuses an oversized message_3 before lakers parses it.
lakers' own 63 unit tests (including the RFC 9529 traces) pass unpatched, patched, and patched
with the large buffers. Licence: `vendor/LICENSE-lakers.md` (BSD-3-Clause).

## Use

```sh
cargo test --release                 # 21 tests: proof, its privacy bijection, full EDHOC runs
target/release/zkead sizes           # message sizes from real handshakes
target/release/zkead bench           # prove/verify times, raw rows
scripts/run_local.sh 1000            # all of the above + loopback TCP, saved with machine details
```

Two machines (for example a Raspberry Pi as the device):

```sh
zkead enroll --role 2 --secret dev.secret          # prints C; copy dev.secret to the device
zkead serve 0.0.0.0:5690 --roles 4 --commitment <C> --count 1000 > server.csv
zkead connect <gateway>:5690 --roles 4 --secret dev.secret --runs 1000 > client.csv
```

Leave out `--roles` on both sides for plain EDHOC through the same code (the baseline).
The credentials are the public RFC 9529 test keys: fine for measurements, never for deployment.
