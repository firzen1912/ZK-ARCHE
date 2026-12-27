# edhoc-ead3: ZK-ARCHE role proof inside EDHOC

Research prototype for the SMARTCOMP 2027 paper. A device logs in with standard EDHOC
(RFC 9528, method 3, cipher suite 2). The gateway sends its **owner-signed network policy in
EAD_2**; the device checks it and proves in **EAD_3** that its enrolled role is one of the
policy's roles, without saying which. Not production code; not reviewed; not a standard. The EAD
labels (22 for the policy, 23 for the proof) are placeholders, not registered with IANA.

The `rust/` and `c/` folders of this repository hold the legacy ZK-ARCHE v2 implementations.
This folder doesn't change them; it reuses only v2's second generator `H` (same derivation).
Design and decisions: [docs/design.md](docs/design.md) (§4.4a lists how G1 was built; §4.4b the on-demand re-proof).

## Design

| | |
|---|---|
| Owner | An offline Ed25519 key. Signs **device records** (CRED_I, commitment `C`, not-after, version), **network policies** (network id, `SHA-256(CRED_R)` of one gateway, ordered roles, version, not-after) and **revocation lists** (sequence, revoked kids, issued-at). All public; encoding and strict decoding in `src/owner.rs` |
| Enrollment | The owner picks role `r`, a fresh random blind `b` (independent of the device key), signs a record with `C = r*G + b*H` (ristretto255), gives `(r, b)` and its public key to the device, keeps only the record |
| Gateway | Holds only public data: its policy and the device records and revocation list, all signature-checked when loaded. At login, after MAC_3: record unexpired, kid not revoked (optionally: list no older than a setting), then the proof. Has a clock |
| Device | Checks the policy's owner signature, that it names the CRED_R that message_2 authenticated, that its version is not below the highest seen for that network (a small store kept in flash), and that it has at least `k_min` roles (default 2). No date checks (no trustworthy clock). Refuses, sending no message_3, if its role isn't in the set |
| Proof | OR composition (Cramer-Damgard-Schoenmakers) of Schnorr proofs that `C - r_i*G` is a multiple of `H` for some allowed `r_i`. Wire: `c_1..c_n, s_1..s_n`, **64 bytes per allowed role** |
| Binding | Challenge hashes a session id `SHA-256(message_1, message_2)` (which fixes TH_3 given CRED_R, and the policy sent in message_2), CRED_I, `C` and the ordered role list |
| Placement | Policy: EAD_2, critical, inside message_2 (encrypted, covered by MAC_2). Proof: EAD_3, critical, inside message_3 (encrypted, covered by MAC_3). No extra round trip |
| Constant time | Every branch of the prover does the same operations; the true branch is chosen with constant-time selects |

**On-demand re-proof** (design §4.4b): after login, the gateway can ask the admitted device at any
time for a fresh role proof over the same session, without a new handshake (REPROVE_REQ, 73 B;
REPROVE_RESP, 41 + 64n B; HMAC-SHA256 under a key from the EDHOC exporter, label 21, a
placeholder). The proof is for the policy accepted at login and bound to the session, a counter and
the gateway's nonce, so it can't be replayed. It shows that whoever holds the session still holds
the role secret; it can't catch a clone that copied that secret too. Not encrypted in this
prototype (would ride in OSCORE).

A device can also log in to a gateway it has never met: configured without CRED_R, it accepts
CRED_R by value in message_2 only if the owner-signed policy names it.

### Claimed, and the evidence still owed

1. **Role privacy that doesn't depend on a hardness assumption** ("everlasting privacy"): `C` is
   perfectly hiding and the OR proof is perfectly witness-indistinguishable, so a recorded login is
   distributed identically for every allowed role, even for an attacker who later breaks EDHOC's
   key exchange. *Draft written argument: [docs/role-privacy.md](docs/role-privacy.md), not yet
   checked by a person; its Lemma 2 bijection is also run on the real prover by a test.*
2. **Soundness** only against a classical prover (discrete logarithms). A quantum attacker could
   forge live logins; recorded ones still keep the role. Owner signatures (Ed25519) are classical too.
3. **A gateway can't choose the set:** it can only send a policy the owner signed for it, at a
   version not older than the device has seen. Each admission or refusal still reveals membership
   in that owner-approved set.
4. Not hidden: which device it is (the gateway looks it up by kid), and anything later behaviour reveals.
5. Not done: the coordination service (objects are files passed on the command line), a formal
   model, the C version, post-quantum key exchange.
6. Known EDHOC gaps (from review): only one EAD item per message, so EAD padding (RFC 9528
   3.8.1) is rejected rather than ignored; a rejected login closes the connection without an
   EDHOC error message (section 6); up to 16 roles per policy (`MAX_POLICY_ROLES`).

## lakers patch

lakers 0.8.0 (newest release; `main` unchanged here) assumes messages under 256 bytes. It writes
the CBOR length of CIPHERTEXT_3, of the KDF context, of message_2's `G_Y || CIPHERTEXT_2`, and
the KEYSTREAM_2 length in the KDF info in one byte, and its message_2 parser reads only 1-byte
lengths, so a message_3 with a proof for 2 or more roles, or a message_2 with a policy of 16
roles (309 B), is mis-encoded. `lakers-0.8.0-zk-ead3.patch` (applied in `vendor/`) adds the
2-byte forms (0x59, 0x19), accepts only minimal lengths and checks bounds when decoding, returns
an error (instead of mis-encoding) when message_2 would not fit, and adds buffer features sized so
no message up to 2048 bytes can overflow them. The gateway also refuses an oversized message_3
before lakers parses it. lakers' own 63 unit tests (including the RFC 9529 traces) plus 2 added
for the patch pass with default and with the large buffers. Licence: `vendor/LICENSE-lakers.md`
(BSD-3-Clause).

## Use

```sh
cargo test --release                 # owner objects, proof, its privacy bijection, full EDHOC runs, re-proofs
target/release/zkead sizes           # message sizes from real handshakes
target/release/zkead bench           # prove/verify/policy-check times, raw rows
target/release/zkead reprove-bench   # one re-proof round trip per set size, in-process, raw rows
scripts/run_local.sh 1000            # all of the above + loopback TCP, saved with machine details
```

Two machines (for example a Raspberry Pi as the device). All output is raw CSV.

```sh
zkead owner --key owner.key --pub owner.pub                    # owner, offline
zkead enroll --role 2 --secret dev.secret --owner-key owner.key --record dev.record
zkead policy --owner-key owner.key --roles 4 --version 1 --out gw.policy
zkead revoke --owner-key owner.key --sequence 1 --out revoked.bin [--kids 2b,..]
# copy dev.secret and owner.pub to the device; owner.pub, dev.record, gw.policy to the gateway
zkead serve 0.0.0.0:5690 --owner-pub owner.pub --policy gw.policy --record dev.record \
      [--revocations revoked.bin --max-revocation-age 86400] --count 1000 > server.csv
zkead connect <gateway>:5690 --owner-pub owner.pub --secret dev.secret \
      [--k-min 2] [--versions versions.bin] --runs 1000 > client.csv
```

Add `--reprove K --reprove-csv FILE` to both `serve` and `connect` (same K) to have the gateway
ask K re-proofs after each login; one row per re-proof goes to FILE.

Leave out `--policy` (serve) and `--secret` (connect) for plain EDHOC through the same code (the
baseline). `--send-cred value` / `--cred-r none` exercise a gateway the device never met.
The credentials are the public RFC 9529 test keys: fine for measurements, never for deployment.
