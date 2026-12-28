# ZK-ARCHE as a zero-knowledge layer for EDHOC: design

Status: design for the SMARTCOMP 2027 paper (submission January 24, 2027). Written 2026-12-27 from a conversation with
the author; calls marked *(builder's call)* or *(Claude's call)* were not decided by the author.

## 1. Intent

**Framing (author's decision): ZK-ARCHE is to EDHOC what Tailscale is to WireGuard.** EDHOC (RFC 9528) stays the
login and key exchange, unchanged. ZK-ARCHE adds the layer above it that makes logins automatic, private and
breach-proof:

| Tailscale world | ZK-ARCHE world |
|---|---|
| WireGuard: the secure tunnel | EDHOC: the secure login |
| Coordination server: hands out public keys and access rules | Owner-signed records and policies, served by an untrusted coordination service |
| Private keys never leave the device | Role secrets never leave the device; no gateway or online service holds anything worth stealing |
| A device joins and just works | An enrolled device is admitted by any gateway of its owner's network, with no per-gateway setup |

**Why (author's words):** a better way to protect IoT devices against weak-authentication attacks, by *proving a
secret with zero knowledge instead of storing it*, light enough to run on IoT devices. Inspired by Zhong, Hovanes and
Guin (GLSVLSI 2023: PUF + zk-SNARK device authentication; 232.7 ms to prove on a Pi 4, trusted setup) and ZPiE
(Salleras and Daza, 2021: zk-SNARKs on embedded devices).

**The claims the paper should support:**
1. **Nothing to steal.** Gateways and the coordination service hold only public keys, perfectly hiding role
   commitments and owner signatures. Stealing their data allows no impersonation and reveals no role, ever.
2. **Inside a standard login.** The role proof rides in EDHOC's EAD_3; no extra round trip.
3. **Everlasting role privacy.** A gateway learns only "role is in the allowed set", now and after any future
   cryptanalysis (draft argument: `docs/role-privacy.md`).
4. **Light enough for a microcontroller.** Shown with measurements on an ESP32-S3.

## 2. Goals, non-goals, anti-goals

**Goals (by January 25):**
- G1. Owner signatures: owner-signed device records, network policies and a revocation list, checked by gateways and
  devices (fixes S2 in `PAPER-PLAN.md`).
- G2. The device side of the login running on an ESP32-S3, measured.
- G3. Fair measurements on the Raspberry Pi 3B+ and Pi 5.
- G4. A comparison with BBS and/or a keyed-verification anonymous credential (KVAC) on the Pis.
- G5. The paper: 8 pages, every number traceable to a raw file by a script.
- G6. A ProVerif model of the new flow (policy in EAD_2 bound to the gateway, proof in EAD_3).
- G7. ZK-ARCHE v2 re-measured fairly as a third baseline (after the R2 and R4–R7 script fixes in `PAPER-PLAN.md`).
- G8. An ML-KEM-768 variant, measured (E4b). The construction is the builder's, carried in EAD items so EDHOC itself
  stays unchanged, and must be labelled experimental with a stated security argument.
- G9. The device side in **both Rust and C** (C with libsodium on ESP-IDF), agreeing byte for byte on shared test
  vectors (the plan's claim 4).

**Priority (author's decision): G1–G4 are all must-haves, and G6–G9 are all in scope.** There is no agreed cut order.
*(Claude's suggestion, not agreed:)* if the January 12 checkpoint is missed, G8 then G7 slip first.

**Non-goals (for this paper; future work):**
- Hardware fingerprints (PUFs), quantum-safe soundness, a standard post-quantum EDHOC suite (only G8's experiment).
- NAT traversal, relays, discovery: devices reach gateways directly over IP.
- Devices meeting gateways of a *different* owner (cross-owner federation).
- An append-only transparency log of enrollments; several-party (k-of-n) enrollment.
- Hiding the device's identity from the gateway (the gateway still learns which device, by kid).
- Production hardening and a C gateway (only the device side is ported), IANA registration of the EAD label.

**Anti-goals (a failure even if it works):**
- Any secret stored on a gateway or the coordination service, including a shared MAC key (that would turn us into
  KVAC's trust model).
- Any change to EDHOC itself beyond what EAD allows; any extra round trip.
- Any number in the paper that isn't produced by a script from a saved raw file; reusing capstone numbers.
- A gateway able to learn a role by choosing its own allowed set (see §4.4).
- Claiming more than the evidence: "everlasting" covers role privacy only; soundness is classical.

## 3. Constraints

- Hardware: Raspberry Pi 3B+ (`zk-arche-3`), Pi 5 (`zk-arche-5`), a **Seeed XIAO ESP32S3 Plus** (ESP32-S3R8, 8 MB
  PSRAM, 16 MB flash, per Seeed's documentation), this laptop (i7-6770HQ). No Pi 4. A USB power meter isn't confirmed: **energy is reported only if measured**, never estimated.
- **All devices measured over Wi-Fi (author's decision, December 27): no network cables.** Ping is recorded before
  every run and reported, and the paper says so. Still needed: the 5 V 2.5 A supply for the Pi 3B+ and the CPU
  governor fixed to `performance`.
- Code: Rust, extending `edhoc-ead3/` (lakers 0.8.0 + patch, curve25519-dalek). `rust/` and `c/` in the repository
  stay untouched (legacy). Work goes on branch `smartcomp-2027/edhoc-ead3` (PR #28); nothing merges to `dev` or
  `main` without the author's OK.
- The repository is public. The RFC 9529 test keys are fine for measurements only.
- Every AI use is logged in `AI-USE.md` (IEEE disclosure).
- Dates: go/no-go January 3; real Pi results for E1–E4 by January 12 or fall back to a workshop paper; submit
  January 24.

## 4. Design (decided parts)

### 4.1 Parties

| Party | Run by | Holds | Learns |
|---|---|---|---|
| **Owner** (author's decision) | The organisation that owns the devices, e.g. a hospital's security officer | An offline Ed25519 signing key *(Claude's call: Ed25519)* | A device's role, only while enrolling it |
| **Coordination service** | Anyone, including an outside company | Owner-signed records, policies and the revocation list (all public) | Nothing secret |
| **Gateway** | A network operator | Its EDHOC key; public, owner-signed data fetched from the coordination service | That an enrolled device of this owner is allowed; which device (kid) |
| **Device** | Owner | Its EDHOC key, its role `r` and blind `b`, the owner's public key | — |

### 4.2 Enrollment (once per device, offline)

1. The owner picks the device's role `r` and draws a fresh blind `b` (independent of every other key) and computes
   `C = r*G + b*H` (existing `role_proof::enroll`).
2. The owner signs a **device record**: `(owner id, device CRED_I, C, not-after date, record version)`.
3. `(r, b)`, the owner's public key and the device's EDHOC key go to the device. The owner keeps **only** the signed
   record (public) and deletes `r` and `b`. Claim 1 holds for the owner's storage too.

### 4.3 Publishing

The coordination service serves three kinds of owner-signed objects: device records, **network policies**
`(owner id, network id, gateway CRED_R(s), ordered role list, version, not-after)`, and a **revocation list**
`(owner id, sequence number, revoked kids, issued-at)`. It can withhold or delay them, never forge them.

### 4.4 Login (EDHOC, unchanged, with two EAD items)

1. message_1 as today.
2. message_2 carries **EAD_2: the gateway's owner-signed network policy** *(Claude's call: in EAD_2, so a device
   needs no prior contact with that gateway)*. The device checks the owner's signature and expiry. It refuses
   policies with fewer than `k_min` roles, a device setting (*builder's call* for the default; the paper must state
   it). This stops a gateway from probing a role with a one-role policy; it can only use sets the owner approved.
   *(Claude's call, after review:)* the policy names the gateway's EDHOC credential, and the device accepts it
   only if that matches the CRED_R that message_2 authenticated. This is also how a device comes to trust a gateway
   it has never met: the owner vouched for it. Each gateway has **one** current policy. The device keeps, in flash,
   the highest policy version seen per network and refuses older ones, so a gateway can neither replay another
   network's policy nor rotate through several to narrow down a role. What remains, and the paper must say so: each
   admission or refusal reveals membership in that owner-approved set.
   *(Claude's call: time.)* Devices don't check dates (an ESP32-S3 has no trustworthy clock); they rely on the
   version numbers above. Gateways, which have clocks, check not-after dates and the revocation list's age.
3. message_3 carries **EAD_3: the role proof** for that policy, as in the current prototype (bound to
   SHA-256(m1, m2) and CRED_I; checked only after MAC_3).
4. *(Claude's call: records are fetched ahead.)* Gateways fetch device records and the revocation list from the
   coordination service and check owner signatures when they sync, not per login. "No per-gateway setup" means no
   manual setup; the sync is automatic. message_3 carries only the proof (lakers allows one EAD item per message).
   At login the gateway checks, in order: MAC_3; that the cached device record is unexpired; the kid is not revoked
   (revocation list no older than a gateway setting); the role proof against `C` and the policy it sent. Then
   message_4.

### 4.4a As implemented for G1 (implementation decisions; *(builder's call)* unless noted)

Where the code differs from, or pins down, the text above:

- **One gateway per policy.** A policy names a single gateway by `SHA-256(CRED_R)` (full 32 bytes),
  not a list of CRED_Rs (§4.3 said "gateway CRED_R(s)"). A network with several gateways gets one
  policy per gateway. Policy size: `131 + 8n` bytes (n roles), so 147 B for 2 roles and 259 B for 16.
- **EAD_2 label 22** (critical), because 23 is already EAD_3's placeholder. Not registered.
- **Encodings:** fixed binary layout, not CBOR: `kind || format || fields || Ed25519 signature`,
  signature over a domain tag plus the exact bytes; strict decoding (see `src/owner.rs`). The owner
  id is 8 bytes derived from the owner's public key (a label only; every check uses the full key).
- **At most 16 roles per policy** (`MAX_POLICY_ROLES`), which keeps message_2 at 309 B and
  message_3 at 1049 B. message_2 then exceeds 255 bytes, so the lakers patch now also covers
  message_2 (2-byte CBOR length, the KEYSTREAM_2 length in the KDF info, strict parsing, and an
  error instead of a mis-encoding when message_2 would not fit).
- **Version store:** keyed by (owner, network). The device records a policy's version as soon as
  it has checked the policy (after MAC_2, before proving), not when the login succeeds, so a
  gateway that aborts after seeing a proof can't then fall back to an older policy. Equal versions
  are accepted (several gateways of one network may share a version; the owner should give them
  the same role list).
- **k_min default 2** (`DEFAULT_K_MIN`); the size sweeps and tests set it to 1 to include the
  1-role case. The paper must state the value used.
- **Gateways:** device records are verified and checked unexpired when inserted (sync); a record
  for an enrolled kid is replaced only by a higher version. A revocation list is accepted only with
  a higher sequence number and an issued-at at most 300 s in the gateway's future. At login, after
  MAC_3: record unexpired, then (if the gateway sets a maximum age) a fresh enough list must be
  present, then the kid is not revoked, then the proof. A gateway also refuses to load or send a
  policy that is expired or names another gateway.
- **A gateway never met before:** a device configured without CRED_R accepts CRED_R by value in
  message_2 only when the owner-signed policy names it (checked before MAC_2 is verified under it).
  Default remains CRED_R by reference, known in advance.
- **Baseline:** a plain-EDHOC gateway admits devices from an unsigned credential list
  (`Registry::insert_plain`); plain EDHOC has no owner. The same gateway code with signed records
  and no policy also runs plain EDHOC.
- Not done here: the coordination service's fetching (files are passed on the command line),
  a policy carried with "EAD_3 only" (the E1 row "+ EAD_3 only" can only be obtained from an older
  commit now).

### 4.4b On-demand re-proof (after login; *(builder's call)* unless noted)

Inspired by Zhong et al.'s on-demand device authentication (author's choice, December 27). After message_4 the
gateway can, at any time and as often as it likes, ask the admitted device for a **fresh** role proof over the
established session, with no new handshake. Purpose: notice when the party at the other end of an admitted session
no longer holds the role secret `(r, b)`, e.g. the session was moved to other hardware after login.

- **Keys.** Both ends call the EDHOC exporter once, after message_4, with label **21** (placeholder, not registered;
  RFC 9528 §10.1; lakers encodes exporter labels as one byte, so 0..=23; label 0 is only used for the 16-byte test
  exporter in the reports) and context `"ZK-ARCHE re-proof v1"`, length 64. The first 32 bytes are an HMAC-SHA256 key
  `k`, the last 32 a secret **binder** `β`. Derived after the login's clock stops, so login timings don't change.
  HMAC-SHA256 is written over `sha2` (no new dependency). Keys are overwritten with zeros (volatile writes) when the
  session is dropped; the `zeroize` crate is not a direct dependency, so this is best effort.
- **Messages** (over the same `Channel`, same 2-byte framing):

  | | Bytes | Content |
  |---|---|---|
  | REPROVE_REQ | 73 | `0x01 ‖ counter (u64 BE) ‖ nonce_g (32, random) ‖ HMAC(k, previous fields)` |
  | REPROVE_RESP | 41 + 64n | `0x02 ‖ counter ‖ proof (64n) ‖ HMAC(k, previous fields ‖ nonce_g)` |

- **Session id of a re-proof:** `sid' = SHA-256(len-prefixed: "ZK-ARCHE re-proof sid v1", sid, β, counter,
  nonce_g)` with `sid = SHA-256(m1, m2)` the login's. The proof is `role_proof::prove` unchanged, with context
  `(sid', CRED_I)`, for the **same owner-signed policy the device accepted at login** (kept in the device's session;
  the gateway cannot send a new set at re-proof time, so the version and `k_min` checks of §4.4 still cover it).
- **Device:** checks the length, type and tag, then that the counter is **strictly greater** than any it has
  answered in this session (recorded before proving), then proves. A refused request gets no answer.
- **Gateway:** counter starts at 1 and increases by one per request; one request is pending at a time (a new
  request abandons the old one). It checks the response's length and type, the tag (which also covers `nonce_g`),
  that the counter equals the pending one, then the proof against the device's commitment from its signed record and
  the policy it sent at login. Any failure: the caller should end the session (the code returns an error; it does
  not tear the session down itself).
- **Replays:** an old response fails the tag (its nonce is not the pending one) or the counter check; a response from
  another session fails the tag (other `k`); even re-tagged by someone holding `k`, a proof made for another
  `(counter, nonce)`, another session or the login itself fails because `sid'` differs (all tested in
  `tests/flow.rs`).
- **API:** `run_initiator_session` / `run_responder_session` return the login report plus a `DeviceSession` /
  `GatewaySession`; `gateway_reprove(&mut ch, &mut gw)` and `device_answer_reprove(&mut ch, &mut dev, &claim)` run
  one exchange. `GatewaySession::request` / `check_response` and `DeviceSession::answer` are the same steps without
  a channel. `run_initiator` / `run_responder` are unchanged. A plain-EDHOC session refuses re-proofs.
- **Measurements:** `zkead serve|connect --reprove K --reprove-csv FILE` (same K on both ends; one row per re-proof
  in a separate CSV, so the login CSV's columns are unchanged) and `zkead reprove-bench` (in-process round trip per
  set size, raw rows).

What it does and does not show, for the paper:
- It shows that whoever holds this session's keys **also holds `(r, b)` now**. It detects a substitute that has the
  session keys (or the device's EDHOC key) but not the role secret: tested by answering with another enrollment's
  secret, which the gateway rejects against the enrolled commitment.
- It does **not** detect a full clone that copied `(r, b)` too; that needs keys that can't be read out (the
  ESP32-S3 anti-cloning work, a separate item). It does not hide the counter, nonce or proof length from a passive
  observer: the re-proof messages are authenticated but **not encrypted** in this prototype (a deployment would carry
  them inside OSCORE). An observer cannot check a re-proof against public device records, because `sid'` contains
  the secret binder; that protection is only as durable as EDHOC's key exchange.
- Role privacy is unchanged (`docs/role-privacy.md`, note on re-proofs): each re-proof is another proof for a set the
  device already proved membership in, with fresh randomness.
- Cost: one prove on the device and one verify on the gateway per re-proof, 73 + 41 + 64n bytes, one round trip.
  The login itself still has no extra round trip (anti-goal in §2); a re-proof is an optional exchange after it,
  at the gateway's initiative.

### 4.5 Device side on the ESP32-S3

The device runs the EDHOC initiator, owner-signature verification and the prover, over Wi-Fi to a gateway on a Pi or
the laptop. **Both routes (author's decision):** Rust with the Espressif toolchain (std on ESP-IDF, reusing `lakers`
and `curve25519-dalek`), and C with libsodium (ristretto255) on ESP-IDF. Both talk to the same Rust gateway and must
produce identical proofs from shared test vectors (G9). The author approved installing the toolchains.

## 5. Evaluation (maps to `PAPER-PLAN.md` §6)

Every configuration: same build flags, warm-up, shuffled order, raw per-run rows plus machine metadata
(`scripts/run_local.sh` pattern). Report median, 95th percentile and a confidence interval.

| ID | What | Where |
|---|---|---|
| E1 | Message sizes per EDHOC message: plain EDHOC; + EAD_3 only; + EAD_2 policy + EAD_3; for 2, 4, 8, 16 roles | any (deterministic) |
| E2 | Device-side costs: prove, owner-signature check, full initiator; RAM high-water mark and code size on the ESP32-S3 | ESP32-S3, Pi 3B+, Pi 5 |
| E3 | Full logins, ≥1,000 per configuration, over Ethernet (Pis) and Wi-Fi (ESP32-S3), ping recorded per run | Pis, ESP32-S3 |
| E4 | Cost of privacy: plain EDHOC vs EDHOC + role proof, by number of roles | all |
| E5 | Gateway load: verification time with 10 to 10,000 enrolled devices and a revocation list | laptop or Pi 5 |
| E11 | **Breach test**: dump everything a gateway and the coordination service hold; show (by construction and by an attempted login with that data) that it neither logs in nor reveals roles | laptop |
| E9 | BBS (and KVAC if a usable library exists) prove/verify time and proof size for a comparable statement, on the Pis | Pi 3B+, Pi 5 |
| E4b | ML-KEM-768 variant (G8): added bytes and device time | ESP32-S3, Pis |
| E7 | ZK-ARCHE v2 (G7), same network and settings as the rest | Pis |
| E10 | Rust and C device sides agree on shared vectors (G9); C timings next to Rust | ESP32-S3 |
| E8 | Energy, only with a real meter | optional |

## 6. Left to the builder

- Encodings of records, policies and the revocation list (signature over exact bytes; CBOR or a fixed layout). *Done: fixed layout, §4.4a.*
- The EAD label for EAD_2 (placeholder like 23; lakers supports labels 0–23 only). *Done: 22, §4.4a.*
- How gateways fetch from the coordination service (a static HTTP directory is enough).
- Which BBS/KVAC libraries, and how to make the compared statement fair; if none is usable, say so in the paper.
- How to measure RAM and code size on the ESP32-S3.
- Test design, following the existing suite (21 tests) and the "raw CSV only" rule.

## 7. Known risks

- KVAC may already give pairing-free, statistical-privacy, set-membership presentations (eprint 2025/2156). Our
  difference is structural: no secret at the verifier, and the EDHOC integration. Read it before January 3.
- The Rust toolchain for the ESP32-S3 (Xtensa) may cost days; the C fallback exists for that reason.
- lakers' buffers were enlarged for long EAD_3 items; on the ESP32-S3 the 2-kB buffers and stack use must fit.
- Owner-signed policies in EAD_2 add bytes to message_2 (about 8 bytes per role plus a 64-byte signature, to be measured). *Measured: EAD_2 is 142 B for 1 role to 263 B for 16; `zkead sizes`.*
