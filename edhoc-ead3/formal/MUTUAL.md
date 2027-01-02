# Device-to-device (mutual) login in ProVerif 2.05

These files extend the admission-login models (see [README.md](README.md)) to the mutual login in `src/flow.rs` (`run_peer_initiator` / `run_peer_responder`, `EAD_LABEL_PEER_PROOF = 24`, `honest_peer_prover`, `PeerCheck`). They check symbolic properties with ideal primitives. They give no computational, statistical, implementation or timing guarantees. The files `zkarche.pv`, `zkarche_privacy.pv`, their variants and `gen_variants.sh` were not changed.

| File | What it is |
| --- | --- |
| `zkarche_mutual.pv` | Mutual login, correspondence and secrecy queries |
| `zkarche_mutual_privacy.pv` | Responder role privacy, diff-equivalence |
| `gen_mutual_variants.sh` | Generates every file below from the two models; each change sits on a line marked `(*REC_PIN*)`, `(*PEER_CHECK*)` or `(*PROOF_R*)`, or is the blind `bD` |
| `zkarche_mutual_broken_nopeercheck.pv` | Initiator does not verify the EAD_4 proof |
| `zkarche_mutual_broken_nocredr.pv` | EAD_4 proof bound to CRED_I (the EAD_3 context) in place of the responder's CRED_R; record pin kept |
| `zkarche_mutual_broken_norecpin.pv` | Initiator takes the commitment from any owner-signed record, not the one for the authenticated CRED_R; proof still bound to CRED_R |
| `zkarche_mutual_broken_nocredr_norecpin.pv` | Both of the previous two changes |
| `zkarche_mutual_fix_noself.pv` | Candidate fix, **not in `src/`**: initiator aborts if CRED_R = CRED_I |
| `zkarche_mutual_privacy_broken_noblind.pv` | Responder commitment without a blind |

## What the mutual model adds

Message flow, primitives and attacker are those of `zkarche.pv`. Every enrolled device runs as initiator and as responder, unboundedly often. Each device has one owner-signed record `(cred, commit(role, blind))` and one owner-signed policy naming its own credential as the responder (`policy.gateway = gateway_id(CRED_R)` in the code), sent in EAD_2 and covered by MAC_2.

- The responder verifies the initiator's record, MAC_3 and EAD_3 proof exactly as the admission gateway does. Then it makes `zkp(role_R, blind_R, R, sid, CRED_R)` (`(*PROOF_R*)`), the idealized counterpart of `honest_peer_prover`, with the same `sid = h(m1, m2)` and the roles of the policy it sent. This proof goes in message_4 under AEAD with K_4 and TH_4, standing in for EAD_4 inside EDHOC's message_4. The responder also publishes the proof, so the attacker always has it.
- The initiator decrypts message_4, takes an owner-signed record from the network, requires that its credential equal the CRED_R that MAC_2 authenticated (`(*REC_PIN*)`, the `pc.record.cred_i != cred_r_bytes` check) and verifies the proof against that record's commitment, the EAD_2 policy roles, `sid` and CRED_R (`(*PEER_CHECK*)`, `role_proof::verify`).
- The idealized proof context has no initiator/responder label. This matches `role_proof::challenge`, which hashes the DST, `sid`, `device_cred`, the commitment, the policy and the commitments of the proof, and nothing that says which side made the proof.

Devices: HA (role A) and HC (role C) are honest. SP (role A) has a leaked EDHOC static key but a secret role opening. CR (role C) has both leaked. Policies: HA and SP list A/B, HC lists B/C, and the owner signs an A/B policy for CR, which excludes CR's own role. HA, HC and SP run both sides. The attacker plays CR and, with SP's key, can also impersonate SP.

## Queries

| Id | Property | Query shape |
| --- | --- | --- |
| M0 | Sanity: both sides complete (expected false = reachable) | `not event(RespAccept)`, `not event(IniAcceptPeer)` |
| Ma1 | (a) Initiator accepts a responder under `rs(a,z)` only if the owner enrolled that CRED_R with a or z | `IniAcceptPeer(ci,cr,s,rs(a,z)) ==> Enrolled(cr,a) \|\| Enrolled(cr,z)` |
| Ma2 | (a) Injective agreement with the responder run that sent message_4 | `inj IniAcceptPeer(ci,cr,s,rr) ==> inj RespSent(cr,ci,s,rr) \|\| CorruptDev(cr)` |
| Ma3 | (a) Responder proof binding, except a self-session | `IniAcceptPeer ==> RespProves(cr,ci,rr,s) \|\| LeakRole(cr) \|\| ci = cr` |
| Ma4 | (a) The accepted responder admitted this initiator in this session | `IniAcceptPeer ==> RespAccept(ci,cr,s,rr) \|\| CorruptDev(cr)` |
| Mb1–Mb5 | (b) The five admission properties Q1a, Q1b, Q2, Q3a, Q3b of `zkarche.pv`, with the responder in the gateway's place | as in `zkarche.pv` |
| Mc | (c) No reflection: a proof term that a device CRED_X sent as EAD_3 is accepted as the EAD_4 proof of CRED_R only if CRED_X = CRED_R | `PeerProofOk(ci,cr,p) && Ead3Proof(cx,p) ==> cx = cr` |
| Mc_strict | (c) Ma3 without the self-session exception | `IniAcceptPeer ==> RespProves(cr,ci,rr,s) \|\| LeakRole(cr)` |
| Md | (d) Exporter secrecy at each end unless the peer's EDHOC key leaked | as Q4 in `zkarche.pv` |

## Results

Logs, timings, `summary.txt` and `SHA256SUMS` are in [`results/formal/2027-01-01_mutual/`](../results/formal/2027-01-01_mutual/). The host was shared with other jobs, so wall times are inflated.

### `zkarche_mutual.pv`: exit 0, 3511 s

| Id | Saved output |
| --- | --- |
| M0 resp | `RESULT not event(RespAccept(ci,cr,s,rr_6)) is false.` |
| M0 init | `RESULT not event(IniAcceptPeer(ci,cr,s,rr_6)) is false.` |
| Ma1 | `RESULT event(IniAcceptPeer(ci,cr,s,rs(a,z))) ==> event(Enrolled(cr,a)) \|\| event(Enrolled(cr,z)) is true.` |
| Ma2 | `RESULT inj-event(IniAcceptPeer(ci,cr,s,rr_6)) ==> inj-event(RespSent(cr,ci,s,rr_6)) \|\| event(CorruptDev(cr)) is true.` |
| Ma3 | `RESULT event(IniAcceptPeer(ci,cr,s,rr_6)) ==> event(RespProves(cr,ci,rr_6,s)) \|\| event(LeakRole(cr)) \|\| ci = cr is true.` |
| Ma4 | `RESULT event(IniAcceptPeer(ci,cr,s,rr_6)) ==> event(RespAccept(ci,cr,s,rr_6)) \|\| event(CorruptDev(cr)) is true.` |
| Mb1 | `RESULT event(RespAccept(ci,cr,s,rs(a,z))) ==> event(Enrolled(ci,a)) \|\| event(Enrolled(ci,z)) is true.` |
| Mb2 | `RESULT inj-event(RespAccept(ci,cr,s,rr_6)) ==> inj-event(IniSent(ci,cr,s,rr_6)) \|\| event(CorruptDev(ci)) is true.` |
| Mb3 | `RESULT event(RespAccept(ci,cr,s,rr_6)) ==> event(IniProves(ci,cr,rr_6,v_3,s)) \|\| event(LeakRole(ci)) is true.` |
| Mb4 | `RESULT event(IniProves(ci,cr,rr_6,v_3,s)) ==> event(PolicySigned(cr,rr_6,v_3)) is true.` |
| Mb5 | `RESULT event(IniProves(ci,cr,rr_6,v_3,s)) ==> event(RespM2(cr,s,rr_6)) \|\| event(CorruptDev(cr)) is true.` |
| Mc | `RESULT event(PeerProofOk(ci,cr,p)) && event(Ead3Proof(cx,p)) ==> cx = cr is true.` |
| Mc_strict | `RESULT event(IniAcceptPeer(ci,cr,s,rr_6)) ==> event(RespProves(cr,ci,rr_6,s)) \|\| event(LeakRole(cr)) is false.` |
| Md init | `RESULT event(IniKey(ci,cr,s,k)) && attacker(k) ==> event(CorruptDev(cr)) is true.` |
| Md resp | `RESULT event(RespKey(ci,cr,s,k)) && attacker(k) ==> event(CorruptDev(ci)) is true.` |

**Finding: self-session reflection (Mc_strict false).** In the trace the attacker holds SP's EDHOC static key but not its role opening. It plays the responder "SP" to the honest initiator SP, reads SP's EAD_3 proof `zkp(rA,bSP,rs(rA,rB),sid,cSP)` from message_3 and sends it back as EAD_4. Because CRED_I = CRED_R and the proof context has no initiator/responder label, the proof verifies. SP then accepts a peer that never proved a role. This happens only when a device is led to log in to its own credential and that credential's EDHOC key has leaked. The code does not reject CRED_R = CRED_I unless the initiator pins a different CRED_R in `cfg.cred_r`. Two fixes are possible: the initiator refuses CRED_R = CRED_I, or the challenge adds a direction label. The first is modelled in `zkarche_mutual_fix_noself.pv`, where Mc_strict is true. Neither fix is in `src/`.

### Variants (verdict vector in query order M0r M0i Ma1 Ma2 Ma3 Ma4 Mb1–Mb5 Mc Mc_strict Md Md)

| File | Exit, wall | Verdicts | Changed relative to `zkarche_mutual.pv` |
| --- | --- | --- | --- |
| `zkarche_mutual_broken_nopeercheck.pv` | 0, 3031 s | F F **F** T **F** T T T T T T **F** F T T | Ma1, Ma3 and Mc become false |
| `zkarche_mutual_broken_nocredr.pv` | 0, 4098 s | F F T T T T T T T T T T F T T | none: the record pin still selects the responder's commitment |
| `zkarche_mutual_broken_norecpin.pv` | 0, 4064 s | F F T T T T T T T T T T F T T | none: the proof is still bound to CRED_R |
| `zkarche_mutual_broken_nocredr_norecpin.pv` | 0, 4184 s | F F **F** T **F** T T T T T T **F** F T T | Ma1, Ma3 and Mc become false. Trace: attacker as responder CR (role C) returns initiator SP's EAD_3 proof with SP's own record, and SP accepts CR under A/B |
| `zkarche_mutual_fix_noself.pv` | 0, 3551 s | F F T T T T T T T T T T **T** T T | Mc_strict becomes true |

Ma2 and Ma4 stay true in every variant because the EDHOC message_4 AEAD alone authenticates the responder. Binding EAD_4 to CRED_R and pinning the record to CRED_R are redundant in the symbolic model: removing either one alone breaks nothing, and removing both allows cross-device reflection.

### Privacy

| File | Result |
| --- | --- |
| `zkarche_mutual_privacy.pv` | **No verdict.** Still saturating after 2 h 50 min (over 139k clauses, about 11 GB) when this was written. The partial log is saved as `zkarche_mutual_privacy.pv.partial_no_result.out`. |
| `zkarche_mutual_privacy_broken_noblind.pv` | `RESULT Observational equivalence cannot be proved.` after `A trace has been found.` The attacker compares `commit(rA,empty)` with the commitment in D's public record. Stopped by hand after the RESULT (382 s), while ProVerif was looking for simplified processes. |

Smaller responder-only configurations also did not finish during the session. One has a fully corrupted initiator X, with and without publishing EAD_4. Another has only an honest initiator. They are queued to run one after another once the full run ends, with output in `results/formal/2027-01-01_mutual/privacy_candidates_queued/`. Responder role privacy is therefore **not established** by these runs. Only the negative control has a result.

## Abstractions and limits

- Same as `zkarche.pv`: DH with the commutation equation only, free hash/KDF/MAC, ideal non-malleable encryption for CIPHERTEXT_2, ideal AEAD for messages 3 and 4, credentials as public DH values, no wire formats, connection identifiers, negotiation, errors or detailed key schedule. EAD_4 is modelled as the whole plaintext of message_4.
- The commitment and the NIZK are opaque constructors with a verification rule that needs the matching opening, membership in the set and the same public inputs. This assumes soundness, zero knowledge and Fiat–Shamir binding of the real OR-proof; it does not prove them.
- Two roles per policy, one policy per device, one version, fixed enrolments and fixed disclosures at setup. No version store, rollback, revocation, k_min, expiry or owner-id check is modelled (one owner). `PeerCheck` is a preconfigured record in the code; the model lets the attacker offer any owner-signed record and relies on the record pin, which is at least as strong for the attacker.
- The post-quantum variant (`pq::Exchange`) and re-proofs are not modelled.
- The privacy model is a symbolic sanity check of the protocol glue only, like `zkarche_privacy.pv`. It does not establish the paper's statistical theorem, and it does not hide membership when policies separate roles.
