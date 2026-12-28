# ZK-ARCHE login in ProVerif 2.05

These models cover the login in [design §4](../docs/design.md) and the session binding in [role privacy §4](../docs/role-privacy.md). They check symbolic properties of a protocol with ideal primitives. They give no computational, statistical, implementation or timing guarantees.

## What the models check

A Dolev–Yao attacker controls the public channel, including delivery of public owner-signed records and policies. A single trusted owner signs a device credential and commitment together, and signs each gateway credential with an ordered pair of roles and a version. The participants run unbounded sessions with fresh ephemeral keys and fixed enrolments.

In `zkarche.pv`, EDHOC method 3 uses ephemeral DH and static DH on both sides. MAC_2 covers the EAD_2 policy. The device checks the MAC, owner signature, gateway credential match and role membership before proving. The EAD_3 proof binds the opening to the ordered role pair, `sid = h((m1,m2))` and `CRED_I`. The session identifier differs from TH_3. The gateway checks the signed record against the presented credential, verifies MAC_3 covering the proof, then verifies the proof before returning message_4. The device checks message_4 before completing. Both models also publish the proof separately, giving the attacker access even without decrypting message_3.

G1 admits A/B and G2 admits B/C. The attacker has the enrolled gateway GX's static key, the static key of device SP (A), and both the static key and opening of CR (C). HA (A) and HC (C) are honest. The events distinguish static-key compromise from opening disclosure. These are fixed disclosures at setup. Q4 checks exporter secrecy at each endpoint subject to its peer-key exception.

### Abstractions and review findings

- DH has the commutation equation on generator powers. Hashes, key derivation and MACs are free functions. Message_2 uses ideal non-malleable encryption in place of XOR. Messages 3 and 4 use ideal AEAD. Credentials are public DH values. The models omit wire formats, connection identifiers, negotiation, errors and detailed key scheduling.
- The commitment and idealised NIZK are opaque constructors. Verification rules require a matching opening, membership and matching public inputs. This assumes the relevant proof properties. It does not establish the security of Pedersen commitments, the OR-proof or Fiat–Shamir.
- Two distinct roles per signed policy and one current policy per gateway are fixed at setup. There is no dynamic minimum-size check, version history, rollback protection, expiry, revocation, network identifier or cache sync. Record verification at login stands in for a preverified cache. The device compares the credential directly after MAC_2 verification. The implementation also describes a by-value path that checks the policy binding before verifying MAC_2.
- Q0's comment overstates the queries. Each negative reachability result marked false witnesses one reachable event. Neither query requires a matched completion by two uncompromised peers. Q2 requires a matching proof event for some version unless the opening leaked. Q3a checks the signed version explicitly.
- Comparison of all four generated files with their respective sources confirmed the intended changes below. The generated preamble overrides the inherited base description. The generator's “one marked line” comment is inaccurate for the session and blind changes. No executable modelling bug was identified, so the models and generator were left unchanged.

### Privacy scope

`zkarche_privacy.pv` is a **symbolic sanity check only**. Its biprocess switches the same device between A and B in both enrolment and proving. G1 uses an owner-signed A/B policy at v1, while GX has B/A at v2 and its static key is public. Both roles qualify everywhere. The device emits a public completion marker after message_4. The model omits the exporter and correspondence events. It checks observational equivalence via diff-equivalence for these choices. It does not hide membership when policies separate roles, or establish the paper's statistical theorem about transcript distributions.

## Reproduce

From `formal/`, use Bash and ProVerif 2.05. Regeneration overwrites all four variants. The loop replaces logs and records each exit status independently.

```bash
bash gen_variants.sh
mkdir -p results
export TMPDIR="$PWD"
for f in *.pv; do
  status=0
  timeout 1800 "$HOME/.local/bin/proverif" "$f" > "results/$f.txt" 2>&1 || status=$?
  echo "$status" > "results/$f.exit"
done
grep -H '^RESULT ' results/*.pv.txt
```

Status 124 records a timeout. A zero exit indicates normal execution regardless of query verdict. The three retained login variant status files use the older spelling `exit 0`. Check for a missing status, truncated output or missing queries before interpreting a run.

## Negative controls

| Variant | Intended change and target | Observed effect relative to its base |
| --- | --- | --- |
| `zkarche_broken_nogwbind.pv` | Skip the equality check between signed and authenticated gateway credentials. Target Q3a. | Q3a became false, as did Q3b, device Q4 and Q6. |
| `zkarche_broken_noproofcheck.pv` | Skip proof verification while retaining record and MAC checks. Target Q1a. | Q1a and Q2 became false. |
| `zkarche_broken_nosid.pv` | Substitute `empty` for the proof session input on both sides. Target Q2. | Only Q2 became false. |
| `zkarche_privacy_broken_noblind.pv` | Replace the fresh blind by public `empty` in both the record and prover. Target observational equivalence. | The expected distinction appears in the trace. ProVerif reports “cannot be proved.” |

In the [no-blind trace](results/zkarche_privacy_broken_noblind.pv.txt), the attacker compares `commit(rA,empty)` with the commitment read from the signed public record. The test differs between the two worlds. The trace supplies the evidence for the distinction. An inconclusive verdict alone would not supply that evidence.

The no-blind run timed out (exit 124) while looking for simplified processes after printing its RESULT. The table preserves that line from the partial log.

## Saved results

Each row quotes one saved RESULT line. Q0 and Q4 each have two queries. File links open the full logs.

### [`zkarche.pv`](results/zkarche.pv.txt) — exit 0

| Query | Saved output |
| --- | --- |
| Q0 gateway | `RESULT not event(GwAccept(ci,cr,s,rr_5)) is false.` |
| Q0 device | `RESULT not event(DevDone(ci,cr,s,rr_5)) is false.` |
| Q1a | `RESULT event(GwAccept(ci,cr,s,rs(a,z))) ==> event(Enrolled(ci,a)) \|\| event(Enrolled(ci,z)) is true.` |
| Q1b | `RESULT inj-event(GwAccept(ci,cr,s,rr_5)) ==> inj-event(DevSent(ci,cr,s,rr_5)) \|\| event(CorruptDev(ci)) is true.` |
| Q2 | `RESULT event(GwAccept(ci,cr,s,rr_5)) ==> event(DevProves(ci,cr,rr_5,v_3,s)) \|\| event(LeakRole(ci)) is true.` |
| Q3a | `RESULT event(DevProves(ci,cr,rr_5,v_3,s)) ==> event(PolicySigned(cr,rr_5,v_3)) is true.` |
| Q3b | `RESULT event(DevProves(ci,cr,rr_5,v_3,s)) ==> event(GwM2(cr,s,rr_5)) \|\| event(CorruptGw(cr)) is true.` |
| Q4 device | `RESULT event(DevKey(ci,cr,s,k)) && attacker(k) ==> event(CorruptGw(cr)) is true.` |
| Q4 gateway | `RESULT event(GwKey(ci,cr,s,k)) && attacker(k) ==> event(CorruptDev(ci)) is true.` |
| Q6 | `RESULT event(DevDone(ci,cr,s,rr_5)) ==> event(GwAccept(ci,cr,s,rr_5)) \|\| event(CorruptGw(cr)) is true.` |

### [`zkarche_broken_nogwbind.pv`](results/zkarche_broken_nogwbind.pv.txt) — exit 0

| Query | Saved output |
| --- | --- |
| Q0 gateway | `RESULT not event(GwAccept(ci,cr,s,rr_5)) is false.` |
| Q0 device | `RESULT not event(DevDone(ci,cr,s,rr_5)) is false.` |
| Q1a | `RESULT event(GwAccept(ci,cr,s,rs(a,z))) ==> event(Enrolled(ci,a)) \|\| event(Enrolled(ci,z)) is true.` |
| Q1b | `RESULT inj-event(GwAccept(ci,cr,s,rr_5)) ==> inj-event(DevSent(ci,cr,s,rr_5)) \|\| event(CorruptDev(ci)) is true.` |
| Q2 | `RESULT event(GwAccept(ci,cr,s,rr_5)) ==> event(DevProves(ci,cr,rr_5,v_3,s)) \|\| event(LeakRole(ci)) is true.` |
| Q3a | `RESULT event(DevProves(ci,cr,rr_5,v_3,s)) ==> event(PolicySigned(cr,rr_5,v_3)) is false.` |
| Q3b | `RESULT event(DevProves(ci,cr,rr_5,v_3,s)) ==> event(GwM2(cr,s,rr_5)) \|\| event(CorruptGw(cr)) is false.` |
| Q4 device | `RESULT event(DevKey(ci,cr,s,k)) && attacker(k) ==> event(CorruptGw(cr)) is false.` |
| Q4 gateway | `RESULT event(GwKey(ci,cr,s,k)) && attacker(k) ==> event(CorruptDev(ci)) is true.` |
| Q6 | `RESULT event(DevDone(ci,cr,s,rr_5)) ==> event(GwAccept(ci,cr,s,rr_5)) \|\| event(CorruptGw(cr)) is false.` |

### [`zkarche_broken_noproofcheck.pv`](results/zkarche_broken_noproofcheck.pv.txt) — exit 0

| Query | Saved output |
| --- | --- |
| Q0 gateway | `RESULT not event(GwAccept(ci,cr,s,rr_5)) is false.` |
| Q0 device | `RESULT not event(DevDone(ci,cr,s,rr_5)) is false.` |
| Q1a | `RESULT event(GwAccept(ci,cr,s,rs(a,z))) ==> event(Enrolled(ci,a)) \|\| event(Enrolled(ci,z)) is false.` |
| Q1b | `RESULT inj-event(GwAccept(ci,cr,s,rr_5)) ==> inj-event(DevSent(ci,cr,s,rr_5)) \|\| event(CorruptDev(ci)) is true.` |
| Q2 | `RESULT event(GwAccept(ci,cr,s,rr_5)) ==> event(DevProves(ci,cr,rr_5,v_3,s)) \|\| event(LeakRole(ci)) is false.` |
| Q3a | `RESULT event(DevProves(ci,cr,rr_5,v_3,s)) ==> event(PolicySigned(cr,rr_5,v_3)) is true.` |
| Q3b | `RESULT event(DevProves(ci,cr,rr_5,v_3,s)) ==> event(GwM2(cr,s,rr_5)) \|\| event(CorruptGw(cr)) is true.` |
| Q4 device | `RESULT event(DevKey(ci,cr,s,k)) && attacker(k) ==> event(CorruptGw(cr)) is true.` |
| Q4 gateway | `RESULT event(GwKey(ci,cr,s,k)) && attacker(k) ==> event(CorruptDev(ci)) is true.` |
| Q6 | `RESULT event(DevDone(ci,cr,s,rr_5)) ==> event(GwAccept(ci,cr,s,rr_5)) \|\| event(CorruptGw(cr)) is true.` |

### [`zkarche_broken_nosid.pv`](results/zkarche_broken_nosid.pv.txt) — exit 0

| Query | Saved output |
| --- | --- |
| Q0 gateway | `RESULT not event(GwAccept(ci,cr,s,rr_5)) is false.` |
| Q0 device | `RESULT not event(DevDone(ci,cr,s,rr_5)) is false.` |
| Q1a | `RESULT event(GwAccept(ci,cr,s,rs(a,z))) ==> event(Enrolled(ci,a)) \|\| event(Enrolled(ci,z)) is true.` |
| Q1b | `RESULT inj-event(GwAccept(ci,cr,s,rr_5)) ==> inj-event(DevSent(ci,cr,s,rr_5)) \|\| event(CorruptDev(ci)) is true.` |
| Q2 | `RESULT event(GwAccept(ci,cr,s,rr_5)) ==> event(DevProves(ci,cr,rr_5,v_3,s)) \|\| event(LeakRole(ci)) is false.` |
| Q3a | `RESULT event(DevProves(ci,cr,rr_5,v_3,s)) ==> event(PolicySigned(cr,rr_5,v_3)) is true.` |
| Q3b | `RESULT event(DevProves(ci,cr,rr_5,v_3,s)) ==> event(GwM2(cr,s,rr_5)) \|\| event(CorruptGw(cr)) is true.` |
| Q4 device | `RESULT event(DevKey(ci,cr,s,k)) && attacker(k) ==> event(CorruptGw(cr)) is true.` |
| Q4 gateway | `RESULT event(GwKey(ci,cr,s,k)) && attacker(k) ==> event(CorruptDev(ci)) is true.` |
| Q6 | `RESULT event(DevDone(ci,cr,s,rr_5)) ==> event(GwAccept(ci,cr,s,rr_5)) \|\| event(CorruptGw(cr)) is true.` |

### [`zkarche_privacy.pv`](results/zkarche_privacy.pv.txt) — exit 0

| Query | Saved output |
| --- | --- |
| Equivalence | `RESULT Observational equivalence is true.` |

### [`zkarche_privacy_broken_noblind.pv`](results/zkarche_privacy_broken_noblind.pv.txt) — timeout after 1,800 s (124)

| Query | Saved output |
| --- | --- |
| Equivalence | `RESULT Observational equivalence cannot be proved.` |
