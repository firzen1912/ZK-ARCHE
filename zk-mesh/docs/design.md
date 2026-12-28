# ZK-ARCHE Mesh: anonymous, continuous device authentication for critical infrastructure

Exploration prototype. Design for approval, 2026-12-27 (reviewer questions answered). Separate branch, separate from the SMARTCOMP 2027 paper.
(Supersedes the earlier "trust mesh" draft: identity and type are now hidden, and the scale target is 100-500 devices.)

## Intent (the author's words, summarised)

IoT devices in factories and critical infrastructure (water, electricity; the author's analogy is a medical device
whose failure could kill a patient) often sit where people cannot reach them, yet must be checked **constantly** for
rogue and fake devices, because a breach through weak authentication can be catastrophic. ZK-ARCHE should become an
authentication layer on top of EDHOC that:

1. **checks continuously** and adapts to network change (devices joining, leaving, moving, being revoked), like a
   self-repairing mesh in the spirit of B.A.T.M.A.N. advanced;
2. **masks the device's identity and its type** from peers and eavesdroppers, revealing only "genuine enrolled device
   allowed in this network";
3. **lets the operator (owner) unmask** a device when needed (alarms, investigations);
4. **scales to 100-500 devices per network**, and the prototype must show it;
5. **is designed as safety-critical**: assume a failure of the protocol could kill someone.

When a device fails authentication, it gets a **configurable amount of time to prove it is still itself** (the author's
decision).

## Approach (decided by the author: anonymous credentials, "approach A")

- **Credential.** At enrollment the owner issues each device a BBS signature (BLS12-381, IRTF CFRG BBS draft, with the
  per-verifier-linkability "pseudonym" extension; library: zkryptium 0.9 with `bbsplus_nym`). Signed attributes:
  network id, device type, credential expiry, and the device's pseudonym secret (blind-signed).
- **Proof at login.** Inside EDHOC (unmodified), the device sends in EAD_3 a BBS proof that it holds an unexpired,
  owner-signed credential for **this network**, disclosing only the network id; device identity and type stay hidden.
  Authorisation is decided at issuance: the owner issues a device credentials only for networks its type may join, so
  no set-membership predicate is needed. The proof's presentation header is bound to the EDHOC session, so it cannot be
  replayed.
- **Pseudonym = "still itself".** Each proof also yields a pseudonym for the context (network id, epoch). Within an
  epoch a device always shows the same pseudonym, so a verifier can tell the same anonymous device is proving itself
  again; across epochs pseudonyms are unlinkable to peers.
- **Operator unmasking.** At enrollment the device's pseudonym secret is escrowed with the operator (kept offline). The
  operator unmasks a pseudonym by recomputing every device's pseudonym for that context and matching (cheap: hashing and
  one group operation per device).
- **Revocation.** The owner publishes, per epoch, the pseudonyms of revoked devices (it can compute them from the
  escrow). Verifiers refuse those pseudonyms. List size grows with revoked devices, not with network size.
- **Clone detection.** The same pseudonym appearing at two places at once, or at a rate no single device could produce,
  raises a clone alarm.
- **Constant cost.** Proof size and proving time do not depend on how many devices are in the network.

## Roles in the network

- **Devices** (constrained, e.g. ESP32-class): only prove. They see a verifier's identity through normal EDHOC
  authentication against an owner-signed verifier record, so they never talk to an unknown verifier.
- **Verifiers** (capable: Raspberry Pi, server): check proofs (BBS verification needs pairings), keep per-pseudonym
  state, run the re-proof timers, exchange state with other verifiers by gossip, and answer the operator's checks.
  Verifiers are named infrastructure, not anonymous (Claude's call).
- **Operator** (owner): issues credentials offline, holds the escrow, publishes revocations, can connect to **any**
  verifier and see the whole network's status without physical access.

## Continuous check and the re-proof window

- Every device re-proves to its verifier(s) on a period P (default 20 s).
- If a proof fails, a periodic proof is missed, or a pseudonym is refused, the pseudonym becomes **suspect**; an alarm
  is raised and the device has a configurable window W (default 30 s) to prove itself with the same pseudonym.
- Proves in time: back to **trusted**, the alarm is cleared and logged. Does not: **quarantined** (author's decision):
  verifiers refuse its network traffic (fail closed) and the alarm stays up for a human; its local safety function
  keeps running. A later valid proof **re-admits it automatically**, and the episode stays logged for the operator.
- **Across epochs** (author's decision): quarantine raises an alarm for the operator, who unmasks the pseudonym and
  revokes the device for all future epochs. Until the operator acts, quarantine lasts at most one epoch, so the
  default epoch is **24 h**.
- Unknown devices (no valid proof at all) are never admitted.

## Safety requirements (Claude's reading of "assume it could kill someone"; author to confirm)

- **Fail closed for access:** no unauthenticated device or command is ever accepted, including when verifiers are down
  or overloaded.
- **Never fail dangerous for operation:** authentication changes only *network trust*. A device's local control and
  safety functions keep running during outages or quarantine; the prototype only models this as a rule and does not
  control real equipment.
- **Bounded detection time:** a rogue, fake, revoked or cloned device is flagged within a stated worst case
  (about P + W plus gossip delay); the prototype measures the real bound.
- **No single point of failure:** several verifiers; any of them can answer the operator; no central server is needed
  at run time.
- **Flood resistance:** per-link rate limits and EDHOC completion before any pairing work, so a rogue device spamming
  proofs cannot exhaust verifiers; measured.
- **Graceful degradation:** when verifiers drop out, the network reports reduced coverage instead of trusting everyone
  or locking everyone out.

## Goals of the one-week prototype

1. Credential issuance and escrow tool for the owner/operator.
2. Device login: EDHOC with BBS proof in EAD_3, session-bound, with pseudonym; verifier side.
3. Verifier state machine: trusted / suspect / quarantined, timers P and W, alarms, logs.
4. Gossip between verifiers: pseudonym states, quarantine notices, revocations, alarms.
5. Operator tool: connect to any verifier, show network status and coverage, unmask a pseudonym from the escrow,
   publish revocations.
6. Scalability and safety evaluation with **100 and 500 simulated devices** and 3-5 verifiers (one computer plus the
   Raspberry Pis), measuring:
   - proof size and proving/verification time vs network size (expected flat);
   - verifier throughput and CPU at 100 and 500 devices with period P;
   - detection time for fake, revoked, cloned and silent devices vs W;
   - revocation spread time; gossip bytes;
   - behaviour under a proof flood and when verifiers fail.
7. Stretch: BBS proving on the ESP32-S3 (does BLS12-381 build and run there, and how long does a proof take?).

## Non-goals

- Changes to `zk-ead3` or anything the SMARTCOMP paper depends on.
- Real radio mesh or kernel B.A.T.M.A.N.; links are TCP/IP; topology from a file.
- Post-quantum security (BBS soundness is classical).
- Protecting the escrow beyond "kept offline by the operator"; threshold escrow is future work.
- Formal proofs.

## Anti-goals

- A failure mode where an authentication problem shuts down a genuine device's operation.
- A verifier accepting anything it cannot check itself.
- Publishing anything without the author's OK.

## Constraints

- Rust. Reuse lakers (EDHOC) the way `zk-ead3` does, zkryptium 0.9 (`bbsplus`, `bbsplus_nym`), Ed25519 for verifier
  signatures.
- Linux x86-64 and aarch64 (Pis).
- Every measured number from saved raw files.

## Calls made by Claude (author to confirm or change)

- Verifiers are named, owner-signed infrastructure; only devices are anonymous.
- Authorisation by issuing per-network credentials (type stays hidden; no set predicate).
- Escrowed pseudonym secrets for unmasking (operator learns identity by recomputation).
- Defaults P = 20 s, W = 30 s, epoch = 24 h; all configurable.
- **Anonymous EDHOC initiator:** a device uses a fresh EDHOC static key per session, sent by value as CRED_I, so EDHOC
  itself carries no device identifier and stays unmodified. Device authentication comes from the BBS proof, whose
  presentation header binds the whole session (transcript hash, including that CRED_I, and an EDHOC exporter value).
  Verifiers authenticate normally with owner-signed records.
- **Validity without range proofs:** BBS cannot prove "expiry > now" while hiding the expiry. Credentials are issued
  per validity period, and the disclosed attribute is (network id, period). Every credential uses the same attribute
  layout, so the attribute count does not leak the device type.
- **Escrow:** the operator generates each device's pseudonym secret at enrollment (blind signing kept but not relied
  on), and recomputes pseudonyms with a re-implementation of the draft-05 pseudonym computation, tested against
  zkryptium's own output.
- **Revocation lists for future epochs:** the operator precomputes and signs revoked-pseudonym lists for the next
  30 epochs and republishes when it revokes. If a verifier's lists run out, it keeps admitting valid proofs but raises
  a "revocation coverage expired" alarm and reports degraded coverage (no lock-out, nothing silent).
- **Faulty verifier:** a single verifier's decision is local. Network-wide **trusted** needs a valid proof seen by at
  least 2 verifiers in the epoch; network-wide **quarantine** needs notices from 2 verifiers. Devices prove to every
  verifier in range (at least 2 in the evaluation). One bad verifier can neither quarantine everyone nor vouch for a
  rogue on its own.
- **Deadlines:** the prototype reports measured detection times against the target P + W + gossip delay; it does not
  claim a certified bound.
- Code in a new crate `zk-mesh/` on a new local branch `explore/zk-mesh` of the ZK-ARCHE repository, not pushed
  without the author's OK.

## Left to the builder

Wire formats, gossip algorithm, simulator layout, alarm/log formats, verifier storage, rate-limit parameters.

## Known risks

- zkryptium's pseudonym API follows a specific draft version; if it does not fit, fall back to plain BBS proofs plus a
  per-epoch pseudonym proven separately (more work).
- BBS on the ESP32-S3 may not build or may be slow; it is a stretch goal and does not block the rest.
- A credential and pseudonym secret copied off a device let a cloner prove; clone detection and the virtual-eFuse
  key wrapping from ZK-ARCHE reduce, not remove, this.

## Week plan

Day 1: issuance, escrow, BBS proof with pseudonym bound to a session id; tests.
Day 2: EDHOC login with the proof in EAD_3; verifier check.
Day 3: verifier state machine, re-proof window, alarms.
Day 4: gossip between verifiers, revocation, quarantine notices.
Day 5: operator tool (status, unmask, revoke); attack tests (fake, replay, revoked, clone, flood).
Day 6: 100/500-device simulation, measurements, Pis as verifiers.
Day 7: buffer; results write-up; ESP32 stretch.
