# Role privacy of the EAD_3 role proof: written argument

Status: **draft, written with AI assistance, not yet checked by the author or the advisor.**
Checked once by a second AI (Codex, read-only): Lemmas 1 and 2 found correct; its corrections
to the theorem's scope, the statistical bound, §4 and the session binding are applied below.
Every step below must be checked by hand before it goes into the paper. References at the end
must each be opened and read before they are cited.

This covers the code in `src/role_proof.rs` (functions `commit`, `prove`, `verify`) and its use
in `src/flow.rs`. Lemma 2's bijection is also run on the real prover code by the test
`role_proof::witness_indistinguishability` (a check of the construction, not a proof).

## 1. Setting

- $\mathbb{G}$: the ristretto255 group, prime order $q$ ($2^{252} < q < 2^{253}$), written
  additively. $G$ is the standard base point. $H \ne 0$ is a second generator from
  hash-to-point; nobody is assumed to know $\log_G H$ (that matters only for soundness, §4).
- Allowed roles $R = (r_1, \dots, r_n)$: distinct integers below $2^{64} < q$, so distinct
  modulo $q$.
- Enrollment: the authority picks the device's role $r^\ast$ and a blind
  $b \leftarrow \mathbb{Z}_q$ uniformly, **independently of every other key**, and the gateway
  stores $C = r^\ast G + bH$.
- Session context $\mathsf{ctx} = (\mathsf{sid}, \mathsf{CRED\_I})$, with
  $\mathsf{sid} = \mathrm{SHA\text{-}256}(\text{dst}, m_1, m_2)$. $\mathsf{Hash}$ is the challenge
  function: SHA-512 of a length-prefixed encoding of a domain separator, $\mathsf{sid}$,
  CRED_I, $C$, $n$, $r_1..r_n$ and $A_1..A_n$ in that order, reduced mod $q$.
- For each $i$: $Y_i = C - r_i G$. The device holds a witness $(k, b)$ with $r_k = r^\ast$, so
  $Y_k = bH$.

**Prover** (as implemented). Draw $w$ and, for every $i \ne k$, $c_i, s_i$ uniformly from
$\mathbb{Z}_q$. Set $A_k = wH$ and $A_i = s_i H - c_i Y_i$ for $i \ne k$. Compute
$e = \mathsf{Hash}(\mathsf{ctx}, C, R, A_1..A_n)$, then $c_k = e - \sum_{i \ne k} c_i$ and
$s_k = w + c_k b$. Send $\pi = (c_1..c_n, s_1..s_n)$, 64 bytes per role. (The code also draws a
pair for branch $k$ and discards it; that changes nothing below.)

**Verifier.** Recompute $A_i = s_i H - c_i Y_i$ for all $i$; accept iff
$\sum_i c_i = \mathsf{Hash}(\mathsf{ctx}, C, R, A_1..A_n)$.

## 2. Privacy

### Lemma 1 (the commitment hides the role perfectly)

For every role $r$, if $b$ is uniform on $\mathbb{Z}_q$ then $C = rG + bH$ is uniform on
$\mathbb{G}$.

*Proof.* $H$ generates $\mathbb{G}$ (prime order, $H \ne 0$), so $b \mapsto bH$ is a bijection
$\mathbb{Z}_q \to \mathbb{G}$, and adding the fixed point $rG$ is a bijection of $\mathbb{G}$.
So $C$ is uniform whatever $r$ is. $\square$

The code (`enroll`) redraws $b$ if $C$ would be the identity point, so in the implementation
$C$ is uniform on $\mathbb{G} \setminus \{0\}$, again for every role. Hiding is unchanged;
Lemma 2 and the theorem below are stated for non-identity $C$, which the verifier enforces.

### Lemma 2 (the proof is perfectly witness-indistinguishable)

Fix $C$, $R$ and $\mathsf{ctx}$, and let
$$T = \{(c, s) \in \mathbb{Z}_q^n \times \mathbb{Z}_q^n : \textstyle\sum_i c_i =
\mathsf{Hash}(\mathsf{ctx}, C, R, A_1(c,s), \dots, A_n(c,s))\},\quad
A_i(c,s) = s_i H - c_i Y_i .$$
$T$ is the set of proofs the verifier accepts, and it depends only on public values. **For
every valid witness $(k, b)$, the prover's output is uniform on $T$.** So the output
distribution is the same whichever role the device holds. This holds for *any* function
$\mathsf{Hash}$ (no random-oracle assumption) and against an unbounded observer.

*Proof.* The output depends on the randomness $\rho = (w, (c_i, s_i)_{i \ne k})$, uniform on
$\mathbb{Z}_q^{2n-1}$. Call the prover's map $f_k$. We show $f_k$ is a bijection onto $T$; then
the output is uniform on $T$.

1. *$f_k$ lands in $T$.* For $i \ne k$, $A_i(c,s)$ is the prover's $A_i$ by definition. For
   $k$: $A_k(c,s) = s_k H - c_k Y_k = (w + c_k b)H - c_k bH = wH$, since $Y_k = bH$. So the
   hash inputs match, and $\sum_i c_i = e$ by the choice of $c_k$.
2. *An inverse.* Let $g_k(c, s) = (s_k - c_k b, (c_i, s_i)_{i \ne k})$.
   - $g_k(f_k(\rho)) = \rho$, because $s_k - c_k b = w$.
   - For $(c, s) \in T$, run $f_k$ on $g_k(c, s)$. Then $A_k = (s_k - c_k b)H = A_k(c,s)$, the
     other $A_i$ agree, and so $e = \mathsf{Hash}(\dots) = \sum_i c_i$ because $(c,s) \in T$.
     Therefore the recomputed $c_k = e - \sum_{i \ne k} c_i$ is the original $c_k$, and the
     recomputed $s_k = (s_k - c_k b) + c_k b$ is the original $s_k$. $\square$

(As a by-product, $|T| = q^{2n-1}$.)

### Theorem (role privacy that doesn't depend on a hardness assumption)

Let a device hold role $r^\ast$. Enrollment is honest and private: the
authority draws $b$ as specified and the adversary sees only its public output $C$. (An
adversary who ran enrollment would know the role; see item 5.) An adversary with unlimited
computing power, quantum or not, may:
- see $C$;
- pick every gateway's allowed set $R_j$ and every session context (it may be the gateway
  and choose $m_2$);
- see every proof in clear (as if EDHOC's encryption were broken);
- also be given every secret of the device *except* $b$ and the prover's randomness: the EDHOC
  key, all session keys and all traffic.

Then for any two roles $r^\ast, r^{\ast\ast}$ that belong to **the same** sets $R_j$ among those
used, the adversary's whole view is **identically distributed** whether the device holds
$r^\ast$ or $r^{\ast\ast}$. Its advantage at telling them apart is 0.

*Additional assumption.* Everything else the adversary sees (credentials, keys, traffic,
the device's behaviour) has the same distribution for both roles, apart from the admission
leakage in item 1. The blind being drawn independently makes this true of the keys; it is an
assumption about everything else (item 6).

*Proof.* Under that assumption only $C$ and the proofs can differ. By Lemma 1,
$C$ is uniform in both cases. Induct on the sessions. Suppose the view so far (including the
adversary's random coins and its choice of the next $R_j$ and $\mathsf{ctx}_j$) has the same
distribution in both cases. If both roles are in $R_j$, the next proof uses fresh randomness
and, by Lemma 2, is uniform on $T_j(C, R_j, \mathsf{ctx}_j)$ in both cases. If neither role is in
$R_j$, the device sends nothing in both cases. Either way the extended view has the same
distribution. $\square$

### What is leaked, and the conditions the theorem needs

1. **Admission itself.** Each login reveals "role $\in R_j$", and each refusal reveals
   "role $\notin R_j$". Gateways with different sets can intersect them: if gateway A allows
   $\{1,2\}$, gateway B allows $\{2,3\}$ and the device gets into both, its role is 2.
   Precisely, the adversary learns which allowed sets the role is in, and nothing more. The
   paper must say so, and should suggest that deployments use few, coarse sets.
2. **Randomness.** The theorem assumes truly uniform randomness. The code reduces 64 random
   bytes modulo $q$; each such scalar is within statistical distance $q/2^{512} < 2^{-259}$ of
   uniform (exactly $a(q-a)/(q\,2^{512}) \le q/2^{514}$ with $a = 2^{512} \bmod q$). So, given
   ideal random bytes, $m$ proofs with $n$ roles are within $(1 + m(2n-1)) \cdot 2^{-259}$ of
   the ideal case, and an observer's advantage at telling two roles apart is at most twice that:
   **statistical** privacy, not exactly perfect. The bytes come from the operating
   system's generator (`getrandom`), a symmetric construction. That bound holds for ideal
   bytes only: with real generator output, the guarantee against an unbounded adversary rests
   on the generator being unpredictable, a computational assumption. Against quantum
   attacks this is a much milder assumption than elliptic curves (only generic, Grover-type
   speed-ups are known), but it is an assumption.
3. **The blind must be independent** of the device's keys. If $b$ were derived from the EDHOC
   key, breaking that key would reveal $b$ and then the role. `role_proof::enroll` draws it
   fresh; a C version must do the same.
4. **Timing.** The theorem is about values, not timing. The prover does the same group
   operations for every branch and picks the true one with constant-time selects. Measured
   on this computer: median proving time 547, 545, 551 and 546 µs for the four roles of a
   4-role set (`results/local/…/bench.csv`). That is evidence, not proof. Verification uses
   only public values.
5. **Who knows the role anyway:** the enrollment authority (it chose it) and anyone who
   compromises the device (it stores $(r^\ast, b)$). The gateway learns which **device** it is
   (by kid); the role stays hidden only from the gateway and from observers.
6. **Behaviour after login** (what the device asks for) may reveal its role. That is outside
   the protocol.

## 3. Why the hiding survives "harvest now, decrypt later"

Nothing in §2 used a hardness assumption. An attacker who records logins today and later
breaks EDHOC's elliptic-curve Diffie-Hellman can decrypt message_3 and read every proof. By
the theorem that gains it nothing about the role, beyond the admission leakage in item 1 (which
the recorded logins reveal anyway). Encryption still matters: it hides which device logged in
(ID_CRED_I is encrypted in message_3). That identity protection is *not* durable, and needs a
post-quantum key exchange (future work: ML-KEM).

## 4. Soundness (sketch only; classical adversaries only)

The intended claim, **not yet proven here**: a device whose commitment opens to a role outside
$R$ cannot make the gateway accept, unless it can compute discrete logarithms in ristretto255.
What follows is the standard route; a paper needs a precise security game, the exact
assumptions and a checked reduction (or a citation that states one).

- Each branch is a Schnorr proof of knowledge of $x_i$ with $Y_i = x_i H$, which is specially
  sound. In the OR composition (Cramer, Damgård and Schoenmakers), two accepting
  transcripts with the same $A_1..A_n$ and different challenge sums differ in some $c_i$,
  which yields $x_i$ with $C = r_i G + x_i H$.
- Fiat–Shamir in the random-oracle model, with the forking lemma (Pointcheval and Stern), turns
  a prover that succeeds with non-negligible probability into an extractor for such an
  $(i, x_i)$. The hash includes the whole statement, $C$ and $R$, plus the context, so this is
  the "strong" Fiat–Shamir transform (Bernhard, Pereira and Warinschi).
- If $r_i \ne r^\ast$: $r^\ast G + bH = r_i G + x_i H$ gives
  $\log_H G = (x_i - b)/(r^\ast - r_i)$, a discrete logarithm between two generators that
  nobody can compute. This needs the authority to have formed $C$ honestly (item S2 in
  `PAPER-PLAN.md`: the authority must sign or otherwise approve $C$).
- **A quantum attacker breaks this.** It can compute $\log_H G$ and open $C$ to any role, so
  it can forge *live* logins. Recorded logins keep their privacy (§3). Soundness must
  therefore move to post-quantum assumptions before such machines exist; that is future work.

**Binding to the session.** The challenge hashes $\mathsf{sid}$ and $\mathsf{CRED\_I}$, so in the
random-oracle model a proof made for one (session, device) is useless for another. How this
relates to EDHOC's TH_3: TH_3 is computed from TH_2 (itself from $G_Y$ and a hash of $m_1$),
PLAINTEXT_2 and CRED_R (RFC 9528 §5.3). $m_2$ carries $G_Y$ and CIPHERTEXT_2, and
PLAINTEXT_2 is CIPHERTEXT_2 under a keystream fixed by the session's Diffie-Hellman
secret. So $(m_1, m_2)$ and CRED_R determine TH_3. The converse holds only up to collisions:
two sessions with different TH_3 have different $(m_1, m_2)$, hence different $\mathsf{sid}$
unless SHA-256 collides. So binding to $\mathsf{sid}$ separates sessions at least as well as
binding to TH_3, up to hash collisions; it is not literally the same value. Separately, EAD_3 is covered by
MAC_3, which only the holder of the device's EDHOC key can produce, and the gateway checks the
proof only after MAC_3 verifies.

**Re-proofs after login (design §4.4b).** A re-proof is the same prover with context
$(\mathsf{sid}', \mathsf{CRED\_I})$, where
$\mathsf{sid}' = \mathrm{SHA\text{-}256}(\text{dst}, \mathsf{sid}, \beta, \text{counter}, \text{nonce}_g)$
and $\beta$ is a secret value from the EDHOC exporter, for the policy $R_j$ accepted at login.
*Privacy:* the theorem already lets the adversary choose every session context, so it covers
re-proofs unchanged: each one is a fresh proof for a set the role is already known to be in, and
it adds no admission leakage (the set is the same). *Binding:* in the random-oracle model a proof
for one $\mathsf{sid}'$ is useless for another, so a re-proof can't be replayed across counters,
nonces or sessions, and the login proof (bound to $\mathsf{sid}$, which differs from every
$\mathsf{sid}'$ unless SHA-256 collides) is not a re-proof. Re-proof messages are authenticated
with an HMAC key from the exporter but not encrypted; because $\mathsf{sid}'$ contains $\beta$,
an observer can't test a re-proof against the public device records to learn which device sent
it, but that protection rests on EDHOC's key exchange and is not durable.

## 5. To do before the paper

- [ ] Author and advisor check §2 line by line.
- [ ] Decide whether to state the theorem as statistical (item 2) in the paper's main text.
- [ ] Write §4 properly or cite a textbook statement of OR-proof soundness under Fiat–Shamir.
- [ ] ProVerif or Tamarin: model EAD_3 binding to the session (§4, last paragraph).
- [ ] Re-check item 4 on the Pi 3B+ and Pi 5.

## References to open and check (not yet verified)

- T. P. Pedersen, "Non-interactive and information-theoretic secure verifiable secret sharing," CRYPTO 1991.
- R. Cramer, I. Damgård, B. Schoenmakers, "Proofs of partial knowledge and simplified design of witness hiding protocols," CRYPTO 1994.
- D. Pointcheval, J. Stern, "Security arguments for digital signatures and blind signatures," J. Cryptology 13(3), 2000.
- D. Bernhard, O. Pereira, B. Warinschi, "How not to prove yourself: pitfalls of the Fiat-Shamir heuristic and applications to Helios," ASIACRYPT 2012.
- RFC 9496 (ristretto255), RFC 9528 (EDHOC).
