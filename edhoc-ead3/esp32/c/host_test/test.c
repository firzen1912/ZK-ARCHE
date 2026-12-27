#include "role_proof.h"
#include <assert.h>
#include <sodium.h>
#include <stdio.h>
#include <string.h>

static unsigned passed, rejected;
static rp_statement current;
static void check_h(const uint8_t *expected) {
  uint8_t h[32];
  rp_h_generator(h);
  assert(!memcmp(h, expected, 32));
}

static void check_case(const uint64_t *roles, size_t n, uint64_t role,
                       const uint8_t *blind, const uint8_t *commitment,
                       const uint8_t *sid, const uint8_t *m1, size_t l1,
                       const uint8_t *m2, size_t l2, const uint8_t *cred,
                       size_t cred_len, const uint8_t *draws,
                       const uint8_t *expected) {
  uint8_t c[32], id[32], proof[64 * RP_MAX_ROLES];
  assert(rp_commit(c, role, blind) && !memcmp(c, commitment, 32));
  assert(rp_session_id(id, m1, l1, m2, l2) && !memcmp(id, sid, 32));
  current = (rp_statement){roles, n, commitment, sid, cred, cred_len};
  assert(
      rp_prove(&current, role, blind, draws, 64 * (1 + 2 * n), proof, 64 * n));
  assert(!memcmp(proof, expected, 64 * n));
  assert(rp_verify(&current, proof, 64 * n));
  assert(!rp_verify(&current, proof, 64 * n - 1));
  passed++;
}
static void reject(const uint8_t *bad) {
  assert(!rp_verify(&current, bad, current.n * 64));
  rejected++;
}

static void edge_cases(void) {
  uint64_t roles[] = {0, UINT64_MAX};
  uint8_t zero[32] = {0}, draws[320] = {0}, proof[128], c[32];
  rp_statement st = {roles, 2, c, zero, NULL, 0};
  assert(rp_commit(c, roles[1], zero));
  assert(
      rp_prove(&st, roles[1], zero, draws, sizeof draws, proof, sizeof proof));
  assert(rp_verify(&st, proof, sizeof proof));
  // Replace zero response by the group order, equivalent modulo q.
  const uint8_t order[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a,       0x63,
                             0x12, 0x58, 0xd6, 0x9c, 0xf7,       0xa2,
                             0xde, 0xf9, 0xde, 0x14, [31] = 0x10};
  memcpy(proof + 64, order, 32);
  assert(!rp_verify(&st, proof, sizeof proof));
  assert(rp_commit(c, 0, zero));
  assert(!rp_prove(&st, 0, zero, draws, sizeof draws, proof, sizeof proof));
}
int main(void) {
  assert(sodium_init() >= 0);
#include "vectors.inc"
  assert(passed && rejected);
  edge_cases();
  printf("PASS libsodium %s: H, commitments, session IDs, %u byte-identical "
         "proofs verified, %u negative proofs rejected, edge cases passed\n",
         sodium_version_string(), passed, rejected);
}
