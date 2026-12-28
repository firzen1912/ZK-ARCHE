#ifndef ROLE_PROOF_H
#define ROLE_PROOF_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define RP_MAX_ROLES 64
typedef struct {
  const uint64_t *roles;
  size_t n;
  const uint8_t *commitment; // 32 bytes
  const uint8_t *sid;        // 32 bytes
  const uint8_t *cred;
  size_t cred_len;
} rp_statement;

void rp_h_generator(uint8_t h[32]);
bool rp_commit(uint8_t out[32], uint64_t role, const uint8_t blind[32]);
bool rp_session_id(uint8_t sid[32], const uint8_t *m1, size_t len1,
                   const uint8_t *m2, size_t len2);
// Supply fresh independent 64-byte draws: w, then c,s for every role.
// Output is 64*n bytes, disjoint from inputs. Discard output on failure.
bool rp_prove(const rp_statement *st, uint64_t role, const uint8_t blind[32],
              const uint8_t *draws, size_t draws_len, uint8_t *proof,
              size_t proof_len);
bool rp_verify(const rp_statement *st, const uint8_t *proof, size_t proof_len);
#endif
