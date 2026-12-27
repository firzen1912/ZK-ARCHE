#include "role_proof.h"
#include <sodium.h>
#include <string.h>

typedef uint8_t block[32];
static const block zero = {0}, one = {1};

static uint8_t equal(const uint8_t *a, const uint8_t *b, size_t len) {
  uint32_t d = 0;
  for (size_t i = 0; i < len; i++)
    d |= a[i] ^ b[i];
  return (d - 1u) >> 31;
}

static void select32(block dst, const block a, const block b, uint8_t use_b) {
  uint8_t mask = 0u - use_b;
  for (size_t i = 0; i < 32; i++)
    dst[i] = a[i] ^ ((a[i] ^ b[i]) & mask);
}

static bool canonical(const block x) {
  uint8_t wide[64] = {0};
  block reduced;
  memcpy(wide, x, 32);
  crypto_core_ristretto255_scalar_reduce(reduced, wide);
  return equal(reduced, x, 32);
}

void rp_h_generator(block h) {
  static const uint8_t label[] = "ristretto-hash-to-point-v1"
                                 "iot-auth/attr-h/v1";
  uint8_t wide[64];
  crypto_hash_sha512(wide, label, sizeof label - 1);
  crypto_core_ristretto255_from_hash(h, wide);
}

// Sodium rejects identity products. Multiply nonzero substitutes and
// select the encoded identity afterwards, including on the true branch.
static bool multiply(block out, const block x, const uint8_t *point,
                     const block h) {
  block scalar, p;
  uint8_t z = equal(x, zero, 32);
  select32(scalar, x, one, z);
  if (point) {
    uint8_t identity = equal(point, zero, 32);
    select32(p, point, h, identity);
    z |= identity;
    if (crypto_scalarmult_ristretto255(out, scalar, p))
      return false;
  } else if (crypto_scalarmult_ristretto255_base(out, scalar))
    return false;
  select32(out, out, zero, z);
  return true;
}

static bool role_point(block out, uint64_t role, const block h) {
  block x = {0};
  for (unsigned i = 0; i < 8; i++)
    x[i] = role >> (8 * i);
  return multiply(out, x, NULL, h);
}

static bool commit_with(block out, uint64_t role, const block blind,
                        const block h) {
  block r, b;
  return canonical(blind) && role_point(r, role, h) &&
         multiply(b, blind, h, h) &&
         crypto_core_ristretto255_add(out, r, b) == 0;
}

bool rp_commit(block out, uint64_t role, const block blind) {
  block h;
  rp_h_generator(h);
  return commit_with(out, role, blind, h);
}

static void be32(uint8_t out[4], uint32_t x) {
  for (unsigned i = 0; i < 4; i++)
    out[3 - i] = x >> (8 * i);
}

bool rp_session_id(block sid, const uint8_t *m1, size_t len1, const uint8_t *m2,
                   size_t len2) {
  static const uint8_t dst[] = "zk-ead3/session-id/v1";
  const uint8_t *parts[] = {dst, m1, m2};
  size_t lengths[] = {sizeof dst - 1, len1, len2};
  crypto_hash_sha256_state hash;
  crypto_hash_sha256_init(&hash);
  for (unsigned i = 0; i < 3; i++) {
    uint8_t len[4];
    if (lengths[i] > UINT32_MAX)
      return false;
    be32(len, lengths[i]);
    crypto_hash_sha256_update(&hash, len, 4);
    if (lengths[i])
      crypto_hash_sha256_update(&hash, parts[i], lengths[i]);
  }
  return crypto_hash_sha256_final(&hash, sid) == 0;
}

static void put(crypto_hash_sha512_state *hash, const uint8_t *data,
                uint32_t n) {
  uint8_t len[4];
  be32(len, n);
  crypto_hash_sha512_update(hash, len, 4);
  if (n)
    crypto_hash_sha512_update(hash, data, n);
}

static bool valid(const rp_statement *st, size_t len) {
  if (!st->n || st->n > RP_MAX_ROLES || len != 64 * st->n ||
      st->cred_len > UINT32_MAX || equal(st->commitment, zero, 32) ||
      !crypto_core_ristretto255_is_valid_point(st->commitment))
    return false;
  for (size_t i = 0; i < st->n; i++)
    for (size_t j = 0; j < i; j++)
      if (st->roles[i] == st->roles[j])
        return false;
  return true;
}

// Accumulate A_i in policy order without buffering the point list.
static bool challenge(block e, block sum, const rp_statement *st, const block h,
                      const uint8_t *proof, const uint8_t *matches,
                      const uint8_t *w) {
  static const uint8_t dst[] = "zk-ead3/role-or-proof/v1";
  crypto_hash_sha512_state hash;
  crypto_hash_sha512_init(&hash);
  put(&hash, dst, sizeof dst - 1);
  put(&hash, st->sid, 32);
  put(&hash, st->cred, st->cred_len);
  put(&hash, st->commitment, 32);
  uint8_t count[4];
  be32(count, st->n);
  put(&hash, count, 4);
  for (size_t i = 0; i < st->n; i++) {
    uint8_t code[8];
    for (unsigned j = 0; j < 8; j++)
      code[7 - j] = st->roles[i] >> (8 * j);
    put(&hash, code, 8);
  }
  memset(sum, 0, 32);
  for (size_t i = 0; i < st->n; i++) {
    block c, s, r, y, left, right, a;
    select32(c, proof + 32 * i, zero, matches[i]);
    select32(s, proof + 32 * (st->n + i), w, matches[i]);
    crypto_core_ristretto255_scalar_add(sum, sum, c);
    if (!role_point(r, st->roles[i], h) ||
        crypto_core_ristretto255_sub(y, st->commitment, r) ||
        !multiply(left, s, h, h) || !multiply(right, c, y, h) ||
        crypto_core_ristretto255_sub(a, left, right))
      return false;
    put(&hash, a, 32);
  }
  uint8_t wide[64];
  crypto_hash_sha512_final(&hash, wide);
  crypto_core_ristretto255_scalar_reduce(e, wide);
  return true;
}

bool rp_prove(const rp_statement *st, uint64_t role, const block blind,
              const uint8_t *draws, size_t draws_len, uint8_t *proof,
              size_t len) {
  if (!valid(st, len) || draws_len != 64 * (1 + 2 * st->n))
    return false;
  block h, opening, w, e, sum, c, s;
  rp_h_generator(h);
  if (!commit_with(opening, role, blind, h) ||
      !equal(opening, st->commitment, 32))
    return false;
  uint8_t matches[RP_MAX_ROLES], found = 0;
  for (size_t i = 0; i < st->n; i++) {
    matches[i] =
        equal((const uint8_t *)&role, (const uint8_t *)&st->roles[i], 8);
    found |= matches[i];
  }
  if (!found)
    return false;
  crypto_core_ristretto255_scalar_reduce(w, draws);
  for (size_t i = 0; i < st->n; i++) {
    crypto_core_ristretto255_scalar_reduce(proof + 32 * i,
                                           draws + 64 * (1 + 2 * i));
    crypto_core_ristretto255_scalar_reduce(proof + 32 * (st->n + i),
                                           draws + 64 * (2 + 2 * i));
  }
  if (!challenge(e, sum, st, h, proof, matches, w))
    return false;
  crypto_core_ristretto255_scalar_sub(c, e, sum);
  crypto_core_ristretto255_scalar_mul(s, c, blind);
  crypto_core_ristretto255_scalar_add(s, s, w);
  for (size_t i = 0; i < st->n; i++) {
    uint8_t *ci = proof + 32 * i, *si = ci + 32 * st->n;
    select32(ci, ci, c, matches[i]);
    select32(si, si, s, matches[i]);
  }
  return true;
}

bool rp_verify(const rp_statement *st, const uint8_t *proof, size_t len) {
  if (!valid(st, len))
    return false;
  for (size_t i = 0; i < len; i += 32)
    if (!canonical(proof + i))
      return false;
  block h, e, sum;
  uint8_t matches[RP_MAX_ROLES] = {0};
  rp_h_generator(h);
  return challenge(e, sum, st, h, proof, matches, zero) && equal(e, sum, 32);
}
