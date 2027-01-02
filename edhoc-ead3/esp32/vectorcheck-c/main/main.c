// Known-answer check of the C role proof (esp32/c/common) ON the ESP32-S3.
// Runs every case of vectors/role_proof.json (embedded at build time as vectors.h): H, the
// commitment, the session id, the proof bytes from the recorded draws, verification, and that
// every negative proof is rejected. One line per vector, then '# VECTORS PASS n/n' (or FAIL) and
// '# DONE'. No timing, no randomness.
#include "sdkconfig.h"
#include "esp_chip_info.h"
#include "esp_rom_sys.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "role_proof.h"
#include "vectors.h"
#include <inttypes.h>
#include <sodium.h>
#include <stdio.h>
#include <string.h>

static uint8_t proof[64 * RP_MAX_ROLES];

// Returns NULL if the case passes, else the first failed check.
static const char *check(const vc_case *v, unsigned *neg_rejected) {
  uint8_t c[32], sid[32];
  size_t len = 64 * v->n;
  *neg_rejected = 0;
  if (!rp_commit(c, v->role, v->blind) || memcmp(c, v->commitment, 32))
    return "commitment";
  if (!rp_session_id(sid, v->m1, v->m1_len, v->m2, v->m2_len) ||
      memcmp(sid, v->sid, 32))
    return "session_id";
  rp_statement st = {v->roles, v->n, v->commitment, v->sid, v->cred, v->cred_len};
  memset(proof, 0, sizeof proof);
  if (!rp_prove(&st, v->role, v->blind, v->draws, 64 * (1 + 2 * v->n), proof,
                len))
    return "prove";
  if (memcmp(proof, v->proof, len))
    return "proof_bytes";
  if (!rp_verify(&st, proof, len))
    return "verify";
  if (rp_verify(&st, proof, len - 1))
    return "short_proof_accepted";
  for (size_t j = 0; j < v->n_neg; j++)
    if (!rp_verify(&st, v->neg + j * len, len))
      ++*neg_rejected;
  if (*neg_rejected != v->n_neg)
    return "negative_accepted";
  return NULL;
}

void app_main(void) {
  esp_chip_info_t chip;
  esp_chip_info(&chip);
  if (sodium_init() < 0) {
    puts("# VECTORS FAIL sodium_init\n# DONE");
    return;
  }
  printf("# vectorcheck impl=c chip=" CONFIG_IDF_TARGET " rev=%u cores=%u cpu_mhz=%u\n",
         chip.revision, chip.cores, (unsigned)esp_rom_get_cpu_ticks_per_us());
  printf("# idf=%s libsodium=%s compiler=gcc-%s\n", esp_get_idf_version(),
         sodium_version_string(), __VERSION__);
  printf("# vectors_sha256=%s cases=%d\n", VC_JSON_SHA256, VC_COUNT);

  uint8_t h[32];
  rp_h_generator(h);
  bool h_ok = !memcmp(h, VC_H, 32);
  printf("vector,H,%s\n", h_ok ? "PASS" : "FAIL");

  unsigned passed = 0, negs = 0, neg_total = 0;
  const char *first_fail = NULL;
  for (unsigned i = 0; i < VC_COUNT; i++) {
    const vc_case *v = &VC_CASES[i];
    unsigned rejected;
    const char *err = check(v, &rejected);
    negs += rejected;
    neg_total += v->n_neg;
    printf("vector,%u,seed=%u,n=%u,role=%" PRIu64 ",neg_rejected=%u/%u,%s%s\n", i,
           v->seed, (unsigned)v->n, v->role, rejected, (unsigned)v->n_neg,
           err ? "FAIL:" : "PASS", err ? err : "");
    if (err && !first_fail)
      first_fail = err;
    else if (!err)
      passed++;
    vTaskDelay(1); // let the idle task feed the watchdog
  }
  if (h_ok && passed == VC_COUNT && negs == neg_total)
    printf("# VECTORS PASS %u/%u (H ok, %u byte-identical proofs verified, %u/%u "
           "negative proofs rejected)\n",
           passed, (unsigned)VC_COUNT, passed, negs, neg_total);
  else
    printf("# VECTORS FAIL %u/%u passed, H=%s, negatives %u/%u, first=%s\n",
           passed, (unsigned)VC_COUNT, h_ok ? "ok" : "bad", negs, neg_total,
           first_fail ? first_fail : "none");
  printf("# min_free_heap_bytes=%u main_stack_unused_bytes=%u\n",
         (unsigned)esp_get_minimum_free_heap_size(),
         (unsigned)uxTaskGetStackHighWaterMark(NULL));
  puts("# DONE");
}
