#include "esp_heap_caps.h"
#include "esp_psram.h"
#include "esp_random.h"
#include "esp_rom_sys.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "role_proof.h"
#include <inttypes.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { WARMUP = 3, RUNS = 30, MAX_N = 16 };
typedef struct {
  unsigned n, role;
  uint8_t blind[32], commitment[32];
} bench_case;
// RFC 9529 CRED_I, as in zk_ead3::testkeys.
static const uint8_t cred[] = {
    0xa2, 0x2,  0x77, 0x34, 0x32, 0x2d, 0x35, 0x30, 0x2d, 0x33, 0x31, 0x2d,
    0x46, 0x46, 0x2d, 0x45, 0x46, 0x2d, 0x33, 0x37, 0x2d, 0x33, 0x32, 0x2d,
    0x33, 0x39, 0x8,  0xa1, 0x1,  0xa5, 0x1,  0x2,  0x2,  0x41, 0x2b, 0x20,
    0x1,  0x21, 0x58, 0x20, 0xac, 0x75, 0xe9, 0xec, 0xe3, 0xe5, 0xb,  0xfc,
    0x8e, 0xd6, 0x3,  0x99, 0x88, 0x95, 0x22, 0x40, 0x5c, 0x47, 0xbf, 0x16,
    0xdf, 0x96, 0x66, 0xa,  0x41, 0x29, 0x8c, 0xb4, 0x30, 0x7f, 0x7e, 0xb6,
    0x22, 0x58, 0x20, 0x6e, 0x5d, 0xe6, 0x11, 0x38, 0x8a, 0x4b, 0x8a, 0x82,
    0x11, 0x33, 0x4a, 0xc7, 0xd3, 0x7e, 0xcb, 0x52, 0xa3, 0x87, 0xd2, 0x57,
    0xe6, 0xdb, 0x3c, 0x2a, 0x93, 0xdf, 0x21, 0xff, 0x3a, 0xff, 0xc8};

static unsigned below(unsigned n) {
  uint32_t x;
  do {
    esp_fill_random(&x, sizeof x);
  } while (x < (-n) % n);
  return x % n;
}

void app_main(void) {
  size_t int_free0 = heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
  size_t all_free0 = heap_caps_get_free_size(MALLOC_CAP_DEFAULT);
  if (sodium_init() < 0)
    abort();
  printf("# board=seeed-xiao-esp32s3-plus chip=esp32s3 cpu_mhz=%u "
         "psram_bytes=%zu\n",
         (unsigned)esp_rom_get_cpu_ticks_per_us(),
#if CONFIG_SPIRAM
         esp_psram_get_size());
#else
         (size_t)0);
#endif
  printf("# idf=%s libsodium=%s timer_resolution_us=1\n", esp_get_idf_version(),
         sodium_version_string());
  printf("# rng_note=radio_off_during_benchmark\n# warmup=%d runs=%d\n", WARMUP,
         RUNS);
  uint8_t sid[32], draws[64 * (1 + 2 * MAX_N)], proof[64 * MAX_N];
  memset(sid, 0x5a, sizeof sid);
  uint64_t roles[MAX_N];
  bench_case cases[2 * MAX_N - 1];
  unsigned count = 0;
  for (unsigned n = 1; n <= MAX_N; n *= 2) {
    for (unsigned r = 1; r <= n; r++) {
      roles[r - 1] = r;
      bench_case *b = &cases[count++];
      b->role = r;
      b->n = n;
      do {
        esp_fill_random(draws, 64);
        crypto_core_ristretto255_scalar_reduce(b->blind, draws);
        if (!rp_commit(b->commitment, r, b->blind))
          abort();
      } while (!memcmp(b->commitment, (uint8_t[32]){0}, 32));
    }
  }
  puts("round,n_roles,role,prove_ns,verify_ns,proof_bytes");
  for (int round = -WARMUP; round < RUNS; round++) {
    for (unsigned i = count; i > 1; i--) {
      unsigned j = below(i);
      bench_case tmp = cases[i - 1];
      cases[i - 1] = cases[j];
      cases[j] = tmp;
    }
    for (unsigned i = 0; i < count; i++) {
      bench_case *b = &cases[i];
      rp_statement st = {roles, b->n, b->commitment, sid, cred, sizeof cred};
      size_t len = 64 * st.n, bytes = 64 * (1 + 2 * st.n);
      vTaskDelay(1);
      int64_t start = esp_timer_get_time();
      for (size_t k = 0; k < bytes; k += 64)
        esp_fill_random(draws + k, 64);
      if (!rp_prove(&st, b->role, b->blind, draws, bytes, proof, len))
        abort();
      int64_t prove_ns = (esp_timer_get_time() - start) * 1000;
      start = esp_timer_get_time();
      if (!rp_verify(&st, proof, len))
        abort();
      int64_t verify_ns = (esp_timer_get_time() - start) * 1000;
      if (round >= 0)
        printf("%d,%u,%u,%" PRId64 ",%" PRId64 ",%zu\n", round, b->n, b->role,
               prove_ns, verify_ns, len);
    }
  }
  printf("# mem internal_free_at_start=%u internal_min_free=%u internal_peak_used=%u "
         "default_free_at_start=%u default_min_free=%u stack_size=%u stack_used_peak=%u\n",
         (unsigned)int_free0, (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL),
         (unsigned)(int_free0 - heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL)),
         (unsigned)all_free0, (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_DEFAULT),
         (unsigned)CONFIG_ESP_MAIN_TASK_STACK_SIZE,
         (unsigned)(CONFIG_ESP_MAIN_TASK_STACK_SIZE - uxTaskGetStackHighWaterMark(NULL)));
  printf("# min_free_heap_bytes=%u main_stack_unused_bytes=%u\n",
         (unsigned)esp_get_minimum_free_heap_size(),
         (unsigned)uxTaskGetStackHighWaterMark(NULL));
  puts("# DONE");
}
