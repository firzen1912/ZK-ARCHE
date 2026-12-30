// Times BLS12-381 primitives with blst (portable C) on the ESP32-S3, for comparison with the pure-Rust
// bls12_381_plus numbers measured by zk-mesh/esp32-bbs (fp_mul_us, g1_double_us, g1_scalar_mul_us).
#include "blst.h"
#include "esp_rom_sys.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <stdio.h>
#include <string.h>

static double per(int64_t t0, int n) { return (double)(esp_timer_get_time() - t0) / n; }

void app_main(void) {
  printf("# chip=esp32s3 cpu_mhz=%u lib=blst-0.3.17 build=portable-no-asm\n", (unsigned)esp_rom_get_cpu_ticks_per_us());
  blst_fp x, y;
  blst_fp_from_uint64(&x, (const uint64_t[6]){5, 0, 0, 0, 0, 0});
  y = x;
  int64_t t0 = esp_timer_get_time();
  for (int i = 0; i < 10000; i++) blst_fp_mul(&y, &y, &x);
  double fmul = per(t0, 10000);
  t0 = esp_timer_get_time();
  for (int i = 0; i < 10000; i++) blst_fp_sqr(&y, &y);
  double fsqr = per(t0, 10000);
  const blst_p1 *g = blst_p1_generator();
  blst_p1 p = *g;
  t0 = esp_timer_get_time();
  for (int i = 0; i < 1000; i++) blst_p1_double(&p, &p);
  double dbl = per(t0, 1000);
  t0 = esp_timer_get_time();
  for (int i = 0; i < 1000; i++) blst_p1_add_or_double(&p, &p, g);
  double add = per(t0, 1000);
  uint8_t k[32];
  for (int i = 0; i < 32; i++) k[i] = (uint8_t)(0x5a ^ (i * 37));
  k[31] &= 0x3f; /* < group order */
  blst_p1 q;
  t0 = esp_timer_get_time();
  for (int i = 0; i < 20; i++) blst_p1_mult(&q, g, k, 255);
  double mul = per(t0, 20);
  static const uint8_t dst[] = "BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_H2G_HM2S_";
  uint8_t msg[32];
  memset(msg, 7, sizeof msg);
  t0 = esp_timer_get_time();
  for (int i = 0; i < 20; i++) blst_hash_to_g1(&q, msg, sizeof msg, dst, sizeof dst - 1, NULL, 0);
  double h2c = per(t0, 20);
  printf("# prim fp_mul_us=%.2f fp_square_us=%.2f g1_double_us=%.1f g1_add_us=%.1f g1_scalar_mul_us=%.0f hash_to_g1_us=%.0f check=%d\n",
         fmul, fsqr, dbl, add, mul, h2c, (int)blst_p1_on_curve(&q) + (int)blst_p1_on_curve(&p));
  puts("# DONE");
}
