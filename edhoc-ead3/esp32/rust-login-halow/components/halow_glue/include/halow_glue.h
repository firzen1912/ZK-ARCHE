#pragma once
#include <stdint.h>
/* Bring up the HaLow link and its IP interface (blocks until the link is up); returns 0 on success. */
int zk_halow_start(void);
/* RSSI of the current association in dBm (INT32_MIN if unavailable). */
int32_t zk_halow_rssi(void);
/* Enable the bootloader entropy source so esp_random() is a true RNG while the 2.4 GHz radio is off. */
void zk_halow_rng_enable(void);
