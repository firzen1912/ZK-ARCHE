#include "halow_glue.h"
#include "mm_app_common.h"
#include "mmwlan.h"
#include "bootloader_random.h"

int zk_halow_start(void)
{
    app_wlan_init();
    app_wlan_start();
    return 0;
}

int32_t zk_halow_rssi(void)
{
    return mmwlan_get_rssi();
}

void zk_halow_rng_enable(void)
{
    bootloader_random_enable();
}
