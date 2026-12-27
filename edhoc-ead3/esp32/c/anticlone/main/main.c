#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include "sdkconfig.h"
#include "bootloader_random.h"
#include "esp_efuse.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "mbedtls/gcm.h"
#include "nvs_flash.h"
#include "role_proof.h"
#include "sodium.h"

#if !CONFIG_IDF_TARGET_ESP32S3 || !CONFIG_EFUSE_VIRTUAL || CONFIG_EFUSE_VIRTUAL_KEEP_IN_FLASH || CONFIG_EFUSE_VIRTUAL_LOG_ALL_WRITES
#error "Only RAM-only virtual eFuses without key logging are allowed"
#endif

#define KDF "zk-arche/wrap-key/v1"
#define AAD "zk-arche/secrets/v1"
static uint8_t message[sizeof(KDF)-1 + 6] = KDF;
static uint8_t aad[sizeof(AAD)-1 + 6] = AAD;

typedef struct {
    uint8_t edhoc[32];
    uint64_t role;
    uint8_t blind[32];
} secrets_t;
typedef struct {
    uint8_t nonce[12], ciphertext[sizeof(secrets_t)], tag[16];
} blob_t;
_Static_assert(sizeof(secrets_t) == 72 && sizeof(blob_t) == 100, "Unexpected padding");

typedef struct {
    int64_t derive, decrypt, total;
} sample_t;

// The hardware cannot see virtual eFuses. Retain a test-only RAM mirror.
static bool provision_key(uint8_t mirror[32])
{
    esp_efuse_block_t slot = esp_efuse_find_unused_key_block();
    if (slot == EFUSE_BLK_KEY_MAX) return false;
    esp_fill_random(mirror, 32);
    return esp_efuse_write_key(slot, ESP_EFUSE_KEY_PURPOSE_HMAC_UP, mirror, 32) == ESP_OK &&
           esp_efuse_get_key_dis_read(slot) &&
           esp_efuse_get_key_purpose(slot) == ESP_EFUSE_KEY_PURPOSE_HMAC_UP;
}

static int crypt_blob(const uint8_t mirror[32], blob_t *blob, secrets_t *plain,
                      sample_t *sample)
{
    // A null sample selects provisioning. All other calls authenticate before use.
    uint8_t key[32];
    int64_t start = esp_timer_get_time();
    int rc = crypto_auth_hmacsha256(key, message, sizeof(message), mirror);
    int64_t derived = esp_timer_get_time();
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    if (!rc) rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256);
    sodium_memzero(key, sizeof(key));
    if (!rc && sample) {
        rc = mbedtls_gcm_auth_decrypt(&ctx, sizeof(*plain), blob->nonce, sizeof(blob->nonce),
                aad, sizeof(aad), blob->tag, sizeof(blob->tag), blob->ciphertext, (uint8_t *)plain);
    } else if (!rc) {
        rc = mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, sizeof(*plain),
                blob->nonce, sizeof(blob->nonce), aad, sizeof(aad), (uint8_t *)plain,
                blob->ciphertext, sizeof(blob->tag), blob->tag);
    }
    mbedtls_gcm_free(&ctx);
    int64_t end = esp_timer_get_time();
    if (sample) *sample = (sample_t){derived-start, end-derived, end-start};
    return rc;
}

static bool provision(nvs_handle_t nvs, const uint8_t root[32], uint8_t expected[32])
{
    secrets_t plain;
    blob_t blob;
    uint8_t wide[64];
    esp_fill_random(plain.edhoc, sizeof(plain.edhoc));
    esp_fill_random(&plain.role, sizeof(plain.role));
    esp_fill_random(wide, sizeof(wide));
    crypto_core_ristretto255_scalar_reduce(plain.blind, wide);
    sodium_memzero(wide, sizeof(wide));
    esp_fill_random(blob.nonce, sizeof(blob.nonce));
    bool ok = rp_commit(expected, plain.role, plain.blind) &&
              crypt_blob(root, &blob, &plain, NULL) == 0;
    sodium_memzero(&plain, sizeof(plain));
    return ok && nvs_set_blob(nvs, "sealed", &blob, sizeof(blob)) == ESP_OK &&
           nvs_commit(nvs) == ESP_OK;
}

static bool benchmark(nvs_handle_t nvs, uint8_t root[32], uint8_t clone[32])
{
    uint8_t expected[32], actual[32];
    // This standalone app has no concurrent RF or ADC users.
    bootloader_random_enable();
    bool ready = provision_key(root) && provision_key(clone) &&
                 provision(nvs, root, expected);
    bootloader_random_disable();
    if (!ready) return false;

    blob_t blob;
    size_t len = sizeof(blob);
    if (nvs_get_blob(nvs, "sealed", &blob, &len) != ESP_OK || len != sizeof(blob))
        return false;

    sample_t s;
    secrets_t plain;
    int rc = crypt_blob(clone, &blob, &plain, &s);
    sodium_memzero(&plain, sizeof(plain));
    sodium_memzero(clone, 32);
    printf("# CLONE_TEST rejected=%d\n", rc == MBEDTLS_ERR_GCM_AUTH_FAILED);
    if (rc != MBEDTLS_ERR_GCM_AUTH_FAILED) return false;

    for (int run = -4; run <= 100; ++run) {
        bool ok = crypt_blob(root, &blob, &plain, &s) == 0 &&
                  rp_commit(actual, plain.role, plain.blind) &&
                  sodium_memcmp(expected, actual, sizeof(actual)) == 0;
        sodium_memzero(&plain, sizeof(plain));
        if (!ok) return false;
        if (run == 0) {
            puts("# ROLE_COMMIT verified=1");
            puts("run,hmac_derive_us,aes_gcm_decrypt_us,total_unwrap_us");
        }
        if (run > 0)
            printf("%d,%" PRId64 ",%" PRId64 ",%" PRId64 "\n", run, s.derive, s.decrypt, s.total);
    }
    return true;
}

void app_main(void)
{
    puts("# ESP32-S3 virtual_efuse=RAM hmac=libsodium_software warmups=5 runs=100");
    uint8_t root[32], clone[32];
    nvs_handle_t nvs;
    bool ok = false;
    if (sodium_init() >= 0 &&
        esp_efuse_mac_get_default(message + sizeof(KDF)-1) == ESP_OK &&
        nvs_flash_init() == ESP_OK &&
        nvs_open("anticlone", NVS_READWRITE, &nvs) == ESP_OK) {
        memcpy(aad + sizeof(AAD)-1, message + sizeof(KDF)-1, 6);
        ok = benchmark(nvs, root, clone);
        nvs_close(nvs);
    }
    sodium_memzero(root, sizeof(root));
    sodium_memzero(clone, sizeof(clone));
    if (!ok) puts("# ERROR benchmark failed");
    puts("# DONE");
}
