# ESP32-S3 flash-copy experiment

**Build only. Never burn real eFuses with this experiment.** The
[benchmark](../esp32/c/anticlone/README.md) requires RAM-only virtual
eFuses. It simulates the key boundary and cannot validate hardware isolation.

## What a flash copy gives an attacker

In the intended hardware design, someone with an offline flash dump can
copy the encrypted NVS record, firmware and public identifiers. They still
need the original chip's independent HMAC key to recover the EDHOC private
key or role secret. Knowing or copying the device ID alone is insufficient.
The clone test deliberately keeps the ID, authenticated data and record
identical and changes only the root key.

This design excludes invasive chip attacks, side channels, RAM disclosure
and compromise of running firmware. Replacement firmware can request the
same HMAC output unless secure boot restricts execution to trusted images.
Secure boot still leaves trusted code responsible for protecting derived
keys and plaintext. GCM alone cannot detect replay of an older valid record
on the same device.

## Provisioning and boot

In a separate manufacturing process, generate an independent random
256-bit root per device. Program it once into an unused eFuse key block
with HMAC_UP purpose, read and write protection, and locked purpose.
Verify protections, discard provisioning copies, and enable Secure Boot v2
and flash encryption before release. Use the corresponding HMAC key ID
with `esp_hmac_calculate` to derive the wrapping key on provisioning and
every boot. Only the peripheral needs access to the root. Firmware receives
the derived key. Provision secrets once, use a fresh nonce for each seal,
and fail closed on missing or unauthenticated records after enrollment.

ESP-IDF v5.5.5 redirects virtual eFuse operations to RAM. The HMAC
accelerator still selects a physical block. Calling it with a virtual slot
could select unrelated physical key material. The benchmark therefore uses
`esp_efuse_find_unused_key_block` and `esp_efuse_write_key` for two
simulated HMAC_UP slots, checks purpose and read protection, and uses
temporary RAM copies with libsodium's `crypto_auth_hmacsha256`.
It makes no physical HMAC request. Each reset loses the simulated keys,
so each execution models one new enrollment followed by repeated unwraps.
The prior test record is replaced. The benchmark never erases the partition.

## Record and measurement

- The device ID is the six raw factory MAC bytes from
  `esp_efuse_mac_get_default`. Append these bytes directly to each ASCII
  label without a terminating NUL. HMAC-SHA256 uses `zk-arche/wrap-key/v1`
  and AES-256-GCM authenticates `zk-arche/secrets/v1` with the same suffix.
- `bootloader_random_enable` supplies entropy for `esp_fill_random` while
  RF and ADC users are inactive. `bootloader_random_disable` ends this phase.
  The payload contains 32 random bytes standing in for an EDHOC private key,
  a little-endian uint64 role and a 32-byte reduced Ristretto scalar.
  No EDHOC handshake is performed.
- `mbedtls_gcm_crypt_and_tag` seals the payload. The NVS namespace
  `anticlone` holds `sealed` as a 12-byte nonce, 72 ciphertext bytes and a
  16-byte tag. `nvs_set_blob`, `nvs_commit` and `nvs_get_blob` provide the
  write and readback. Only `MBEDTLS_ERR_GCM_AUTH_FAILED` from the clone
  attempt counts as rejection.
- After five warm-ups, 100 rows report
  `run,hmac_derive_us,aes_gcm_decrypt_us,total_unwrap_us`.
  `esp_timer_get_time` brackets software HMAC and then GCM setup, key
  wiping, `mbedtls_gcm_auth_decrypt` and context cleanup. Total spans both
  intervals. NVS access, `rp_commit` verification, plaintext wiping and
  printing are outside the timers. The application uses `sodium_memzero`
  for its temporary secrets. Virtual eFuse state remains in RAM until reset.
- A successful run includes `# CLONE_TEST rejected=1`, `# ROLE_COMMIT verified=1`
  and ends with `# DONE`. Discard output containing `# ERROR`.

## ESP-IDF Programming Guide for ESP32-S3

See *eFuse Manager*, *Hash-Based Message Authentication Code (HMAC)*,
*Random Number Generation*, *Non-Volatile Storage Library*,
*ESP Timer (High Resolution Timer)*, *Secure Boot v2* and *Flash Encryption*.
