# ESP32-S3 anti-cloning simulation

**Build only. Do not flash. Never burn real eFuses.** This project requires
`CONFIG_EFUSE_VIRTUAL=y` and rejects flash-backed virtual eFuses and virtual
write dumps at compile time. Simulated keys exist only in RAM. If executed,
the application would write an encrypted test record to NVS and replace it
on each reset.

**HMAC is simulated in software.** The ESP32-S3 HMAC peripheral cannot
access ESP-IDF's virtual eFuses. The CSV measures libsodium HMAC-SHA256.
This build cannot demonstrate hardware key isolation or hardware HMAC latency.

With ESP-IDF v5.5.5 activated, run here

```sh
idf.py set-target esp32s3 build
```

See [design and measurement notes](../../../docs/anticlone.md).
