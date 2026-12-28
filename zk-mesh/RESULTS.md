# ZK-ARCHE Mesh: evaluation results (2026-12-28, after review fixes)

Single host: Intel NUC mini PC (Core i7-6770HQ, 8 threads), Ubuntu; 3 verifiers on 127.0.0.1; every device a thread with
its own loopback address; re-proof period P = 20 s, window W = 30 s, k = 2, gossip every 5 s. Baselines ran 10 minutes,
scenarios 4 minutes with the fault at 60 s. Each run waited for a quiet machine (load before is listed). Table produced by
`python3 -I scripts/summarize.py results/eval_20261228b` (raw files are kept locally, `results/` is not in git).

Source: `results/eval_20261228b` (raw files per run: summary.txt, logins.csv, events.csv, metadata.txt)

| Run | Devices | Network status at the end | Coverage | Genuine logins ok / failed | Attacker accepted | Detected (ms) | Network-wide quarantine (ms) | Rate-limited | Prove median (ms) | Login median (ms) | Verify mean (ms) | Load before |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline_n100 | 100 | {"Trusted": 100} | 3/3 | 9000 / 0 | 0 | None | None | 0 | 15.3 | 32.6 | 15.0 | 1.00 1.02 1.06 |
| baseline_n500 | 500 | {"Trusted": 500} | 3/3 | 45000 / 0 | 0 | None | None | 0 | 22.8 | 48.1 | 22.5 | 1.02 1.30 1.34 |
| clone_n100 | 100 | {"Trusted": 100} | 3/3 | 3600 / 0 | 0 | Some(11933) | None | 0 | 15.4 | 32.7 | 15.1 | 1.02 1.32 1.54 |
| fake_n100 | 100 | {"Trusted": 100} | 3/3 | 3600 / 0 | 0 | Some(195) | None | 0 | 15.3 | 32.7 | 15.0 | 1.01 1.98 2.31 |
| flood_n100 | 100 | {"Trusted": 100} | 3/3 | 3600 / 0 | 0 | None | None | 24708 | 15.3 | 32.7 | 15.3 | 1.00 1.06 1.20 |
| replay_n100 | 100 | {"Trusted": 100} | 3/3 | 3600 / 0 | 0 | Some(124) | None | 0 | 15.2 | 32.6 | 15.1 | 1.01 1.22 1.76 |
| revoked_n100 | 100 | {"Quarantined": 1, "Trusted": 99} | 3/3 | 3564 / 0 | 0 | Some(49) | Some(5007) | 0 | 15.3 | 32.6 | 15.2 | 1.09 1.25 1.59 |
| silent_n100 | 100 | {"Quarantined": 1, "Trusted": 99} | 3/3 | 3573 / 0 | 0 | Some(16020) | Some(50134) | 0 | 15.4 | 32.7 | 15.1 | 1.00 1.06 1.30 |
| verifier-down_n100 | 100 | {"Trusted": 100} | 2/3 | 2700 / 900 | 0 | None | None | 0 | 15.2 | 32.5 | 15.0 | 1.00 1.14 1.22 |

## What it shows

- **Scale:** 100 and 500 anonymous devices stay trusted network-wide for the whole run, with no failed genuine logins
  (9,000 and 45,000 logins, every one accepted). Proof size does not depend on network size. Per-login proving and
  verification time rose from about 15 ms to about 22-24 ms at 500 devices because 500 device threads and 3 verifiers
  share one 8-thread CPU in this simulation; on real devices each proves on its own CPU.
- **Attacks:** a fake credential and a replayed login were never admitted (detected within 0.2 s); a revoked device was
  refused from its first login (detected in 49 ms) and the operator's view showed it quarantined by k = 2 verifiers
  after 5.0 s, one gossip round; a cloned credential raised the clone alarm after 12 s; a login flood from one address
  had 24,708 connections refused before any cryptography while genuine devices kept logging in.
- **Failures:** a silent device became suspect after 16 s and the operator's view showed it quarantined network-wide
  after 50.1 s, within the target P + W + gossip interval (about 55-60 s). With one of three verifiers down, coverage was
  reported as 2/3 and all devices stayed trusted (k = 2); the 900 failed logins are exactly the attempts to the stopped
  verifier.

## Changes since the first run (eval_20261228, kept for comparison)

The first run predates the fixes from the Codex review (verifier sends an admission result after message_4; the proof
schedule no longer drifts; network-wide quarantine is measured when the operator's view shows it, not at the k-th local
event). Its "network-wide" times (36 ms revoked, 48 s silent) left out gossip delay; the numbers above replace them.
