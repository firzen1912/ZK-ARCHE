# ZK-ARCHE cross-network mesh (design addendum, 2026-12-28)

Extends `docs/design.md` (anonymous continuous authentication with BBS pseudonyms) to devices on different
transports. Author's goal, in their words: a mesh of devices interconnected via different means of transport, so
that they can authenticate each other **as the same device through different network types**, even when the two
are not on the same type of network.

## How it works

- **Transports are byte pipes.** A device's login (EDHOC + BBS presentation in EAD_3, `src/login.rs`) is the same
  bytes on every transport. Wi-Fi/Ethernet carry it over TCP directly; Bluetooth LE, LoRa and IEEE 802.15.4 carry it
  over a reliable message link (`radios/lora-link`: fragments, ACK, resend), with a frame size per radio.
- **Relays forward blind.** A relay node sits on a radio and on the IP backbone. It opens a TCP session to a
  verifier per device session and forwards messages both ways. It needs no secrets and no trust: EDHOC
  authenticates the verifier to the device end to end, message_3 (with the presentation) is encrypted by EDHOC,
  and the presentation is bound to the session (`session_binding`), so a relay can drop or delay messages but cannot
  read, forge or replay a login.
- **Same device on every network.** The pseudonym context is (network id, period, epoch) and does not include the
  transport. A device that proves to verifier A over Bluetooth and to verifier B over LoRa shows the **same
  pseudonym** to both, so the network view (`src/view.rs`) merges the two sightings: the device is trusted
  network-wide with k = 2 verifiers on different networks, without revealing which device it is.
- **Clone rule per path.** A verifier treats each relay path as a link. A device must use one path per verifier per
  re-proof period; two paths to the same verifier within a period raise the clone alarm, as today.

## Relay session protocol

The device sends `0x01 OPEN`. The relay connects to the verifier, sends `KIND_LOGIN` and answers with OPEN.
Each `0x02 DATA` carries one framed payload. After message_1 the relay returns message_2. After message_3
it forwards message_4 and the one-byte admission result in separate DATA frames. The device requires an
explicit acceptance before reporting success and sends `0x03 CLOSE` to end the session.

## Prototype scope

1. `src/relay.rs`:
   - `LinkChannel<R: Radio>`: `zk_ead3::flow::Channel` over a `lora_link::Link<R>` using DATA messages.
   - `device_login_over_link(link, cred, side, now) -> Result<LoginOutcome, MeshError>`: OPEN, wait for the OPEN
     answer, `device_login` over `LinkChannel`, CLOSE, linger.
   - `run_relay(link, verifier: SocketAddr, stop)`: serves device sessions over the link, one at a time.
2. `src/simradio.rs`: in-memory radio pairs with a profile `{ name, max_frame, one_way_delay, loss }` and three
   built-in profiles: `ble()` (244 B, 4 ms, 1 % loss), `lora()` (200 B, 330 ms, 10 % loss),
   `ieee802154()` (100 B, 4 ms, 3 % loss). Seeded randomness for reproducible tests.
3. Tests `tests/crossnet.rs`:
   - a device behind each profile logs in through a relay to a live verifier and gets a pseudonym;
   - the same device via a BLE relay to verifier A and via a LoRa relay to verifier B shows the same pseudonym, and
     the operator's view (status from either verifier, k = 2) says Trusted;
   - a relay that flips one byte of message_3 makes the login fail (no pseudonym admitted);
   - a relay that drops everything after the device's first successful login leads to Suspect, then Quarantined,
     within P + W + gossip delay (scaled timing).
4. Simulator scenario `cross-net` in `zkmesh-sim`: devices spread over Wi-Fi (direct), BLE, LoRa and 802.15.4 relays,
   each device proving to two verifiers over two different transports; report per-transport login time and
   network-wide status.

## Non-goals

Real radios in this step (the firmware exists separately in `radios/`), multi-hop relay chains, routing, relay
discovery.

## Reproducing the cross-network evaluation

From `zk-mesh/`, use `scripts/run_eval_crossnet.sh results/crossnet` with a fresh directory,
then `python3 -I scripts/summarize_crossnet.py results/crossnet`. Each run waits for five quiet
load samples and saves host metadata, resource usage, raw logs, a summary and SHA256 checksums.
The two baseline runs last 600 s each. The four 40-device fault runs last 300 s each, with injection
at 60 s. All use two verifiers, k = 2, P = W = 30 s and 5 s gossip. Keep each run within one
pseudonym epoch because the simulator follows the initial epoch's pseudonyms.

Device d uses transport d mod 4 to v1 and (d + 1) mod 4 to v2, in the order Wi-Fi, BLE, LoRa,
802.15.4. A separate worker schedules each path. Each radio at each verifier has
`--relays-per-radio N` independent links (default 1). Devices on that radio take turns in
assignment order, with relay index floor(d / 4) mod N. CSV verifier and relay indices start at zero.
Direct TCP leaves the relay field blank. Each relay binds a distinct loopback IP, which is how the
verifier distinguishes paths. The model assumes independent radio channels without interference.

Each verifier serves 10 LoRa devices at 40 devices and 25 at 100. At about 4.7 s per login,
a 30 s period allows about 6.4 logins per relay before session overhead. Using 5 and 13 relays
respectively limits the load to two sessions per relay per period, leaving room for teardown and loss.

### Fault interpretation

- `--fault revoked` installs a newer signed list for device 0 at every verifier at injection.
  The first local quarantine starts the detection record. The operator polls v2, the BLE destination
  of the device whose first path is Wi-Fi. Quarantine requires k distinct local witnesses and a
  Quarantined result from that verifier's signed gossip view. This measures enforcement and gossip
  delay after list installation. The simulator does not model distribution of the list.
- `silent` stops device 0 on both paths. Detection uses the first local alarm. The same operator
  check measures quarantine. Both delays are relative to the configured fault time.
- `clone` starts a second worker with device 0's credential on BLE to v1 alongside its Wi-Fi path.
  Detection uses the first clone event. A clone alarm alone does not trigger quarantine.
- `relay-down` stops LoRa relay 0 at v2. Affected devices use their surviving BLE transport
  to both verifiers, waiting at least P after the previous LoRa session before switching paths
  at v2. Routing knows the outage at injection. As with verifier-down there is no measured
  failure detector. Check the final Trusted count and post-fault transport coverage.

### Reading the measurements

`duration_s` bounds new login starts, including work queued behind a busy link. `observation_ms`
measures elapsed time from the start through in-flight work, relay shutdown and the final gossip
wait before the operator snapshot. `started_ms` and `t_ms` record start and completion in Unix ms.
Median and nearest-rank p95 use successful login protocol times (`total_us`), excluding queueing
and relay OPEN/CLOSE. Success rate and average air bytes use all attempts, including fault traffic.
Air bytes sum transmitted frames in both directions including link headers, ACKs, lost frames,
retries and session control. Resends count repeated DATA fragments. Wi-Fi uses direct TCP and has
no simulated air cost. Device coverage counts distinct genuine devices succeeding on that transport
over its original assigned population, using starts at or after injection for fault runs and the full
run for baselines. This differs from verifier coverage in the network summary.
