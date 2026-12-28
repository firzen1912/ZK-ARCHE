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
