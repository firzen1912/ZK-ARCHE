//! Re-proof parsers on a real admitted session (one in-memory EDHOC login at start-up).
//! Input: byte 0 = mode.
//!   0: the rest is a REPROVE_REQ given to the device end (must be refused: no valid tag).
//!   1: the gateway issues a request; the rest is the REPROVE_RESP (must be refused).
//!   2: the gateway issues a request; the rest (after an 8-byte counter) is sealed under the
//!      session key by the test hook, so the counter check and the proof verifier are reached;
//!      a proof the fuzzer made up must never verify.
#![no_main]
use libfuzzer_sys::fuzz_target;
use rand::rngs::OsRng;
use std::io;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Mutex, OnceLock};
use zk_ead3::flow::*;
use zk_ead3::owner::{gateway_id, DeviceRecord, OwnerKey, Policy};
use zk_ead3::role_proof::{enroll, RolePolicy};
use zk_ead3::testkeys::*;

struct Mem(Sender<Vec<u8>>, Receiver<Vec<u8>>);
impl Channel for Mem {
    fn send(&mut self, m: &[u8]) -> io::Result<()> {
        self.0.send(m.to_vec()).map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
    fn recv(&mut self) -> io::Result<Vec<u8>> {
        self.1.recv().map_err(|_| io::ErrorKind::UnexpectedEof.into())
    }
}

struct Fx {
    dev: DeviceSession,
    gw: GatewaySession,
    claim: RoleClaim,
}

fn fx() -> &'static Mutex<Fx> {
    static FX: OnceLock<Mutex<Fx>> = OnceLock::new();
    FX.get_or_init(|| {
        const NOW: u64 = 1_800_000_000;
        let o = OwnerKey::from_bytes(&[0x42; 32]);
        let (secret, c) = enroll(&mut OsRng, 2);
        let mut reg = Registry::default();
        let rec = DeviceRecord {
            owner_id: o.id(),
            cred_i: bytes(CRED_I),
            commitment: c,
            not_after: NOW + 1000,
            version: 1,
        };
        reg.insert_signed(&o.public(), &rec.sign(&o).unwrap(), NOW).unwrap();
        let pol = Policy {
            owner_id: o.id(),
            network_id: 1,
            gateway: gateway_id(&bytes(CRED_R)),
            version: 1,
            not_after: NOW + 1000,
            roles: RolePolicy::first_n(4).unwrap(),
        };
        let gp = GatewayPolicy::new(&o.public(), pol.sign(&o).unwrap(), &bytes(CRED_R), NOW)
            .unwrap();
        let res = ResponderConfig {
            policy: Some(gp),
            now: Some(NOW),
            ..ResponderConfig::plain(key(R), bytes(CRED_R), reg)
        };
        let claim = RoleClaim { secret, commitment: c, owner: o.public(), k_min: 2 };
        let ini = InitiatorConfig {
            i: key(I),
            cred_i: bytes(CRED_I),
            cred_r: Some(bytes(CRED_R)),
            role: Some(claim.clone()),
        };
        let (a_tx, b_rx) = channel();
        let (b_tx, a_rx) = channel();
        let (mut a, mut b) = (Mem(a_tx, a_rx), Mem(b_tx, b_rx));
        let t = std::thread::spawn(move || run_responder_session(&mut b, &res).unwrap().1);
        let (_, dev) = run_initiator_session(&mut a, &ini, &mut VersionStore::default()).unwrap();
        let gw = t.join().unwrap();
        Mutex::new(Fx { dev, gw, claim })
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    let mut g = fx().lock().unwrap_or_else(|e| e.into_inner());
    let Fx { dev, gw, claim } = &mut *g;
    match mode % 3 {
        0 => {
            let before = dev.last_counter();
            assert!(dev.answer(rest, claim).is_err(), "forged REPROVE_REQ answered");
            assert_eq!(dev.last_counter(), before);
        }
        1 => {
            gw.request().unwrap();
            assert!(gw.check_response(rest).is_err(), "forged REPROVE_RESP accepted");
        }
        _ => {
            if rest.len() < 8 {
                return;
            }
            gw.request().unwrap();
            let counter = u64::from_be_bytes(rest[..8].try_into().unwrap());
            let forged = gw.seal_response_unchecked(counter, &rest[8..]);
            assert!(gw.check_response(&forged).is_err(), "made-up proof accepted");
        }
    }
});
