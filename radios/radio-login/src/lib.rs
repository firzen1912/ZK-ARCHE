//! The ZK-ARCHE login loop (device) and the USB-serial relay (gateway), generic over any packet radio that
//! implements `lora_link::Radio`. Used by the LoRa (SX1262, ESP32-S3) and IEEE 802.15.4 (ESP32-C6) firmwares.
//!
//! Session messages on the link: 0x01 OPEN (device asks; gateway answers 0x01 once its TCP session is up),
//! 0x02 DATA (one EDHOC message), 0x03 CLOSE. EDHOC alternates strictly, so every device DATA gets one reply.
//! Gateway serial lines: to the host `O <rssi> <snr>`, `M <hex>`, `C`, `# ...`; from the host `A`, `M <hex>`, `C` (failure).

use lora_link::{Link, Radio};
use std::time::Duration;

pub const OPEN: u8 = 0x01;
pub const DATA: u8 = 0x02;
pub const CLOSE: u8 = 0x03;

/// Signal quality of the last received frame, for the CSV rows.
pub trait Quality {
    fn rssi_dbm(&self) -> i16;
    fn snr_db(&self) -> i8;
}

#[cfg(feature = "device")]
pub mod device {
    use super::*;
    use curve25519_dalek::scalar::Scalar;
    use std::io;
    use std::time::Instant;
    use zk_ead3::flow::{run_initiator, Channel, InitiatorConfig, RoleClaim, VersionStore, DEFAULT_K_MIN};
    use zk_ead3::owner::OwnerPublic;
    use zk_ead3::role_proof::{self, RoleSecret};

    /// Campaign inputs baked into the firmware by build.rs.
    pub struct Campaign {
        pub name: &'static str,
        pub gateway: &'static str,
        pub runs: usize,
        pub warmup: usize,
        pub cred_i: &'static [u8],
        pub i_key: [u8; 32],
        pub cred_r: &'static [u8],
        pub dev_secret: Option<&'static [u8; 40]>,
        pub owner_pub: Option<&'static [u8; 32]>,
    }

    struct LinkChannel<'a, R: Radio>(&'a mut Link<R>);

    impl<R: Radio> Channel for LinkChannel<'_, R> {
        fn send(&mut self, msg: &[u8]) -> io::Result<()> {
            let mut m = Vec::with_capacity(1 + msg.len());
            m.push(DATA);
            m.extend_from_slice(msg);
            self.0.send_message(&m).map_err(io::Error::other)
        }
        fn recv(&mut self) -> io::Result<Vec<u8>> {
            let m = self.0.recv_message(Duration::from_secs(30)).map_err(io::Error::other)?;
            match m.split_first() {
                Some((&DATA, rest)) => Ok(rest.to_vec()),
                _ => Err(io::Error::other("unexpected link message")),
            }
        }
    }

    pub fn run<R: Radio + Quality>(link: &mut Link<R>, c: &Campaign, transport: &str) {
        let mode = if c.dev_secret.is_some() { "edhoc+policy+role" } else { "edhoc" };
        println!("# campaign={} mode={mode} gateway={} warmup={} runs={}", c.name, c.gateway, c.warmup, c.runs);
        println!("# transport={transport} reliable-link (stop-and-wait) via USB gateway board");
        let role = c.dev_secret.map(|data| {
            let role = u64::from_be_bytes(data[..8].try_into().unwrap());
            let blind = Option::<Scalar>::from(Scalar::from_canonical_bytes(data[8..].try_into().unwrap())).expect("blind");
            RoleClaim { secret: RoleSecret { role, blind }, commitment: role_proof::commit(role, &blind),
                owner: OwnerPublic::from_bytes(c.owner_pub.expect("owner.pub")).expect("owner"), k_min: DEFAULT_K_MIN }
        });
        let cfg = InitiatorConfig { i: c.i_key, cred_i: c.cred_i.to_vec(), cred_r: Some(c.cred_r.to_vec()), role };
        let mut versions = VersionStore::default();
        println!("side,run,mode,n_roles,ok,error,m1,m2,m3,m4,ead2,ead3,policy_us,prove_us,total_us,connect_us,e2e_us,rssi_dbm,snr_db,retransmissions,frames_sent");
        for run in 0..(c.warmup + c.runs) {
            let measured = run >= c.warmup;
            let r = run.wrapping_sub(c.warmup);
            let t = Instant::now();
            let before = link.stats;
            let opened = link.send_message(&[OPEN]).is_ok()
                && matches!(link.recv_message(Duration::from_secs(10)).as_deref(), Ok([OPEN]));
            let connect_us = t.elapsed().as_micros();
            if !opened {
                if measured {
                    println!("client,{r},{mode},,0,\"gateway did not open\",,,,,,,,,,{connect_us},,,,,");
                }
                continue;
            }
            let res = run_initiator(&mut LinkChannel(link), &cfg, &mut versions);
            let e2e_us = t.elapsed().as_micros();
            let _ = link.send_message(&[CLOSE]);
            let _ = link.linger(Duration::from_millis(1500));
            let (rssi, snr) = (link.radio().rssi_dbm(), link.radio().snr_db());
            let retx = link.stats.retransmissions - before.retransmissions;
            let sent = link.stats.frames_sent - before.frames_sent;
            match res {
                Ok(rep) if measured => println!(
                    "client,{r},{mode},{},1,,{},{},{},{},{},{},{},{},{},{connect_us},{e2e_us},{rssi},{snr},{retx},{sent}",
                    rep.n_roles, rep.msg_len[0], rep.msg_len[1], rep.msg_len[2], rep.msg_len[3], rep.ead2_len, rep.ead3_len,
                    rep.policy_check.as_micros(), rep.prove.as_micros(), rep.total.as_micros()),
                Ok(_) => {}
                Err(e) if measured => println!("client,{r},{mode},,0,\"{e}\",,,,,,,,,,{connect_us},{e2e_us},{rssi},{snr},{retx},{sent}"),
                Err(_) => {}
            }
        }
        println!("# DONE");
    }
}

pub mod gateway {
    use super::*;
    use std::io::{BufRead, Write};

    use std::sync::mpsc::{self, Receiver};

    fn host_open(lines: &Receiver<String>, timeout: Duration) -> bool {
        matches!(lines.recv_timeout(timeout), Ok(line) if line.trim() == "A")
    }

    #[test]
    fn host_open_deadline_and_recovery() {
        let (tx, rx) = mpsc::channel();
        assert!(!host_open(&rx, Duration::from_millis(2)));
        tx.send("C".into()).unwrap();
        assert!(!host_open(&rx, Duration::from_secs(1)));
        tx.send("A".into()).unwrap();
        assert!(host_open(&rx, Duration::from_secs(1)));
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    fn unhex(s: &str) -> Option<Vec<u8>> {
        if s.len() % 2 != 0 {
            return None;
        }
        (0..s.len()).step_by(2).map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect()
    }

    pub fn run<R: Radio + Quality>(link: &mut Link<R>) -> ! {
        println!("# gateway ready");
        // Only the reader task blocks on USB. Bound both the queue and the relay wait.
        let (tx, lines) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let stdin = std::io::stdin();
            let mut input = stdin.lock();
            loop {
                let mut line = String::new();
                match input.read_line(&mut line) {
                    // The console may temporarily have no bytes available.
                    Ok(0) | Err(_) => std::thread::sleep(Duration::from_millis(10)),
                    Ok(_) if tx.send(line).is_err() => break,
                    Ok(_) => {}
                }
            }
        });
        loop {
            let Ok(m) = link.recv_message(Duration::from_secs(3600)) else { continue };
            let (rssi, snr) = (link.radio().rssi_dbm(), link.radio().snr_db());
            match m.split_first() {
                Some((&OPEN, _)) => {
                    let _ = lines.try_recv(); // discard a queued late reply
                    println!("O {rssi} {snr}");
                    let _ = std::io::stdout().flush();
                    if host_open(&lines, Duration::from_secs(10)) {
                        let _ = link.send_message(&[OPEN]);
                    } else {
                        let _ = link.send_message(&[CLOSE]);
                    }
                }
                Some((&DATA, rest)) => {
                    println!("M {}", hex(rest));
                    let _ = std::io::stdout().flush();
                    if let Ok(l) = lines.recv_timeout(Duration::from_secs(30)) {
                        if let Some(b) = l.trim().strip_prefix("M ").and_then(unhex) {
                            let mut out = vec![DATA];
                            out.extend_from_slice(&b);
                            let _ = link.send_message(&out);
                            continue;
                        }
                    }
                    let _ = link.send_message(&[CLOSE]);
                }
                Some((&CLOSE, _)) => {
                    println!("C");
                    let _ = std::io::stdout().flush();
                }
                _ => {}
            }
        }
    }
}
