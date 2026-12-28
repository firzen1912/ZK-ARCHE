//! Keep the campaign and CSV in sync with radio-login::device.
use super::{ENDPOINT, TIMEOUT};
use std::net::TcpStream;
include!(concat!(env!("OUT_DIR"), "/login_config.rs"));
use curve25519_dalek::scalar::Scalar;

use std::time::Instant;
use zk_ead3::flow::{
    run_initiator, Framed, InitiatorConfig, RoleClaim, VersionStore, DEFAULT_K_MIN,
};
use zk_ead3::owner::OwnerPublic;
use zk_ead3::role_proof::{self, RoleSecret};

pub fn run() {
    let mode = if DEV_SECRET.is_some() {
        "edhoc+policy+role"
    } else {
        "edhoc"
    };
    println!(
        "# campaign={} mode={mode} gateway={} warmup={} runs={}",
        CAMPAIGN, ENDPOINT, WARMUP, RUNS
    );
    println!("# transport=thread TCP/IPv6 via USB gateway board");
    let role = DEV_SECRET.map(|data| {
        let role = u64::from_be_bytes(data[..8].try_into().unwrap());
        let blind =
            Option::<Scalar>::from(Scalar::from_canonical_bytes(data[8..].try_into().unwrap()))
                .expect("blind");
        RoleClaim {
            secret: RoleSecret { role, blind },
            commitment: role_proof::commit(role, &blind),
            owner: OwnerPublic::from_bytes(OWNER_PUB.expect("owner.pub")).expect("owner"),
            k_min: DEFAULT_K_MIN,
        }
    });
    let cfg = InitiatorConfig {
        i: I_KEY,
        cred_i: CRED_I.to_vec(),
        cred_r: Some(CRED_R.to_vec()),
        role,
    };
    let mut versions = VersionStore::default();
    println!("side,run,mode,n_roles,ok,error,m1,m2,m3,m4,ead2,ead3,policy_us,prove_us,total_us,connect_us,e2e_us,rssi_dbm,snr_db,retransmissions,frames_sent");
    for run in 0..(WARMUP + RUNS) {
        let measured = run >= WARMUP;
        let r = run.wrapping_sub(WARMUP);
        let t = Instant::now();

        let Ok(stream) = TcpStream::connect_timeout(&ENDPOINT, TIMEOUT) else {
            if measured {
                println!(
                    "client,{r},{mode},,0,\"gateway did not open\",,,,,,,,,,{},,,,,",
                    t.elapsed().as_micros()
                );
            }
            continue;
        };
        let connect_us = t.elapsed().as_micros();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream.set_write_timeout(Some(TIMEOUT)).unwrap();
        let res = run_initiator(&mut Framed(&stream), &cfg, &mut versions);
        let e2e_us = t.elapsed().as_micros();
        drop(stream);
        match res {
            Ok(rep) if measured => println!(
                "client,{r},{mode},{},1,,{},{},{},{},{},{},{},{},{},{connect_us},{e2e_us},,,,",
                rep.n_roles,
                rep.msg_len[0],
                rep.msg_len[1],
                rep.msg_len[2],
                rep.msg_len[3],
                rep.ead2_len,
                rep.ead3_len,
                rep.policy_check.as_micros(),
                rep.prove.as_micros(),
                rep.total.as_micros()
            ),
            Ok(_) => {}
            Err(e) if measured => {
                println!("client,{r},{mode},,0,\"{e}\",,,,,,,,,,{connect_us},{e2e_us},,,,")
            }
            Err(_) => {}
        }
    }
    println!("# DONE");
}
