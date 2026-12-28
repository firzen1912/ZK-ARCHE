//! Device side over TCP (design.md: "Devices ... only prove"). A device re-proves to every verifier in range
//! each period. `src` binds a source address (the simulator gives each device its own 127.x.y.z).

use crate::credential::DeviceCredential;
use crate::login::{device_login, DeviceSide, LoginOutcome};
use crate::verifier::KIND_LOGIN;
use crate::MeshError;
use socket2::{Domain, Socket, Type};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;
use zk_ead3::flow::{Channel, Framed};

pub fn connect_from(addr: SocketAddr, src: Option<IpAddr>) -> std::io::Result<TcpStream> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    if let Some(ip) = src {
        sock.bind(&SocketAddr::new(ip, 0).into())?;
    }
    sock.connect_timeout(&addr.into(), Duration::from_secs(3))?;
    let s: TcpStream = sock.into();
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    s.set_write_timeout(Some(Duration::from_secs(10)))?;
    s.set_nodelay(true)?;
    Ok(s)
}

/// One login to the verifier at `addr`.
pub fn login_to(
    addr: SocketAddr,
    src: Option<IpAddr>,
    cred: &DeviceCredential,
    side: &DeviceSide,
    now_unix: u64,
) -> Result<LoginOutcome, MeshError> {
    let mut ch = Framed(connect_from(addr, src)?);
    ch.send(&[KIND_LOGIN])?;
    device_login(&mut ch, cred, side, now_unix)
}

/// Delay until the next proof round, given time since the first scheduled round.
pub fn proof_delay(period: Duration, round: u32, elapsed: Duration) -> Duration {
    (period * round).saturating_sub(elapsed)
}

#[test]
fn proof_deadlines_do_not_accumulate_login_time() {
    let p = Duration::from_secs(20);
    let mut elapsed = Duration::ZERO;
    for round in 1..=5 {
        elapsed += Duration::from_secs(3);
        elapsed += proof_delay(p, round, elapsed);
        assert_eq!(elapsed, p * round);
    }
}
