//! Blind forwarding between reliable radio messages and the verifier's TCP channel.
use crate::{
    credential::DeviceCredential,
    device::connect_from,
    login::{device_login, DeviceSide, LoginOutcome},
    verifier::KIND_LOGIN,
    MeshError,
};
use lora_link::{Link, LinkError, Radio};
use std::{
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use zk_ead3::flow::{Channel, Framed};

const OPEN: u8 = 1;
const DATA: u8 = 2;
const CLOSE: u8 = 3;
const TIMEOUT: Duration = Duration::from_secs(10);

fn link_error(e: LinkError) -> io::Error {
    match e {
        LinkError::Io(e) => e,
        _ => io::Error::new(io::ErrorKind::TimedOut, e),
    }
}

pub struct LinkChannel<'a, R: Radio>(pub &'a mut Link<R>);

impl<R: Radio> Channel for LinkChannel<'_, R> {
    fn send(&mut self, msg: &[u8]) -> io::Result<()> {
        self.0
            .send_message(&[&[DATA][..], msg].concat())
            .map_err(link_error)
    }
    fn recv(&mut self) -> io::Result<Vec<u8>> {
        let msg = self.0.recv_message(TIMEOUT).map_err(link_error)?;
        match msg.as_slice() {
            [DATA, bytes @ ..] => Ok(bytes.to_vec()),
            [CLOSE] => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "relay closed session",
            )),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "expected DATA")),
        }
    }
}

pub fn device_login_over_link<R: Radio>(
    link: &mut Link<R>,
    cred: &DeviceCredential,
    side: &DeviceSide,
    now: u64,
) -> Result<LoginOutcome, MeshError> {
    link.send_message(&[OPEN]).map_err(link_error)?;
    let result = (|| {
        if link.recv_message(TIMEOUT).map_err(link_error)? != [OPEN] {
            return Err(MeshError::Encoding("expected relay OPEN".into()));
        }
        device_login(&mut LinkChannel(link), cred, side, now)
    })();
    // Attempt teardown even if EDHOC failed, preserving the original error.
    let close = link.send_message(&[CLOSE]).map_err(link_error);
    let linger = link.linger(Duration::from_millis(100));
    let outcome = result?;
    close?;
    linger?;
    Ok(outcome)
}

/// Serve one session at a time. A fresh OPEN replaces any abandoned session.
pub fn run_relay<R: Radio>(
    link: Link<R>,
    verifier: SocketAddr,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    run_relay_from(link, verifier, stop, None)
}

pub(crate) fn run_relay_from<R: Radio>(
    mut link: Link<R>,
    verifier: SocketAddr,
    stop: Arc<AtomicBool>,
    source: Option<std::net::IpAddr>,
) -> io::Result<()> {
    let mut session = None;
    'sessions: while !stop.load(Ordering::Relaxed) {
        let msg = match link.recv_message(Duration::from_millis(100)) {
            Ok(m) => m,
            Err(LinkError::Timeout) => continue,
            Err(e) => return Err(link_error(e)),
        };
        match msg.as_slice() {
            [OPEN] => {
                session = connect_from(verifier, source)
                    .and_then(|s| {
                        let mut ch = Framed(s);
                        ch.send(&[KIND_LOGIN])?;
                        Ok((ch, false))
                    })
                    .ok();
                let reply = if session.is_some() { OPEN } else { CLOSE };
                link.send_message(&[reply]).map_err(link_error)?;
            }
            [CLOSE] => session = None,
            [DATA, bytes @ ..] if session.is_some() => {
                let (mut ch, awaiting_m3) = session.take().unwrap();
                // The verifier sends message_4 and admission back to back after message_3.
                let replies = if awaiting_m3 { 2 } else { 1 };
                if ch.send(bytes).is_err() {
                    link.send_message(&[CLOSE]).map_err(link_error)?;
                    continue;
                }
                for _ in 0..replies {
                    let Ok(reply) = ch.recv() else {
                        link.send_message(&[CLOSE]).map_err(link_error)?;
                        continue 'sessions;
                    };
                    LinkChannel(&mut link).send(&reply)?;
                }
                if !awaiting_m3 {
                    session = Some((ch, true));
                }
            }
            _ => {
                session = None;
                link.send_message(&[CLOSE]).map_err(link_error)?;
            }
        }
    }
    Ok(())
}
