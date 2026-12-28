//! One synchronous bridge session at a time, as in scripts/lora_bridge.py.
use super::{sys, ADDRESS, ENDPOINT, TIMEOUT};
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{TcpListener, TcpStream},
    time::Instant,
};

// Same upper bound and network byte order as zk_ead3::flow::Framed.
const MAX_FRAME: usize = 4096;
const MAX_LINE: usize = 2 * MAX_FRAME + 2;

fn add_address() {
    // OpenThread copies this external unicast address. IDF's netif glue
    // mirrors it into lwIP asynchronously via the default event loop.
    let mut addr = sys::otNetifAddress::default();
    addr.mAddress.mFields.m8 = ADDRESS.octets();
    addr.mPrefixLength = 64;
    addr.mAddressOrigin = sys::OT_ADDRESS_ORIGIN_MANUAL as u8;
    addr.set_mPreferred(true);
    addr.set_mValid(true);
    unsafe {
        assert!(sys::esp_openthread_lock_acquire(u32::MAX));
        let result = sys::otIp6AddUnicastAddress(sys::esp_openthread_get_instance(), &addr);
        sys::esp_openthread_lock_release();
        assert_eq!(result, sys::otError_OT_ERROR_NONE);
    }
}

fn host_line() -> io::Result<Vec<u8>> {
    let start = Instant::now();
    let mut line = Vec::new();
    while start.elapsed() < TIMEOUT {
        let mut byte = 0u8;
        let n = unsafe {
            sys::usb_serial_jtag_read_bytes(
                (&mut byte as *mut u8).cast(),
                1,
                sys::configTICK_RATE_HZ,
            )
        };
        if n < 0 {
            return Err(io::Error::other("USB read"));
        }
        if n == 0 {
            continue;
        }
        match byte {
            b'\n' => return Ok(line),
            b'\r' => continue,
            _ if line.len() == MAX_LINE => return Err(ErrorKind::InvalidData.into()),
            _ => line.push(byte),
        }
    }
    Err(ErrorKind::TimedOut.into())
}

fn relay(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    if host_line()? != b"A" {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut frame = vec![0; MAX_FRAME];
    loop {
        let mut header = [0; 2];
        if stream.read(&mut header[..1])? == 0 {
            return Ok(());
        }
        stream.read_exact(&mut header[1..])?;
        let msg = frame
            .get_mut(..u16::from_be_bytes(header) as usize)
            .ok_or(ErrorKind::InvalidData)?;
        stream.read_exact(msg)?;
        let mut line = String::with_capacity(2 + 2 * msg.len());
        line.push_str("M ");
        for byte in msg {
            use std::fmt::Write;
            write!(line, "{byte:02x}").unwrap();
        }
        println!("{line}");
        io::stdout().flush()?;
        let reply = host_line()?;
        let hex = reply.strip_prefix(b"M ").ok_or(ErrorKind::InvalidData)?;
        if hex.len() % 2 != 0 {
            return Err(ErrorKind::InvalidData.into());
        }
        for (dest, pair) in frame.iter_mut().zip(hex.chunks_exact(2)) {
            let digit = |b: u8| (b as char).to_digit(16).ok_or(ErrorKind::InvalidData);
            *dest = (digit(pair[0])? * 16 + digit(pair[1])?) as u8;
        }
        let len = hex.len() / 2;
        stream.write_all(&(len as u16).to_be_bytes())?;
        stream.write_all(&frame[..len])?;
    }
}

pub fn run(deadline: Instant) -> ! {
    let mut config = sys::usb_serial_jtag_driver_config_t {
        rx_buffer_size: 9216,
        tx_buffer_size: 9216,
    };
    unsafe {
        assert_eq!(sys::usb_serial_jtag_driver_install(&mut config), 0);
        sys::esp_vfs_usb_serial_jtag_use_driver();
    }
    add_address();
    let listener = super::startup::wait_for(deadline, std::time::Duration::from_millis(100), || {
        match TcpListener::bind(ENDPOINT) {
            Ok(socket) => Some(socket),
            Err(e) if e.kind() == ErrorKind::AddrNotAvailable => None,
            Err(e) => super::startup_failed(&format!("bind {e}")),
        }
    })
    .unwrap_or_else(|| super::startup_failed("gateway bind timeout"));
    println!("# gateway ready");
    loop {
        let (stream, _) = listener.accept().expect("accept");
        println!("O 0 0");
        io::stdout().flush().unwrap();
        let result = relay(stream);
        println!("C");
        io::stdout().flush().unwrap();
        if let Err(e) = result {
            println!("# relay error {e}");
        }
    }
}
