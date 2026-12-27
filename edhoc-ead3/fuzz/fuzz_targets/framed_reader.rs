//! The 2-byte length-prefixed frame reader used on TCP: reads frames until an error/EOF.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::io::{self, Cursor, Read, Write};
use zk_ead3::flow::{Channel, Framed, MAX_FRAME};

struct Stream(Cursor<Vec<u8>>);
impl Read for Stream {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.0.read(b)
    }
}
impl Write for Stream {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let mut f = Framed(Stream(Cursor::new(data.to_vec())));
    let mut total = 0usize;
    while let Ok(m) = f.recv() {
        assert!(m.len() <= MAX_FRAME);
        total += 2 + m.len();
        assert!(total <= data.len());
    }
});
