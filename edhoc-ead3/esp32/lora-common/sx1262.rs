//! Minimal Semtech SX1262 LoRa driver over esp-idf-hal SPI, shared by esp32/rust-lora-check,
//! esp32/rust-login-lora and esp32/rust-lora-bridge (each includes this file with `#[path]`).
//!
//! Board: Seeed XIAO ESP32S3 (Plus) with the Wio-SX1262 for XIAO module on the B2B connector.
//! The module is stacked on the XIAO pin headers (standalone Wio-SX1262 for XIAO, SKU 113010003), not
//! on the B2B connector. Pins: Meshtastic variants/nrf52840/seeed_xiao_nrf52840_kit/variant.h (default
//! branch) in XIAO D-pin terms, translated with Seeed's XIAO ESP32S3 D-pin table:
//!   SCK D8=GPIO7, MISO D9=GPIO8, MOSI D10=GPIO9, NSS D4=GPIO5, RESET D2=GPIO3, BUSY D3=GPIO4,
//!   DIO1 D1=GPIO2, RXEN D5=GPIO6 (high only while receiving).
//!   DIO2 drives the TX side of the RF switch (SetDio2AsRfSwitchCtrl), DIO3 powers a 1.8 V TCXO.
//!   GPIO5/6 are also the XIAO's I2C pins: these firmwares use no I2C.
//!
//! Radio settings (fixed, see RADIO_DESC): 915.0 MHz, LoRa SF7, BW 125 kHz, CR 4/5, explicit header,
//! CRC on, preamble 8, private sync word 0x1424, TX power 10 dBm (PA config 0x04/0x07, the
//! SX1262 default table, where the power argument is the nominal output), DC-DC regulator.
//! Opcodes and register addresses: SX1261/2 datasheet rev 2.1, sections 13 and 15.

#![allow(dead_code)] // each firmware uses a different subset

use esp_idf_svc::hal::gpio::{Input, InputPin, Output, OutputPin, PinDriver, Pull};
use esp_idf_svc::hal::spi::{config, Dma, SpiAnyPins, SpiDeviceDriver, SpiDriver, SpiDriverConfig};
use esp_idf_svc::hal::units::Hertz;
use esp_idf_svc::sys::EspError;
use std::time::{Duration, Instant};

pub const FREQ_HZ: u64 = 915_000_000;
pub const TX_POWER_DBM: i8 = 10;
pub const RADIO_DESC: &str =
    "sx1262 915.0MHz lora sf7 bw125 cr4/5 explicit_header crc=on preamble=8 sync=0x1424(private) tx_power_dbm=10 tcxo=1.8V(dio3) rfswitch=dio2+rxen(gpio6) regulator=dcdc";

pub const IRQ_TX_DONE: u16 = 1 << 0;
pub const IRQ_RX_DONE: u16 = 1 << 1;
pub const IRQ_HEADER_ERR: u16 = 1 << 5;
pub const IRQ_CRC_ERR: u16 = 1 << 6;
pub const IRQ_TIMEOUT: u16 = 1 << 9;
const IRQ_ALL: u16 = 0x03FF;

pub const REG_SYNC_WORD_MSB: u16 = 0x0740;
const REG_IQ_POLARITY: u16 = 0x0736;

/// A received packet with the radio's packet status (GetPacketStatus).
pub struct RxPacket {
    pub data: Vec<u8>,
    pub rssi_dbm: f32,
    pub snr_db: f32,
}

pub enum RxResult {
    Packet(RxPacket),
    /// A packet arrived but failed its CRC or header check (IRQ status attached); it is dropped.
    Bad(u16),
    None,
}

pub struct Sx1262 {
    spi: SpiDeviceDriver<'static, SpiDriver<'static>>,
    busy: PinDriver<'static, Input>,
    dio1: PinDriver<'static, Input>,
    reset: PinDriver<'static, Output>,
    rxen: PinDriver<'static, Output>,
}

#[derive(Debug)]
pub enum Error {
    Esp(EspError),
    BusyTimeout,
    TxTimeout,
    TooLong(usize),
}

impl From<EspError> for Error {
    fn from(e: EspError) -> Self {
        Error::Esp(e)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Esp(e) => write!(f, "spi/gpio: {e}"),
            Error::BusyTimeout => write!(f, "sx1262 BUSY stuck high"),
            Error::TxTimeout => write!(f, "sx1262 TxDone not seen within 2 s"),
            Error::TooLong(n) => write!(f, "packet of {n} bytes exceeds the 255-byte LoRa payload"),
        }
    }
}

type R<T> = Result<T, Error>;

impl Sx1262 {
    /// Opens the radio on the XIAO ESP32S3 + Wio-SX1262 pins (caller passes spi2 and GPIO 7, 9, 8, 5, 3, 4, 2, 6).
    #[allow(clippy::too_many_arguments)]
    pub fn new<S: SpiAnyPins + 'static>(
        spi: S,
        sck: impl OutputPin + 'static,
        mosi: impl OutputPin + 'static,
        miso: impl InputPin + 'static,
        nss: impl OutputPin + 'static,
        reset: impl OutputPin + 'static,
        busy: impl InputPin + 'static,
        dio1: impl InputPin + 'static,
        rxen: impl OutputPin + 'static,
    ) -> R<Self> {
        // DMA so one transaction can carry a 255-byte payload plus the command header.
        let drv = SpiDriver::new(spi, sck, mosi, Some(miso), &SpiDriverConfig::new().dma(Dma::Auto(512)))?;
        // NSS is the hardware chip select: one SPI transaction = one SX1262 command (NSS low throughout).
        let spi = SpiDeviceDriver::new(drv, Some(nss), &config::Config::new().baudrate(Hertz(8_000_000)))?;
        Ok(Self {
            spi,
            busy: PinDriver::input(busy, Pull::Floating)?,
            dio1: PinDriver::input(dio1, Pull::Floating)?,
            reset: PinDriver::output(reset)?,
            rxen: {
                let mut p = PinDriver::output(rxen)?;
                p.set_low()?;
                p
            },
        })
    }

    fn wait_busy(&self) -> R<()> {
        let t = Instant::now();
        while self.busy.is_high() {
            if t.elapsed() > Duration::from_millis(100) {
                return Err(Error::BusyTimeout);
            }
            std::hint::spin_loop();
        }
        Ok(())
    }

    /// Sends one command (opcode + params) and returns the bytes clocked back (same length).
    fn cmd(&mut self, buf: &mut [u8]) -> R<()> {
        self.wait_busy()?;
        self.spi.transfer_in_place(buf)?;
        Ok(())
    }

    fn w(&mut self, bytes: &[u8]) -> R<()> {
        let mut b = bytes.to_vec();
        self.cmd(&mut b)
    }

    pub fn hard_reset(&mut self) -> R<()> {
        self.reset.set_low()?;
        std::thread::sleep(Duration::from_millis(2));
        self.reset.set_high()?;
        std::thread::sleep(Duration::from_millis(10));
        self.wait_busy()
    }

    /// GetStatus (0xC0): chip mode in bits 6:4, command status in bits 3:1.
    pub fn get_status(&mut self) -> R<u8> {
        let mut b = [0xC0, 0x00];
        self.cmd(&mut b)?;
        Ok(b[1])
    }

    pub fn read_register(&mut self, addr: u16) -> R<u8> {
        let mut b = [0x1D, (addr >> 8) as u8, addr as u8, 0, 0];
        self.cmd(&mut b)?;
        Ok(b[4])
    }

    pub fn write_register(&mut self, addr: u16, v: u8) -> R<()> {
        self.w(&[0x0D, (addr >> 8) as u8, addr as u8, v])
    }

    pub fn get_device_errors(&mut self) -> R<u16> {
        let mut b = [0x17, 0, 0, 0];
        self.cmd(&mut b)?;
        Ok(u16::from_be_bytes([b[2], b[3]]))
    }

    /// SetStandby: 0 = STDBY_RC, 1 = STDBY_XOSC.
    pub fn standby(&mut self, xosc: bool) -> R<()> {
        self.rxen.set_low()?;
        self.w(&[0x80, xosc as u8])
    }

    /// Full configuration for the fixed settings in RADIO_DESC. Leaves the radio in STDBY_RC.
    pub fn init(&mut self) -> R<()> {
        self.hard_reset()?;
        self.standby(false)?;
        // DIO3 -> TCXO 1.8 V (0x02), start-up timeout 5 ms (320 x 15.625 us).
        self.w(&[0x97, 0x02, 0x00, 0x01, 0x40])?;
        // Calibrate all blocks (needed after enabling the TCXO), then clear the XOSC start error.
        self.w(&[0x89, 0x7F])?;
        std::thread::sleep(Duration::from_millis(5));
        self.wait_busy()?;
        self.w(&[0x07, 0x00, 0x00])?; // ClearDeviceErrors
        self.w(&[0x96, 0x01])?; // SetRegulatorMode: DC-DC
        self.w(&[0x9D, 0x01])?; // SetDio2AsRfSwitchCtrl
        self.w(&[0x8A, 0x01])?; // SetPacketType: LoRa
        let f = ((FREQ_HZ << 25) / 32_000_000) as u32; // SetRfFrequency: f * 2^25 / F_XTAL
        self.w(&[0x98, 0xE1, 0xE9])?; // CalibrateImage 902-928 MHz
        self.w(&[0x86, (f >> 24) as u8, (f >> 16) as u8, (f >> 8) as u8, f as u8])?;
        self.w(&[0x95, 0x04, 0x07, 0x00, 0x01])?; // SetPaConfig: SX1262 default table (paDutyCycle 4, hpMax 7)
        self.w(&[0x8E, TX_POWER_DBM as u8, 0x04])?; // SetTxParams: power, ramp 200 us
        self.w(&[0x8B, 0x07, 0x04, 0x01, 0x00])?; // SetModulationParams: SF7, BW125, CR4/5, LDRO off
        self.set_packet_params(255)?;
        self.w(&[0x8F, 0x00, 0x00])?; // SetBufferBaseAddress: TX 0, RX 0 (half-duplex, whole buffer each way)
        // Sync word: private network 0x1424 (the reset value; written so it is explicit).
        self.write_register(REG_SYNC_WORD_MSB, 0x14)?;
        self.write_register(REG_SYNC_WORD_MSB + 1, 0x24)?;
        // Datasheet 15.4 erratum: with standard IQ, bit 2 of 0x0736 must be set.
        let iq = self.read_register(REG_IQ_POLARITY)?;
        self.write_register(REG_IQ_POLARITY, iq | 0x04)?;
        // All IRQs on, TxDone|RxDone|Timeout|CRC|Header errors on DIO1.
        let m = IRQ_TX_DONE | IRQ_RX_DONE | IRQ_TIMEOUT | IRQ_CRC_ERR | IRQ_HEADER_ERR;
        self.w(&[0x08, (IRQ_ALL >> 8) as u8, IRQ_ALL as u8, (m >> 8) as u8, m as u8, 0, 0, 0, 0])?;
        self.clear_irq(IRQ_ALL)
    }

    /// SetPacketParams: preamble 8, explicit header, payload length, CRC on, standard IQ.
    fn set_packet_params(&mut self, len: u8) -> R<()> {
        self.w(&[0x8C, 0x00, 0x08, 0x00, len, 0x01, 0x00])
    }

    pub fn get_irq(&mut self) -> R<u16> {
        let mut b = [0x12, 0, 0, 0];
        self.cmd(&mut b)?;
        Ok(u16::from_be_bytes([b[2], b[3]]))
    }

    pub fn clear_irq(&mut self, mask: u16) -> R<()> {
        self.w(&[0x02, (mask >> 8) as u8, mask as u8])
    }

    pub fn dio1_high(&self) -> bool {
        self.dio1.is_high()
    }

    /// Transmits one packet and blocks until TxDone. Returns the time from SetTx to TxDone (on-air time
    /// plus PA ramp, polled at 1 ms ticks), in microseconds.
    pub fn transmit(&mut self, data: &[u8]) -> R<u64> {
        if data.len() > 255 {
            return Err(Error::TooLong(data.len()));
        }
        self.standby(false)?;
        self.set_packet_params(data.len() as u8)?;
        let mut b = Vec::with_capacity(data.len() + 2);
        b.extend_from_slice(&[0x0E, 0x00]); // WriteBuffer at offset 0
        b.extend_from_slice(data);
        self.cmd(&mut b)?;
        self.clear_irq(IRQ_ALL)?;
        self.w(&[0x83, 0, 0, 0])?; // SetTx, no timeout (TX ends at TxDone)
        let t = Instant::now();
        loop {
            if self.dio1_high() {
                let irq = self.get_irq()?;
                if irq & IRQ_TX_DONE != 0 {
                    let us = t.elapsed().as_micros() as u64;
                    self.clear_irq(IRQ_ALL)?;
                    return Ok(us);
                }
            }
            if t.elapsed() > Duration::from_secs(2) {
                let _ = self.standby(false);
                return Err(Error::TxTimeout);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Enters continuous receive (SetRx timeout 0xFFFFFF). Packet length up to 255.
    pub fn start_rx(&mut self) -> R<()> {
        self.standby(false)?;
        self.set_packet_params(255)?;
        self.clear_irq(IRQ_ALL)?;
        self.rxen.set_high()?;
        self.w(&[0x82, 0xFF, 0xFF, 0xFF])
    }

    /// Non-blocking check for a received packet (radio stays in continuous RX).
    pub fn poll_rx(&mut self) -> R<RxResult> {
        if !self.dio1_high() {
            return Ok(RxResult::None);
        }
        let irq = self.get_irq()?;
        self.clear_irq(IRQ_ALL)?;
        if irq & (IRQ_CRC_ERR | IRQ_HEADER_ERR) != 0 {
            return Ok(RxResult::Bad(irq));
        }
        if irq & IRQ_RX_DONE == 0 {
            return Ok(RxResult::None);
        }
        let mut s = [0x13, 0, 0, 0]; // GetRxBufferStatus: length, start offset
        self.cmd(&mut s)?;
        let (len, start) = (s[2] as usize, s[3]);
        let mut p = [0x14, 0, 0, 0, 0]; // GetPacketStatus: RssiPkt, SnrPkt, SignalRssiPkt
        self.cmd(&mut p)?;
        let mut b = vec![0u8; 3 + len];
        b[0] = 0x1E; // ReadBuffer(offset), one NOP, then data
        b[1] = start;
        self.cmd(&mut b)?;
        Ok(RxResult::Packet(RxPacket {
            data: b[3..].to_vec(),
            rssi_dbm: -(p[2] as f32) / 2.0,
            snr_db: (p[3] as i8) as f32 / 4.0,
        }))
    }

    /// Blocking receive with a software timeout; leaves the radio in standby afterwards.
    /// Packets that fail CRC/header checks are counted in `bad` and skipped.
    pub fn receive(&mut self, timeout: Duration, bad: &mut u32) -> R<Option<RxPacket>> {
        self.start_rx()?;
        let t = Instant::now();
        loop {
            match self.poll_rx()? {
                RxResult::Packet(p) => {
                    self.standby(false)?;
                    return Ok(Some(p));
                }
                RxResult::Bad(_) => *bad += 1,
                RxResult::None => {}
            }
            if t.elapsed() > timeout {
                self.standby(false)?;
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}
