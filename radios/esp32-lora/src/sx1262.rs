//! Minimal Semtech SX1262 driver (LoRa packet mode) over ESP-IDF SPI, written from the SX126x command set.
//! Polls the IRQ status over SPI (DIO1 is wired but not needed). Implements `lora_link::Radio`.
//!
//! Wiring on the Wio-SX1262 for XIAO (Seeed schematic; verified on first power-up by `check()`):
//! NSS = GPIO4 (D3), SCK = GPIO7 (D8), MISO = GPIO8 (D9), MOSI = GPIO9 (D10), RESET = GPIO3 (D2),
//! BUSY = GPIO2 (D1), DIO1 = GPIO1 (D0), RF switch = GPIO5 (D4). TCXO powered from DIO3.

use esp_idf_svc::hal::delay::FreeRtos;
use esp_idf_svc::hal::gpio::{Input, Output, PinDriver};
use esp_idf_svc::hal::spi::{SpiDeviceDriver, SpiDriver};
use std::io;
use std::time::{Duration, Instant};

pub struct LoraParams {
    pub freq_hz: u32,
    pub sf: u8,
    /// SX126x bandwidth code: 0x04 = 125 kHz, 0x05 = 250 kHz, 0x06 = 500 kHz.
    pub bw: u8,
    /// Coding rate code: 0x01 = 4/5.
    pub cr: u8,
    pub power_dbm: i8,
    pub preamble: u16,
    /// TCXO voltage code for SetDio3AsTcxoCtrl: 0x02 = 1.8 V.
    pub tcxo: u8,
    /// Level that selects the receive path on the RF switch pin (unknown polarity: configurable).
    pub rf_sw_rx_level_high: bool,
}

impl Default for LoraParams {
    fn default() -> Self {
        // US 902-928 MHz band, one channel; SF7/125 kHz/4-5 for the shortest airtime at short range.
        LoraParams { freq_hz: 915_000_000, sf: 7, bw: 0x04, cr: 0x01, power_dbm: 14, preamble: 8, tcxo: 0x02, rf_sw_rx_level_high: true }
    }
}

pub struct Sx1262<'d> {
    spi: SpiDeviceDriver<'d, SpiDriver<'d>>,
    busy: PinDriver<'d, Input>,
    reset: PinDriver<'d, Output>,
    rf_sw: PinDriver<'d, Output>,
    p: LoraParams,
    pub last_rssi_dbm: i16,
    pub last_snr_db: i8,
}

const IRQ_TX_DONE: u16 = 1 << 0;
const IRQ_RX_DONE: u16 = 1 << 1;
const IRQ_HEADER_ERR: u16 = 1 << 5;
const IRQ_CRC_ERR: u16 = 1 << 6;
const IRQ_TIMEOUT: u16 = 1 << 9;

fn err(msg: &str) -> io::Error {
    io::Error::other(msg.to_string())
}

impl<'d> Sx1262<'d> {
    pub fn new(spi: SpiDeviceDriver<'d, SpiDriver<'d>>, busy: PinDriver<'d, Input>,
               reset: PinDriver<'d, Output>, rf_sw: PinDriver<'d, Output>, p: LoraParams)
               -> io::Result<Self> {
        let mut s = Sx1262 { spi, busy, reset, rf_sw, p, last_rssi_dbm: 0, last_snr_db: 0 };
        s.init()?;
        Ok(s)
    }

    fn wait_busy(&self) -> io::Result<()> {
        let t = Instant::now();
        while self.busy.is_high() {
            if t.elapsed() > Duration::from_millis(500) {
                return Err(err("sx1262 BUSY stuck high (wiring or power?)"));
            }
            FreeRtos::delay_ms(1);
        }
        Ok(())
    }

    fn cmd(&mut self, op: u8, args: &[u8]) -> io::Result<()> {
        self.wait_busy()?;
        let mut buf = Vec::with_capacity(1 + args.len());
        buf.push(op);
        buf.extend_from_slice(args);
        self.spi.write(&buf).map_err(|e| err(&format!("spi write: {e:?}")))
    }

    /// Command with `n` response bytes after the status byte.
    fn read_cmd(&mut self, op: u8, prefix: &[u8], n: usize) -> io::Result<Vec<u8>> {
        self.wait_busy()?;
        let mut buf = vec![0u8; 1 + prefix.len() + 1 + n];
        buf[0] = op;
        buf[1..1 + prefix.len()].copy_from_slice(prefix);
        self.spi.transfer_in_place(&mut buf).map_err(|e| err(&format!("spi transfer: {e:?}")))?;
        Ok(buf[2 + prefix.len()..].to_vec())
    }

    fn init(&mut self) -> io::Result<()> {
        let _ = self.reset.set_low();
        FreeRtos::delay_ms(2);
        let _ = self.reset.set_high();
        FreeRtos::delay_ms(10);
        self.cmd(0x80, &[0x00])?; // SetStandby(STDBY_RC)
        self.cmd(0x97, &[self.p.tcxo, 0x00, 0x01, 0x40])?; // SetDio3AsTcxoCtrl(voltage, 5 ms)
        self.cmd(0x89, &[0x7F])?; // Calibrate(all)
        FreeRtos::delay_ms(5);
        self.cmd(0x96, &[0x01])?; // SetRegulatorMode(DC-DC)
        self.cmd(0x8A, &[0x01])?; // SetPacketType(LoRa)
        let f = ((self.p.freq_hz as u64) << 25) / 32_000_000;
        self.cmd(0x86, &(f as u32).to_be_bytes())?; // SetRfFrequency
        self.cmd(0x98, &[0xE1, 0xE9])?; // CalibrateImage(902-928 MHz)
        self.cmd(0x95, &[0x04, 0x07, 0x00, 0x01])?; // SetPaConfig (SX1262, up to +22 dBm)
        self.cmd(0x8E, &[self.p.power_dbm as u8, 0x04])?; // SetTxParams(power, 200 us ramp)
        self.cmd(0x8F, &[0x00, 0x00])?; // SetBufferBaseAddress(tx 0, rx 0)
        let ldro = u8::from(self.p.sf >= 11 && self.p.bw == 0x04);
        self.cmd(0x8B, &[self.p.sf, self.p.bw, self.p.cr, ldro])?; // SetModulationParams
        let irq = IRQ_TX_DONE | IRQ_RX_DONE | IRQ_HEADER_ERR | IRQ_CRC_ERR | IRQ_TIMEOUT;
        self.cmd(0x08, &[(irq >> 8) as u8, irq as u8, (irq >> 8) as u8, irq as u8, 0, 0, 0, 0])?; // SetDioIrqParams
        self.cmd(0x02, &[0xFF, 0xFF])?; // ClearIrqStatus
        Ok(())
    }

    /// Device error flags (GetDeviceErrors); 0 means none. Bit 5 = XOSC start error (TCXO voltage wrong?).
    pub fn check(&mut self) -> io::Result<u16> {
        let r = self.read_cmd(0x17, &[], 2)?;
        Ok(u16::from_be_bytes([r[0], r[1]]))
    }

    fn packet_params(&mut self, len: u8) -> io::Result<()> {
        let pre = self.p.preamble.to_be_bytes();
        self.cmd(0x8C, &[pre[0], pre[1], 0x00, len, 0x01, 0x00]) // explicit header, CRC on, standard IQ
    }

    fn irq(&mut self) -> io::Result<u16> {
        let r = self.read_cmd(0x12, &[], 2)?;
        Ok(u16::from_be_bytes([r[0], r[1]]))
    }

    fn set_rx_path(&mut self, rx: bool) {
        let high = rx == self.p.rf_sw_rx_level_high;
        let _ = if high { self.rf_sw.set_high() } else { self.rf_sw.set_low() };
    }
}

impl lora_link::Radio for Sx1262<'_> {
    fn max_frame(&self) -> usize {
        200
    }

    fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        if frame.len() > 255 {
            return Err(err("frame too long"));
        }
        self.cmd(0x80, &[0x00])?;
        self.packet_params(frame.len() as u8)?;
        let mut w = Vec::with_capacity(1 + frame.len());
        w.push(0x00);
        w.extend_from_slice(frame);
        self.cmd(0x0E, &w)?; // WriteBuffer(offset 0)
        self.cmd(0x02, &[0xFF, 0xFF])?;
        self.set_rx_path(false);
        self.cmd(0x83, &[0x00, 0x00, 0x00])?; // SetTx(no timeout)
        let t = Instant::now();
        loop {
            let irq = self.irq()?;
            if irq & IRQ_TX_DONE != 0 {
                break;
            }
            if t.elapsed() > Duration::from_secs(3) {
                return Err(err("sx1262 tx timeout"));
            }
            FreeRtos::delay_ms(1);
        }
        self.cmd(0x02, &[0xFF, 0xFF])
    }

    fn recv(&mut self, timeout: Duration) -> io::Result<Option<Vec<u8>>> {
        self.cmd(0x80, &[0x00])?;
        self.packet_params(255)?;
        self.cmd(0x02, &[0xFF, 0xFF])?;
        self.set_rx_path(true);
        // SetRx timeout in units of 15.625 us (max 0xFFFFFE).
        let ticks = ((timeout.as_micros() * 64 / 1000) as u64).clamp(1, 0xFF_FFFE) as u32;
        let t = ticks.to_be_bytes();
        self.cmd(0x82, &[t[1], t[2], t[3]])?;
        let started = Instant::now();
        loop {
            let irq = self.irq()?;
            if irq & IRQ_RX_DONE != 0 {
                self.cmd(0x02, &[0xFF, 0xFF])?;
                if irq & (IRQ_CRC_ERR | IRQ_HEADER_ERR) != 0 {
                    return Ok(None); // corrupted frame: treated as lost
                }
                let st = self.read_cmd(0x13, &[], 2)?; // GetRxBufferStatus -> len, start
                let (len, start) = (st[0] as usize, st[1]);
                let data = self.read_cmd(0x1E, &[start], len)?; // ReadBuffer(offset) (one NOP after offset)
                let ps = self.read_cmd(0x14, &[], 3)?; // GetPacketStatus
                self.last_rssi_dbm = -(ps[0] as i16) / 2;
                self.last_snr_db = (ps[1] as i8) / 4;
                return Ok(Some(data));
            }
            if irq & IRQ_TIMEOUT != 0 {
                self.cmd(0x02, &[0xFF, 0xFF])?;
                return Ok(None);
            }
            if started.elapsed() > timeout + Duration::from_millis(200) {
                self.cmd(0x80, &[0x00])?;
                return Ok(None);
            }
            FreeRtos::delay_ms(1);
        }
    }
}
