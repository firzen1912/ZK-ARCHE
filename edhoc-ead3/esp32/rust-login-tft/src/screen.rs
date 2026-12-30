use embedded_graphics::{
    mono_font::{
        ascii::{FONT_10X20, FONT_8X13},
        MonoTextStyleBuilder,
    },
    pixelcolor::Rgb565,
    prelude::*,
    text::{Baseline, Text},
};
use esp_idf_svc::hal::{
    delay::FreeRtos,
    gpio::{AnyInputPin, Output, PinDriver, Pins},
    spi::{config::Config, SpiDeviceDriver, SpiDriver, SPI2},
    units::FromValueType,
};
use mipidsi::{
    interface::SpiInterface,
    models::ST7789,
    options::{ColorInversion, Orientation, Rotation},
    Builder, Display,
};
use zk_ead3::flow::InitiatorReport;

use super::{CAMPAIGN, DEV_SECRET, GATEWAY};

type Out = PinDriver<'static, Output>;
type Spi = SpiDeviceDriver<'static, SpiDriver<'static>>;
type Panel<'a> = Display<SpiInterface<'a, Spi, Out>, ST7789, Out>;

pub struct Screen<'a> {
    panel: Panel<'a>,
    // Dropping either driver would reset the pin.
    _power: Out,
    _backlight: Out,
    roles: String,
    times: String,
    runs: usize,
    failed: usize,
}

impl<'a> Screen<'a> {
    pub fn new(spi: SPI2<'static>, pins: Pins, buf: &'a mut [u8]) -> Result<Self, String> {
        let err = |e: esp_idf_svc::sys::EspError| e.to_string();
        let mut power = PinDriver::output(pins.gpio7).map_err(err)?;
        power.set_high().map_err(err)?;
        FreeRtos::delay_ms(20);
        let mut light = PinDriver::output(pins.gpio45).map_err(err)?;
        let dc = PinDriver::output(pins.gpio40).map_err(err)?;
        let rst = PinDriver::output(pins.gpio41).map_err(err)?;
        let device = SpiDeviceDriver::new_single(
            spi,
            pins.gpio36,
            pins.gpio35,
            None::<AnyInputPin>,
            Some(pins.gpio42),
            &Default::default(),
            &Config::new().baudrate(40.MHz().into()),
        )
        .map_err(err)?;
        let mut panel = Builder::new(ST7789, SpiInterface::new(device, dc, buf))
            .display_size(135, 240)
            .display_offset(52, 40)
            .orientation(Orientation::new().rotate(Rotation::Deg90))
            .invert_colors(ColorInversion::Inverted)
            .reset_pin(rst)
            .init(&mut FreeRtos)
            .map_err(|e| format!("{e:?}"))?;
        panel.clear(Rgb565::BLACK).map_err(|e| format!("{e:?}"))?;
        light.set_high().map_err(err)?;

        // run_login_campaign.py names campaigns <device>_rolesN_<timestamp>.
        let roles = if DEV_SECRET.is_none() {
            Some(0)
        } else {
            CAMPAIGN
                .split('_')
                .find_map(|s| s.strip_prefix("roles")?.parse::<usize>().ok())
        };
        Ok(Self {
            panel,
            _power: power,
            _backlight: light,
            roles: roles.map_or_else(|| "?".into(), |n| n.to_string()),
            times: "total -- ms   proof -- ms".into(),
            runs: 0,
            failed: 0,
        })
    }

    pub fn finish(&mut self, report: Option<&InitiatorReport>) {
        self.runs += 1;
        if let Some(rep) = report {
            self.roles = rep.n_roles.to_string();
            self.times = format!(
                "total {} ms  proof {} ms",
                rep.total.as_millis(),
                rep.prove.as_millis()
            );
            self.show("ADMITTED");
        } else {
            self.failed += 1;
            self.times = "total -- ms   proof -- ms".into();
            self.show("FAILED");
        }
    }

    pub fn show(&mut self, status: &str) {
        let color = match status {
            "ADMITTED" => Rgb565::GREEN,
            "FAILED" => Rgb565::RED,
            _ => Rgb565::YELLOW,
        };
        let mut signal = super::rssi();
        if signal.is_empty() {
            signal.push_str("--");
        }
        let counts = format!(
            "ok {} failed {} total {}",
            self.runs - self.failed,
            self.failed,
            self.runs
        );
        // Opaque padded rows erase old digits without blanking the whole panel.
        for (x, y, line, font, ink) in [
            (4, 1, "ZK-ARCHE".into(), &FONT_10X20, Rgb565::CYAN),
            (
                96,
                5,
                format!("policy: {} roles  ", self.roles),
                &FONT_8X13,
                Rgb565::WHITE,
            ),
            (
                4,
                24,
                format!("Wi-Fi {signal:>4} dBm"),
                &FONT_8X13,
                Rgb565::WHITE,
            ),
            (
                4,
                40,
                format!("Gateway {GATEWAY}"),
                &FONT_8X13,
                Rgb565::WHITE,
            ),
            (4, 57, format!("{status:<12}"), &FONT_10X20, color),
            (
                4,
                85,
                format!("{:<29}", self.times),
                &FONT_8X13,
                Rgb565::WHITE,
            ),
            (4, 108, counts, &FONT_8X13, Rgb565::CYAN),
        ] {
            let style = MonoTextStyleBuilder::new()
                .font(font)
                .text_color(ink)
                .background_color(Rgb565::BLACK)
                .build();
            if Text::with_baseline(&line, Point::new(x, y), style, Baseline::Top)
                .draw(&mut self.panel)
                .is_err()
            {
                println!("# TFT draw failed");
                break;
            }
        }
    }
}
