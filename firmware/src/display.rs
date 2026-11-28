use anyhow::{anyhow, Result};
use embedded_graphics::mono_font::ascii::{FONT_6X10, FONT_9X15_BOLD};
use embedded_graphics::mono_font::{MonoTextStyle, MonoTextStyleBuilder};
use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{
    Circle, CornerRadii, Line, PrimitiveStyle, PrimitiveStyleBuilder, Rectangle, RoundedRectangle,
};
use embedded_graphics::text::{Alignment, Baseline, Text, TextStyleBuilder};
use embedded_hal::spi::MODE_3;
use esp_idf_svc::hal::delay::Ets;
use esp_idf_svc::hal::gpio::{AnyIOPin, AnyOutputPin, Output, PinDriver};
use esp_idf_svc::hal::peripheral::Peripheral;
use esp_idf_svc::hal::spi::{SpiConfig, SpiDeviceDriver, SpiDriverConfig, SPI2};
use esp_idf_svc::hal::units::FromValueType;
use mipidsi::interface::SpiInterface;
use mipidsi::models::ST7789;
use mipidsi::options::{ColorInversion, ColorOrder};
use mipidsi::Builder;
use qrcodegen::{QrCode, QrCodeEcc};

pub const SCREEN_W: i32 = 240;
pub const SCREEN_H: i32 = 240;
/// Top area reserved for QR code + white quiet zone; bottom bar shows status/countdown.
const QR_AREA_H: i32 = 208;
const STATUS_BAR_Y: i32 = QR_AREA_H;
const STATUS_BAR_H: i32 = SCREEN_H - QR_AREA_H;
/// Display-only timezone offset for the Standby HUD clock (UTC+3).
/// All cryptographic QR timestamps remain standard UTC Unix epoch seconds.
const DISPLAY_TZ_OFFSET_SECS: i64 = 3 * 3600;

// Solana-themed HUD palette (RGB565: R 0..31, G 0..63, B 0..31)
const BG_MIDNIGHT: Rgb565 = Rgb565::new(1, 2, 5);
const FRAME_INNER: Rgb565 = Rgb565::new(4, 9, 14);
const DIVIDER_COLOR: Rgb565 = Rgb565::new(5, 11, 16);
const SOL_MINT: Rgb565 = Rgb565::new(2, 60, 18);
const SOL_MINT_DIM: Rgb565 = Rgb565::new(1, 22, 8);
const SOL_TEAL: Rgb565 = Rgb565::new(4, 46, 28);
const SOL_PURPLE: Rgb565 = Rgb565::new(19, 17, 31);
const HEADER_PILL_FILL: Rgb565 = Rgb565::new(3, 7, 11);
const HEADER_PILL_BORDER: Rgb565 = Rgb565::new(6, 14, 20);
const STATUS_PILL_FILL: Rgb565 = Rgb565::new(3, 6, 11);
const AMBER_BRIGHT: Rgb565 = Rgb565::new(31, 46, 4);
const AMBER_DIM: Rgb565 = Rgb565::new(14, 20, 2);
const TEXT_SUBTITLE: Rgb565 = Rgb565::new(18, 40, 24);
const TEXT_MUTED: Rgb565 = Rgb565::new(14, 30, 19);
const TEXT_CLOCK: Rgb565 = Rgb565::new(24, 52, 28);

/// Wrapper for the 7-pin (CS-less) 240x240 ST7789 TFT display.
///
/// Wiring:
/// - GND -> GND
/// - VCC -> 3V3 (NEVER 5V!)
/// - SCL -> GPIO 12 (SPI2 SCLK)
/// - SDA -> GPIO 11 (SPI2 MOSI)
/// - RES -> GPIO 10
/// - DC  -> GPIO 9
/// - BLK -> 3V3
pub struct AttendanceDisplay<'a> {
    display: mipidsi::Display<
        SpiInterface<
            'a,
            SpiDeviceDriver<'a, esp_idf_svc::hal::spi::SpiDriver<'a>>,
            PinDriver<'a, AnyOutputPin, Output>,
        >,
        ST7789,
        PinDriver<'a, AnyOutputPin, Output>,
    >,
}

impl<'a> AttendanceDisplay<'a> {
    pub fn init(
        spi2: impl Peripheral<P = SPI2> + 'a,
        sclk: impl Peripheral<P = impl esp_idf_svc::hal::gpio::OutputPin> + 'a,
        mosi: impl Peripheral<P = impl esp_idf_svc::hal::gpio::OutputPin> + 'a,
        dc_pin: AnyOutputPin,
        rst_pin: AnyOutputPin,
        spi_buf: &'a mut [u8],
    ) -> Result<Self> {
        let driver_cfg = SpiDriverConfig::new();
        // 7-pin ST7789 without CS requires SPI Mode 3 (CPOL=1, CPHA=1).
        // 26 MHz is fast for 240x240 updates and reliable over jumper wires.
        let spi_cfg = SpiConfig::new()
            .baudrate(26.MHz().into())
            .data_mode(MODE_3);

        let spi_device = SpiDeviceDriver::new_single(
            spi2,
            sclk,
            mosi,
            Option::<AnyIOPin>::None,
            Option::<AnyOutputPin>::None,
            &driver_cfg,
            &spi_cfg,
        )?;

        let dc = PinDriver::output(dc_pin)?;
        let rst = PinDriver::output(rst_pin)?;
        let mut delay = Ets;

        let di = SpiInterface::new(spi_device, dc, spi_buf);
        let mut display = Builder::new(ST7789, di)
            .reset_pin(rst)
            .display_size(SCREEN_W as u16, SCREEN_H as u16)
            .color_order(ColorOrder::Rgb)
            .invert_colors(ColorInversion::Inverted)
            .init(&mut delay)
            .map_err(|e| anyhow!("ST7789 init failed: {e:?}"))?;

        display
            .clear(Rgb565::BLACK)
            .map_err(|e| anyhow!("display clear failed: {e:?}"))?;

        Ok(Self { display })
    }

    /// Show a simple boot / status splash message while connecting Wi-Fi & SNTP.
    pub fn show_boot_status(&mut self, title: &str, line1: &str, line2: &str) -> Result<()> {
        self.display
            .clear(Rgb565::new(1, 3, 5))
            .map_err(|e| anyhow!("clear failed: {e:?}"))?;

        let title_style = MonoTextStyle::new(&FONT_9X15_BOLD, Rgb565::new(2, 60, 18));
        let body_style = MonoTextStyle::new(&FONT_6X10, Rgb565::WHITE);
        let muted_style = MonoTextStyle::new(&FONT_6X10, Rgb565::new(20, 42, 24));

        Text::new(title, Point::new(14, 48), title_style)
            .draw(&mut self.display)
            .map_err(|e| anyhow!("draw failed: {e:?}"))?;
        Text::new(line1, Point::new(14, 96), body_style)
            .draw(&mut self.display)
            .map_err(|e| anyhow!("draw failed: {e:?}"))?;
        Text::new(line2, Point::new(14, 122), muted_style)
            .draw(&mut self.display)
            .map_err(|e| anyhow!("draw failed: {e:?}"))?;
        Ok(())
    }

    /// Render the signed attendance URL as a high-contrast black-on-white QR code
    /// centered inside the top 240x208 area (with a clean white quiet zone).
    pub fn draw_qr(&mut self, url: &str) -> Result<()> {
        let qr = QrCode::encode_text(url, QrCodeEcc::Low)
            .map_err(|e| anyhow!("QR encode failed (url len {}): {e:?}", url.len()))?;
        let modules = qr.size();

        // Fill the entire QR region with pure white for maximum camera contrast & quiet zone.
        Rectangle::new(Point::new(0, 0), Size::new(SCREEN_W as u32, QR_AREA_H as u32))
            .into_styled(PrimitiveStyle::with_fill(Rgb565::WHITE))
            .draw(&mut self.display)
            .map_err(|e| anyhow!("fill white failed: {e:?}"))?;

        // Reserve at least 2 modules quiet zone around the QR matrix.
        let max_side = QR_AREA_H.min(SCREEN_W);
        let scale = (max_side / (modules + 4)).max(2);
        let qr_px = modules * scale;
        let offset_x = (SCREEN_W - qr_px) / 2;
        let offset_y = (QR_AREA_H - qr_px) / 2;

        let black = PrimitiveStyle::with_fill(Rgb565::BLACK);
        for y in 0..modules {
            for x in 0..modules {
                if qr.get_module(x, y) {
                    Rectangle::new(
                        Point::new(offset_x + x * scale, offset_y + y * scale),
                        Size::new(scale as u32, scale as u32),
                    )
                    .into_styled(black)
                    .draw(&mut self.display)
                    .map_err(|e| anyhow!("draw module failed: {e:?}"))?;
                }
            }
        }
        Ok(())
    }

    /// Redraw only the bottom 32px status bar (fast flicker-free updates every 1-3s).
    pub fn draw_status_bar(
        &mut self,
        event_id: &str,
        secs_left: u64,
        count: u64,
        last_attendee: &str,
    ) -> Result<()> {
        Rectangle::new(
            Point::new(0, STATUS_BAR_Y),
            Size::new(SCREEN_W as u32, STATUS_BAR_H as u32),
        )
        .into_styled(PrimitiveStyle::with_fill(Rgb565::new(2, 5, 8)))
        .draw(&mut self.display)
        .map_err(|e| anyhow!("status bar fill failed: {e:?}"))?;

        let accent_style = MonoTextStyle::new(&FONT_6X10, Rgb565::new(2, 60, 18));
        let white_style = MonoTextStyle::new(&FONT_6X10, Rgb565::WHITE);

        let display_event: String = if event_id.chars().count() > 16 {
            let prefix: String = event_id.chars().take(14).collect();
            format!("{prefix}..")
        } else {
            event_id.to_string()
        };

        let top_line = format!("{} | #{} | {}s", display_event, count, secs_left);
        Text::new(&top_line, Point::new(8, STATUS_BAR_Y + 12), white_style)
            .draw(&mut self.display)
            .map_err(|e| anyhow!("draw top status failed: {e:?}"))?;

        let bottom_line = if last_attendee.is_empty() {
            "Scan QR to check in".to_string()
        } else {
            format!("OK: {last_attendee}")
        };
        Text::new(&bottom_line, Point::new(8, STATUS_BAR_Y + 26), accent_style)
            .draw(&mut self.display)
            .map_err(|e| anyhow!("draw bottom status failed: {e:?}"))?;

        Ok(())
    }

    /// Draw a single angled Solana-style parallelogram bar using crisp 1px scanlines.
    fn draw_solana_bar(
        &mut self,
        x_left: i32,
        y_top: i32,
        total_w: i32,
        height: i32,
        slant_right: bool,
        color: Rgb565,
    ) -> Result<()> {
        let style = PrimitiveStyle::with_fill(color);
        let slant = height - 1;
        let body_w = (total_w - slant).max(1) as u32;
        for dy in 0..height {
            let offset = if slant_right { slant - dy } else { dy };
            Rectangle::new(Point::new(x_left + offset, y_top + dy), Size::new(body_w, 1))
                .into_styled(style)
                .draw(&mut self.display)
                .map_err(|e| anyhow!("draw solana bar failed: {e:?}"))?;
        }
        Ok(())
    }

    /// Draw the full-screen static Solana HUD Standby screen once when entering Standby.
    /// Dynamic zones (top-right pulsing indicator and bottom-right UTC+3 clock) are updated
    /// flicker-free at 1Hz by `draw_standby_tick`.
    pub fn draw_standby_static(&mut self, device_short: &str) -> Result<()> {
        self.display
            .clear(BG_MIDNIGHT)
            .map_err(|e| anyhow!("standby clear failed: {e:?}"))?;

        // Subtle thin inner HUD border (x=6..234, y=6..234)
        Rectangle::new(Point::new(6, 6), Size::new(228, 228))
            .into_styled(PrimitiveStyle::with_stroke(FRAME_INNER, 1))
            .draw(&mut self.display)
            .map_err(|e| anyhow!("standby frame failed: {e:?}"))?;

        // 4 neon L-shaped corner brackets (2px thick, 18px arms)
        let mint_fill = PrimitiveStyle::with_fill(SOL_MINT);
        let purple_fill = PrimitiveStyle::with_fill(SOL_PURPLE);
        let corners = [
            // Top-left (Mint)
            (Point::new(2, 2), Size::new(18, 2), mint_fill),
            (Point::new(2, 2), Size::new(2, 18), mint_fill),
            // Top-right (Purple)
            (Point::new(220, 2), Size::new(18, 2), purple_fill),
            (Point::new(236, 2), Size::new(2, 18), purple_fill),
            // Bottom-left (Purple)
            (Point::new(2, 236), Size::new(18, 2), purple_fill),
            (Point::new(2, 220), Size::new(2, 18), purple_fill),
            // Bottom-right (Mint)
            (Point::new(220, 236), Size::new(18, 2), mint_fill),
            (Point::new(236, 220), Size::new(2, 18), mint_fill),
        ];
        for (pt, sz, style) in corners {
            Rectangle::new(pt, sz)
                .into_styled(style)
                .draw(&mut self.display)
                .map_err(|e| anyhow!("standby corner failed: {e:?}"))?;
        }

        // Top header left: AttendSol brand in bold Solana Mint
        let brand_style = MonoTextStyle::new(&FONT_9X15_BOLD, SOL_MINT);
        Text::new("AttendSol", Point::new(14, 27), brand_style)
            .draw(&mut self.display)
            .map_err(|e| anyhow!("standby brand failed: {e:?}"))?;

        // Top header right: STANDBY pill container (x=152..226, y=13..31)
        let header_pill_style = PrimitiveStyleBuilder::new()
            .fill_color(HEADER_PILL_FILL)
            .stroke_color(HEADER_PILL_BORDER)
            .stroke_width(1)
            .build();
        RoundedRectangle::new(
            Rectangle::new(Point::new(152, 13), Size::new(74, 18)),
            CornerRadii::new(Size::new(8, 8)),
        )
        .into_styled(header_pill_style)
        .draw(&mut self.display)
        .map_err(|e| anyhow!("standby header pill failed: {e:?}"))?;

        let standby_label_style = MonoTextStyleBuilder::new()
            .font(&FONT_6X10)
            .text_color(Rgb565::WHITE)
            .background_color(HEADER_PILL_FILL)
            .build();
        Text::new("STANDBY", Point::new(173, 25), standby_label_style)
            .draw(&mut self.display)
            .map_err(|e| anyhow!("standby header label failed: {e:?}"))?;

        // Centered Solana-inspired 3-bar emblem (x=84..156, y=50..92) with flanking HUD ticks
        let divider_style = PrimitiveStyle::with_stroke(DIVIDER_COLOR, 1);
        Line::new(Point::new(58, 71), Point::new(72, 71))
            .into_styled(divider_style)
            .draw(&mut self.display)
            .map_err(|e| anyhow!("standby left tick failed: {e:?}"))?;
        Line::new(Point::new(168, 71), Point::new(182, 71))
            .into_styled(divider_style)
            .draw(&mut self.display)
            .map_err(|e| anyhow!("standby right tick failed: {e:?}"))?;

        self.draw_solana_bar(84, 50, 72, 10, true, SOL_MINT)?;
        self.draw_solana_bar(84, 66, 72, 10, false, SOL_TEAL)?;
        self.draw_solana_bar(84, 82, 72, 10, true, SOL_PURPLE)?;

        // Centered status badge pill (x=28..212, y=110..138)
        let badge_style = PrimitiveStyleBuilder::new()
            .fill_color(STATUS_PILL_FILL)
            .stroke_color(SOL_PURPLE)
            .stroke_width(1)
            .build();
        RoundedRectangle::new(
            Rectangle::new(Point::new(28, 110), Size::new(184, 28)),
            CornerRadii::new(Size::new(8, 8)),
        )
        .into_styled(badge_style)
        .draw(&mut self.display)
        .map_err(|e| anyhow!("standby badge pill failed: {e:?}"))?;

        let badge_text_style = MonoTextStyle::new(&FONT_9X15_BOLD, Rgb565::WHITE);
        let centered_mid = TextStyleBuilder::new()
            .alignment(Alignment::Center)
            .baseline(Baseline::Middle)
            .build();
        Text::with_text_style(
            "NO ACTIVE EVENT",
            Point::new(SCREEN_W / 2, 124),
            badge_text_style,
            centered_mid,
        )
        .draw(&mut self.display)
        .map_err(|e| anyhow!("standby badge text failed: {e:?}"))?;

        // Centered subtitle lines
        let subtitle_style = MonoTextStyle::new(&FONT_6X10, TEXT_SUBTITLE);
        let centered = TextStyleBuilder::new().alignment(Alignment::Center).build();
        Text::with_text_style(
            "Waiting for organizer",
            Point::new(SCREEN_W / 2, 158),
            subtitle_style,
            centered,
        )
        .draw(&mut self.display)
        .map_err(|e| anyhow!("standby subtitle 1 failed: {e:?}"))?;
        Text::with_text_style(
            "to start a session...",
            Point::new(SCREEN_W / 2, 173),
            subtitle_style,
            centered,
        )
        .draw(&mut self.display)
        .map_err(|e| anyhow!("standby subtitle 2 failed: {e:?}"))?;

        // Subtle horizontal divider above footer
        Line::new(Point::new(16, 194), Point::new(224, 194))
            .into_styled(divider_style)
            .draw(&mut self.display)
            .map_err(|e| anyhow!("standby divider failed: {e:?}"))?;

        // Bottom-left HUD footer: device short pubkey
        let safe_id: String = device_short.chars().take(12).collect();
        let footer_id = format!("ID: {safe_id}");
        let muted_style = MonoTextStyle::new(&FONT_6X10, TEXT_MUTED);
        Text::new(&footer_id, Point::new(14, 217), muted_style)
            .draw(&mut self.display)
            .map_err(|e| anyhow!("standby footer id failed: {e:?}"))?;

        Ok(())
    }

    /// Fast 1Hz flicker-free update of only the two dynamic Standby zones:
    /// 1) Top-right pulsing status dot inside the STANDBY pill.
    /// 2) Bottom-right online/offline indicator dot + live UTC+3 clock (`HH:MM:SS`).
    pub fn draw_standby_tick(
        &mut self,
        unix_ts: i64,
        online: bool,
        pulse_on: bool,
    ) -> Result<()> {
        // Zone 1: pulsing dot inside top-right STANDBY pill (x=161..167, y=19..25)
        let pulse_color = match (online, pulse_on) {
            (true, true) => SOL_MINT,
            (true, false) => SOL_MINT_DIM,
            (false, true) => AMBER_BRIGHT,
            (false, false) => AMBER_DIM,
        };
        Circle::new(Point::new(161, 19), 6)
            .into_styled(PrimitiveStyle::with_fill(pulse_color))
            .draw(&mut self.display)
            .map_err(|e| anyhow!("standby pulse dot failed: {e:?}"))?;

        // Zone 2: bottom-right online/offline dot (x=166..172, y=211..217) + UTC+3 clock (x=178..226)
        let net_dot_color = if online { SOL_MINT } else { AMBER_BRIGHT };
        Circle::new(Point::new(166, 211), 6)
            .into_styled(PrimitiveStyle::with_fill(net_dot_color))
            .draw(&mut self.display)
            .map_err(|e| anyhow!("standby net dot failed: {e:?}"))?;

        let secs_of_day = (unix_ts + DISPLAY_TZ_OFFSET_SECS).rem_euclid(86_400);
        let hours = secs_of_day / 3600;
        let mins = (secs_of_day % 3600) / 60;
        let secs = secs_of_day % 60;
        let time_str = format!("{hours:02}:{mins:02}:{secs:02}");

        let clock_style = MonoTextStyleBuilder::new()
            .font(&FONT_6X10)
            .text_color(TEXT_CLOCK)
            .background_color(BG_MIDNIGHT)
            .build();
        Text::new(&time_str, Point::new(178, 217), clock_style)
            .draw(&mut self.display)
            .map_err(|e| anyhow!("standby clock draw failed: {e:?}"))?;

        Ok(())
    }
}
