//! Self-contained CAPTCHA image generator (no external font or service needed).
//! Codes use an unambiguous alphabet. The bot stores only a SHA-256 hash of
//! the code and the record expires after the verification timeout.

use std::io::Cursor;

use rand::seq::SliceRandom;
use rand::Rng;
use serde::{Deserialize, Serialize};

/// Unambiguous characters: no 0/O, 1/I/L.
pub const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

#[derive(Debug, thiserror::Error)]
pub enum CaptchaError {
    #[error("captcha image encoding failed: {0}")]
    Encode(String),
    #[error("captcha length must be between 4 and 8")]
    Length,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CaptchaImage {
    pub code: String,
    pub png: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

const GLYPHS: &[(u8, [&str; 7])] = &[
    (
        b'A',
        [
            ".###.", "#...#", "#...#", "#####", "#...#", "#...#", "#...#",
        ],
    ),
    (
        b'B',
        [
            "####.", "#...#", "#...#", "####.", "#...#", "#...#", "####.",
        ],
    ),
    (
        b'C',
        [
            ".###.", "#...#", "#....", "#....", "#....", "#...#", ".###.",
        ],
    ),
    (
        b'D',
        [
            "####.", "#...#", "#...#", "#...#", "#...#", "#...#", "####.",
        ],
    ),
    (
        b'E',
        [
            "#####", "#....", "#....", "####.", "#....", "#....", "#####",
        ],
    ),
    (
        b'F',
        [
            "#####", "#....", "#....", "####.", "#....", "#....", "#....",
        ],
    ),
    (
        b'G',
        [
            ".###.", "#...#", "#....", "#.###", "#...#", "#...#", ".###.",
        ],
    ),
    (
        b'H',
        [
            "#...#", "#...#", "#...#", "#####", "#...#", "#...#", "#...#",
        ],
    ),
    (
        b'J',
        [
            "..###", "...#.", "...#.", "...#.", "...#.", "#..#.", ".##..",
        ],
    ),
    (
        b'K',
        [
            "#...#", "#..#.", "#.#..", "##...", "#.#..", "#..#.", "#...#",
        ],
    ),
    (
        b'M',
        [
            "#...#", "##.##", "#.#.#", "#.#.#", "#...#", "#...#", "#...#",
        ],
    ),
    (
        b'N',
        [
            "#...#", "##..#", "#.#.#", "#..##", "#...#", "#...#", "#...#",
        ],
    ),
    (
        b'P',
        [
            "####.", "#...#", "#...#", "####.", "#....", "#....", "#....",
        ],
    ),
    (
        b'Q',
        [
            ".###.", "#...#", "#...#", "#...#", "#.#.#", "#..#.", ".##.#",
        ],
    ),
    (
        b'R',
        [
            "####.", "#...#", "#...#", "####.", "#.#..", "#..#.", "#...#",
        ],
    ),
    (
        b'S',
        [
            ".####", "#....", "#....", ".###.", "....#", "....#", "####.",
        ],
    ),
    (
        b'T',
        [
            "#####", "..#..", "..#..", "..#..", "..#..", "..#..", "..#..",
        ],
    ),
    (
        b'U',
        [
            "#...#", "#...#", "#...#", "#...#", "#...#", "#...#", ".###.",
        ],
    ),
    (
        b'V',
        [
            "#...#", "#...#", "#...#", "#...#", "#...#", ".#.#.", "..#..",
        ],
    ),
    (
        b'W',
        [
            "#...#", "#...#", "#...#", "#.#.#", "#.#.#", "##.##", "#...#",
        ],
    ),
    (
        b'X',
        [
            "#...#", "#...#", ".#.#.", "..#..", ".#.#.", "#...#", "#...#",
        ],
    ),
    (
        b'Y',
        [
            "#...#", "#...#", ".#.#.", "..#..", "..#..", "..#..", "..#..",
        ],
    ),
    (
        b'Z',
        [
            "#####", "....#", "...#.", "..#..", ".#...", "#....", "#####",
        ],
    ),
    (
        b'2',
        [
            ".###.", "#...#", "....#", "...#.", "..#..", ".#...", "#####",
        ],
    ),
    (
        b'3',
        [
            "####.", "....#", "....#", ".###.", "....#", "....#", "####.",
        ],
    ),
    (
        b'4',
        [
            "...#.", "..##.", ".#.#.", "#..#.", "#####", "...#.", "...#.",
        ],
    ),
    (
        b'5',
        [
            "#####", "#....", "####.", "....#", "....#", "#...#", ".###.",
        ],
    ),
    (
        b'6',
        [
            ".###.", "#....", "#....", "####.", "#...#", "#...#", ".###.",
        ],
    ),
    (
        b'7',
        [
            "#####", "....#", "...#.", "..#..", ".#...", ".#...", ".#...",
        ],
    ),
    (
        b'8',
        [
            ".###.", "#...#", "#...#", ".###.", "#...#", "#...#", ".###.",
        ],
    ),
    (
        b'9',
        [
            ".###.", "#...#", "#...#", ".####", "....#", "....#", ".###.",
        ],
    ),
];

fn glyph(ch: u8) -> Option<&'static [&'static str; 7]> {
    GLYPHS.iter().find(|(c, _)| *c == ch).map(|(_, g)| g)
}

/// Generates a random code from the unambiguous alphabet.
pub fn random_code(len: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| *ALPHABET.choose(&mut rng).unwrap_or(&b'A') as char)
        .collect()
}

/// Generates a code and a PNG challenge image for it.
pub fn generate(len: usize) -> Result<CaptchaImage, CaptchaError> {
    if !(4..=8).contains(&len) {
        return Err(CaptchaError::Length);
    }
    let code = random_code(len);
    let png = render_png(&code)?;
    let (width, height) = dimensions(len);
    Ok(CaptchaImage {
        code,
        png,
        width,
        height,
    })
}

/// Renders a code as a noisy PNG (dark background, light glyphs, strike lines).
pub fn render_png(code: &str) -> Result<Vec<u8>, CaptchaError> {
    let chars: Vec<u8> = code.bytes().map(|b| b.to_ascii_uppercase()).collect();
    let (width, height) = dimensions(chars.len());
    let mut img = image::RgbImage::from_pixel(width, height, image::Rgb([10, 13, 18]));
    let mut rng = rand::thread_rng();

    // Background noise: fine dots.
    for _ in 0..(width * height / 22) {
        let x = rng.gen_range(0..width);
        let y = rng.gen_range(0..height);
        let v = rng.gen_range(24..70u8);
        img.put_pixel(x, y, image::Rgb([v, v + 6, v + 10]));
    }
    // Diagonal noise lines.
    for _ in 0..5 {
        let x0 = rng.gen_range(-40..width as i32) as f32;
        let y0 = rng.gen_range(0..height as i32) as f32;
        let x1 = x0 + rng.gen_range(40..width as i32 + 60) as f32;
        let y1 = rng.gen_range(0..height as i32) as f32;
        let color = image::Rgb([
            rng.gen_range(45..95u8),
            rng.gen_range(60..110u8),
            rng.gen_range(70..120u8),
        ]);
        draw_line(&mut img, x0, y0, x1, y1, color);
    }

    let cell = 5u32;
    let step_x = 36i32;
    let start_x = 14i32;
    for (idx, ch) in chars.iter().enumerate() {
        let Some(g) = glyph(*ch) else {
            continue;
        };
        let y_jitter = rng.gen_range(-7i32..=7i32);
        let x_jitter = rng.gen_range(-2i32..=2i32);
        let tint = rng.gen_range(0..20u8);
        let color = image::Rgb([238 - tint, 243 - tint, 248 - tint]);
        let gx = start_x + idx as i32 * step_x + x_jitter;
        let gy = 18 + y_jitter;
        for (row, line) in g.iter().enumerate() {
            for (col, c) in line.bytes().enumerate() {
                if c == b'#' {
                    let px = gx + col as i32 * cell as i32;
                    let py = gy + row as i32 * cell as i32;
                    for dy in 0..cell as i32 {
                        for dx in 0..cell as i32 {
                            let x = px + dx;
                            let y = py + dy;
                            if x >= 0 && y >= 0 && (x as u32) < width && (y as u32) < height {
                                img.put_pixel(x as u32, y as u32, color);
                            }
                        }
                    }
                }
            }
        }
    }
    // Foreground specks.
    for _ in 0..(width * height / 60) {
        let x = rng.gen_range(0..width);
        let y = rng.gen_range(0..height);
        let v = rng.gen_range(70..150u8);
        img.put_pixel(x, y, image::Rgb([v, v + 8, v + 12]));
    }

    let mut buf = Vec::new();
    let mut cursor = Cursor::new(&mut buf);
    image::DynamicImage::ImageRgb8(img)
        .write_to(&mut cursor, image::ImageFormat::Png)
        .map_err(|e| CaptchaError::Encode(e.to_string()))?;
    Ok(buf)
}

fn dimensions(len: usize) -> (u32, u32) {
    let len = len.clamp(1, 12) as u32;
    (40 + len * 36, 84)
}

fn draw_line(img: &mut image::RgbImage, x0: f32, y0: f32, x1: f32, y1: f32, color: image::Rgb<u8>) {
    let steps = (x1 - x0).abs().max((y1 - y0).abs()) as i32;
    if steps <= 0 {
        return;
    }
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let x = (x0 + (x1 - x0) * t).round() as i32;
        let y = (y0 + (y1 - y0) * t).round() as i32;
        for dy in 0..2 {
            let yy = y + dy;
            if x >= 0 && yy >= 0 && (x as u32) < img.width() && (yy as u32) < img.height() {
                img.put_pixel(x as u32, yy as u32, color);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_alphabet_char_has_a_glyph() {
        for ch in ALPHABET {
            assert!(glyph(*ch).is_some(), "missing glyph for {}", *ch as char);
        }
    }

    #[test]
    fn generates_valid_png() {
        let img = generate(5).expect("captcha");
        assert_eq!(img.code.len(), 5);
        assert_eq!(&img.png[..8], b"\x89PNG\r\n\x1a\n");
        assert!(img.png.len() > 300);
        assert!(img.png.len() < 200_000);
        let decoded = image::load_from_memory(&img.png).expect("decode");
        assert_eq!(decoded.width(), img.width);
        assert_eq!(decoded.height(), img.height);
    }

    #[test]
    fn rejects_bad_lengths() {
        assert!(generate(2).is_err());
        assert!(generate(12).is_err());
    }

    #[test]
    fn codes_use_unambiguous_alphabet() {
        for _ in 0..50 {
            let code = random_code(6);
            for ch in code.bytes() {
                assert!(ALPHABET.contains(&ch));
                assert!(!b"01ILO".contains(&ch));
            }
        }
    }
}
