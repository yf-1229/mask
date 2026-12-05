//! Image decoding for the `ocr` feature. Pure Rust (png / zune-jpeg), with
//! hard fail-closed budgets: an image that cannot be decoded — or that is too
//! big to examine — is never forwarded, because "we could not check it" and
//! "it is fine" must not look the same to the upstream.

use super::OcrError;

/// Maximum accepted base64 payload (~32 MiB decoded buffer guard).
pub const MAX_BYTES: usize = 32 * 1024 * 1024;
/// Maximum accepted pixel count (25 MP): the OCR budget is per image, and an
/// image beyond it is dropped rather than sampled down silently — a sample
/// could miss exactly the region that carries a name.
pub const MAX_PIXELS: usize = 25_000_000;

/// A decoded RGB image, 3 bytes per pixel.
pub struct Rgb {
    pub w: usize,
    pub h: usize,
    pub data: Vec<u8>,
}

/// Decode `media_type` + bytes into RGB. `Unsupported` for anything but PNG and
/// JPEG (fail closed); `TooLarge` over budget; `Unreadable` for any decode
/// error — the caller cannot distinguish a corrupt file from a hostile one,
/// and neither is forwarded.
pub fn decode(media_type: &str, bytes: &[u8]) -> Result<Rgb, OcrError> {
    if bytes.len() > MAX_BYTES {
        return Err(OcrError::TooLarge(MAX_BYTES as u64, bytes.len() as u64));
    }
    match media_type {
        "image/png" => decode_png(bytes),
        "image/jpg" | "image/jpeg" => decode_jpeg(bytes),
        _ => Err(OcrError::Unsupported),
    }
}

fn pixels_too_large(w: u64, h: u64) -> Option<OcrError> {
    let pixels = w * h;
    if pixels > MAX_PIXELS as u64 {
        Some(OcrError::TooLarge(MAX_PIXELS as u64, pixels))
    } else {
        None
    }
}

fn decode_png(bytes: &[u8]) -> Result<Rgb, OcrError> {
    let decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    let mut reader = decoder.read_info().map_err(|_| OcrError::Unreadable)?;
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|_| OcrError::Unreadable)?;
    let (w, h) = (info.width as usize, info.height as usize);
    if let Some(err) = pixels_too_large(w as u64, h as u64) {
        return Err(err);
    }
    let data = match info.color_type {
        png::ColorType::Rgb => buf[..w * h * 3].to_vec(),
        png::ColorType::Rgba => {
            let mut out = Vec::with_capacity(w * h * 3);
            for p in buf[..w * h * 4].chunks(4) {
                out.extend_from_slice(&p[..3]);
            }
            out
        }
        png::ColorType::Grayscale => {
            let mut out = Vec::with_capacity(w * h * 3);
            for p in &buf[..w * h] {
                out.extend_from_slice(&[*p, *p, *p]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            let mut out = Vec::with_capacity(w * h * 3);
            for p in buf[..w * h * 2].chunks(2) {
                out.extend_from_slice(&[p[0], p[0], p[0]]);
            }
            out
        }
        png::ColorType::Indexed => return Err(OcrError::Unsupported),
    };
    Ok(Rgb { w, h, data })
}

fn decode_jpeg(bytes: &[u8]) -> Result<Rgb, OcrError> {
    use zune_jpeg::zune_core::colorspace::ColorSpace;
    let mut decoder = zune_jpeg::JpegDecoder::new(bytes);
    let pixels = decoder.decode().map_err(|_| OcrError::Unreadable)?;
    let info = decoder.info().ok_or(OcrError::Unreadable)?;
    let (w, h) = (info.width as usize, info.height as usize);
    if let Some(err) = pixels_too_large(w as u64, h as u64) {
        return Err(err);
    }
    let data = match decoder.get_output_colorspace() {
        Some(ColorSpace::RGB) => pixels,
        Some(ColorSpace::RGBA) => {
            let mut out = Vec::with_capacity(w * h * 3);
            for p in pixels.chunks(4) {
                out.extend_from_slice(&p[..3]);
            }
            out
        }
        Some(ColorSpace::Luma) => {
            let mut out = Vec::with_capacity(w * h * 3);
            for p in &pixels[..w * h] {
                out.extend_from_slice(&[*p, *p, *p]);
            }
            out
        }
        _ => return Err(OcrError::Unreadable),
    };
    Ok(Rgb { w, h, data })
}

/// Bilinear resize to exactly `tw`×`th` (used by both det and rec stages).
pub fn resize_bilinear(img: &Rgb, tw: usize, th: usize) -> Rgb {
    let mut out = vec![0u8; tw * th * 3];
    for y in 0..th {
        let fy = (y as f32 + 0.5) * img.h as f32 / th as f32 - 0.5;
        let y0 = fy.floor().max(0.0) as usize;
        let y1 = (y0 + 1).min(img.h - 1);
        let wy = (fy - y0 as f32).clamp(0.0, 1.0);
        for x in 0..tw {
            let fx = (x as f32 + 0.5) * img.w as f32 / tw as f32 - 0.5;
            let x0 = fx.floor().max(0.0) as usize;
            let x1 = (x0 + 1).min(img.w - 1);
            let wx = (fx - x0 as f32).clamp(0.0, 1.0);
            for c in 0..3 {
                let p00 = img.data[(y0 * img.w + x0) * 3 + c] as f32;
                let p01 = img.data[(y0 * img.w + x1) * 3 + c] as f32;
                let p10 = img.data[(y1 * img.w + x0) * 3 + c] as f32;
                let p11 = img.data[(y1 * img.w + x1) * 3 + c] as f32;
                let top = p00 * (1.0 - wx) + p01 * wx;
                let bot = p10 * (1.0 - wx) + p11 * wx;
                out[(y * tw + x) * 3 + c] = (top * (1.0 - wy) + bot * wy).round() as u8;
            }
        }
    }
    Rgb {
        w: tw,
        h: th,
        data: out,
    }
}
