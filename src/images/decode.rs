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
    let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    // Both budgets hold *before* anything proportional to the declared frame
    // exists. The header is attacker-controlled: a 69-byte file declaring
    // 60000x60000 makes `output_buffer_size()` ask the allocator for 10.8 GB,
    // so the pixel budget is judged from the header and the decoder's own
    // allocations (line buffer, chunk buffers, palette) are bounded by the
    // same byte budget the payload obeys. Fail closed either way: an image we
    // cannot size is not forwarded.
    decoder.set_limits(png::Limits { bytes: MAX_BYTES });
    let mut reader = decoder.read_info().map_err(|_| OcrError::Unreadable)?;
    let (w, h) = {
        let info = reader.info();
        (info.width as usize, info.height as usize)
    };
    if let Some(err) = pixels_too_large(w as u64, h as u64) {
        return Err(err);
    }
    // Only now, with the declared dimensions inside the budget, is the frame
    // buffer created and inflated.
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|_| OcrError::Unreadable)?;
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
    use zune_jpeg::zune_core::options::DecoderOptions;
    // The side limits are derived from the pixel budget rather than the
    // crate's unrelated 16384 default, so a wide-but-small frame is accepted
    // and an oversized one is refused while its header is parsed.
    let options = DecoderOptions::default()
        .set_max_width(MAX_PIXELS)
        .set_max_height(MAX_PIXELS);
    let mut decoder = zune_jpeg::JpegDecoder::new_with_options(bytes, options);
    // `decode()` allocates `width * height * components` before it reads a
    // scan, so the header is parsed and judged first. Same ordering rule as
    // the PNG arm: budget from the header, allocation only inside it.
    decoder.decode_headers().map_err(|_| OcrError::Unreadable)?;
    let header = decoder.info().ok_or(OcrError::Unreadable)?;
    let (w, h) = (usize::from(header.width), usize::from(header.height));
    if let Some(err) = pixels_too_large(w as u64, h as u64) {
        return Err(err);
    }
    let pixels = decoder.decode().map_err(|_| OcrError::Unreadable)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    // Fixtures, built with the reference encoder. Both oversized files are 69
    // bytes: their IHDR declares a frame far outside the budget while the
    // payload stays tiny, which is exactly the shape the budget must refuse
    // from the header alone.
    const VALID_PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAADklEQVR42mP4DwYMEAoAU7oL9YXEbhEAAAAASUVORK5CYII=";
    const OVER_BUDGET_PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAE4kAABOICAIAAAA9OHuiAAAADElEQVR42mNgYGAAAAAEAAHI6uv5AAAAAElFTkSuQmCC";
    const HUGE_HEADER_PNG: &str = "iVBORw0KGgoAAAANSUhEUgAA6mAAAOpgCAIAAAAPsOIVAAAADElEQVR42mNgYGAAAAAEAAHI6uv5AAAAAElFTkSuQmCC";

    fn fixture(encoded: &str) -> Vec<u8> {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("fixture is valid base64")
    }

    /// `Rgb` carries no `Debug` on purpose (a decoded frame is pixel data), so
    /// a refusal is extracted without `unwrap_err`.
    fn decode_err(media_type: &str, bytes: &[u8]) -> OcrError {
        match decode(media_type, bytes) {
            Ok(_) => panic!("expected a refusal, got a decoded frame"),
            Err(err) => err,
        }
    }

    fn too_large(err: OcrError) -> (u64, u64) {
        match err {
            OcrError::TooLarge(limit, actual) => (limit, actual),
            other => panic!("expected TooLarge, got {other:?}"),
        }
    }

    #[test]
    fn a_small_png_still_decodes() {
        let image = decode("image/png", &fixture(VALID_PNG)).expect("2x2 png must decode");
        assert_eq!((image.w, image.h), (2, 2));
        assert_eq!(image.data.len(), 2 * 2 * 3);
    }

    /// The budget is judged from the header, before the frame buffer exists
    /// and before any inflate work. The fixture's IDAT is a valid zlib stream
    /// for a 1x1 image, so a regression that inflated first would report
    /// `Unreadable` (or allocate 10.8 GB) instead of `TooLarge`.
    #[test]
    fn pixel_budget_is_judged_from_the_header_before_decoding() {
        let (limit, actual) = too_large(decode_err("image/png", &fixture(HUGE_HEADER_PNG)));
        assert_eq!(limit, MAX_PIXELS as u64);
        assert_eq!(actual, 60_000 * 60_000);
    }

    /// One pixel over the budget, judged from the header. The fixture's IDAT
    /// holds a single row, so this also pins the *ordering*: a regression that
    /// inflated first would allocate the 75 MB frame and then report
    /// `Unreadable` (the declared frame cannot be filled) instead of
    /// `TooLarge`.
    #[test]
    fn one_pixel_over_the_pixel_budget_is_refused_from_the_header() {
        let (limit, actual) = too_large(decode_err("image/png", &fixture(OVER_BUDGET_PNG)));
        assert_eq!(limit, MAX_PIXELS as u64);
        assert_eq!(actual, 5_001 * 5_000);
        assert!(actual as usize > MAX_PIXELS);
    }

    /// Same rule on the JPEG arm: the area is checked from the header, so a
    /// declared 60000x60000 frame never allocates.
    #[test]
    fn jpeg_pixel_budget_is_judged_from_the_header() {
        let jpeg = jpeg_header(60_000, 60_000);
        let (limit, actual) = too_large(decode_err("image/jpeg", &jpeg));
        assert_eq!(limit, MAX_PIXELS as u64);
        assert_eq!(actual, 60_000 * 60_000);

        // A frame inside the budget is not refused by the header check; the
        // scan data here is absent, so decoding itself fails closed.
        let small = jpeg_header(2, 2);
        assert!(matches!(
            decode("image/jpeg", &small),
            Err(OcrError::Unreadable)
        ));
    }

    /// Minimal JPEG: SOI, SOF0 declaring `w`x`h`, one SOS, EOI — enough for
    /// the header pass, no scan data.
    fn jpeg_header(w: u16, h: u16) -> Vec<u8> {
        let mut bytes: Vec<u8> = vec![0xFF, 0xD8];
        // SOF0: baseline, 8-bit, 3 components, no subsampling (1x1).
        bytes.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x11, 0x08]);
        bytes.extend_from_slice(&h.to_be_bytes());
        bytes.extend_from_slice(&w.to_be_bytes());
        bytes.push(3);
        for id in 1..=3u8 {
            bytes.extend_from_slice(&[id, 0x11, 0x00]);
        }
        // SOS: 3 components, then Ss/Se/Ah-Al. Header parsing stops here.
        bytes.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x0C, 0x03]);
        for id in 1..=3u8 {
            bytes.extend_from_slice(&[id, 0x00]);
        }
        bytes.extend_from_slice(&[0x00, 0x3F, 0x00]);
        bytes.extend_from_slice(&[0xFF, 0xD9]);
        bytes
    }
}
