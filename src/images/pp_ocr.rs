//! PP-OCRv4 engine on tract (pure-Rust ONNX inference), feature `ocr`.
//!
//! Models: `det.onnx` (ch_PP-OCRv4 text detection — script-agnostic) and
//! `rec.onnx` + `japan_dict.txt` (japan_PP-OCRv4 text recognition), all
//! Apache-2.0, loaded from a data directory next to the dictionary — never
//! embedded, never fetched at runtime or build time.
//!
//! Pipeline: decode → detect text regions (side ≤ 960, aspect kept, dims
//! rounded to multiples of 32) → recognize each line at 48px height (width in
//! multiples of 16) → CTC greedy decode. Runnables are cached per input-size
//! bucket so a request pays model optimization once per shape, not per line.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tract_onnx::prelude::*;

use super::decode::{decode, resize_bilinear, Rgb};
use super::{OcrEngine, OcrError};

/// Detection side limit: the longer side is scaled to at most this.
const DET_SIDE: usize = 960;
/// Detection input rounding: the det model downsamples 32×, so bucketed
/// multiples of 32 stay in-distribution and cache well.
const DET_STEP: usize = 32;
/// Probability-map threshold for a pixel to count as text (PP-OCR default).
const DET_THRESHOLD: f32 = 0.3;
/// DB unclip ratio (PaddleOCR default): the probmap predicts *shrunk* text
/// kernels, so each region is expanded by the polygon-offset distance.
const DET_UNCLIP_RATIO: f32 = 1.6;
/// Recognition input height (PP-OCRv3/v4).
const REC_HEIGHT: usize = 48;
/// Recognition width bucket (multiples of 16).
const REC_WIDTH_STEP: usize = 16;
/// Recognition width cap: wider "lines" are usually det artifacts, not text.
const REC_WIDTH_MAX: usize = 2000;
/// Hard cap on recognized lines per image: a pathological probmap must not
/// turn into minutes of recognition work.
const MAX_LINES: usize = 200;

/// A cached runnable for one input shape, keyed by `(width, height)`.
type ShapeRunnable = Arc<TypedRunnableModel>;

/// Model file names inside the model directory.
pub const DET_MODEL: &str = "det.onnx";
pub const REC_MODEL: &str = "rec.onnx";
pub const REC_DICT: &str = "japan_dict.txt";

/// Search order for the model directory: the config value, a directory next
/// to the running binary, then the user config directory. Models are opt-in
/// data files exactly like `dictionary.tsv`.
pub fn resolve_model_dir(configured: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = configured {
        return Some(dir.to_path_buf());
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("ocr-models");
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
    }
    let dir = crate::gateway::config::user_config_dir().join("ocr-models");
    dir.is_dir().then_some(dir)
}

pub struct PpOcrEngine {
    det_path: PathBuf,
    rec_path: PathBuf,
    charset: Vec<String>,
    /// Optimized runnables keyed by (width, height): `into_runnable` includes
    /// model optimization, so each input shape is paid for once per process.
    cache: Mutex<Vec<((usize, usize), ShapeRunnable)>>,
}

impl PpOcrEngine {
    /// Load the charset eagerly so a broken dict fails at startup, loudly.
    /// The dict is the one file a silent misread hides in: a shrunken charset
    /// shifts every character after the gap, so empties are an error here.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let det_path = dir.join(DET_MODEL);
        let rec_path = dir.join(REC_MODEL);
        if !det_path.is_file() || !rec_path.is_file() {
            return Err(format!(
                "ocr model directory {} is missing {} or {}",
                dir.display(),
                DET_MODEL,
                REC_MODEL
            ));
        }
        let dict_raw = std::fs::read_to_string(dir.join(REC_DICT))
            .map_err(|e| format!("cannot read {REC_DICT}: {e}"))?;
        let mut charset: Vec<String> = Vec::new();
        for line in dict_raw.split('\n') {
            charset.push(line.trim_end_matches('\r').to_string());
        }
        while charset.last().is_some_and(|s| s.is_empty()) {
            charset.pop();
        }
        if charset.is_empty() {
            return Err(format!("{REC_DICT} is empty"));
        }
        Ok(PpOcrEngine {
            det_path,
            rec_path,
            charset,
            cache: Mutex::new(Vec::new()),
        })
    }

    fn runnable_for(&self, path: &Path, dims: (usize, usize)) -> Result<ShapeRunnable, String> {
        let mut cache = self.cache.lock().expect("ocr cache lock");
        if let Some((_, run)) = cache.iter().find(|(d, _)| *d == dims) {
            return Ok(run.clone());
        }
        let mut model = onnx().model_for_path(path).map_err(|e| e.to_string())?;
        model
            .set_input_fact(
                0,
                InferenceFact::dt_shape(f32::datum_type(), [1, 3, dims.1, dims.0]),
            )
            .map_err(|e| e.to_string())?;
        let typed = model.into_typed().map_err(|e| e.to_string())?;
        let optimized = typed.into_optimized().map_err(|e| e.to_string())?;
        let run = optimized.into_runnable().map_err(|e| e.to_string())?;
        cache.push((dims, run.clone()));
        Ok(run)
    }

    /// Run det over the whole image; returns axis-aligned text regions in the
    /// *image's* coordinates, reading order.
    fn detect_regions(&self, img: &Rgb) -> Result<Vec<(usize, usize, usize, usize)>, OcrError> {
        let scale = DET_SIDE as f32 / img.w.max(img.h) as f32;
        let round = |v: usize| v.div_ceil(DET_STEP) * DET_STEP;
        let dw = round(((img.w as f32 * scale).ceil() as usize).clamp(DET_STEP, DET_SIDE));
        let dh = round(((img.h as f32 * scale).ceil() as usize).clamp(DET_STEP, DET_SIDE));
        let det_input = resize_bilinear(img, dw, dh);

        let mean = [123.675f32, 116.28, 103.53];
        let std = [58.395f32, 57.12, 57.375];
        let mut data = vec![0f32; 3 * dw * dh];
        for c in 0..3 {
            for y in 0..dh {
                for x in 0..dw {
                    data[c * dw * dh + y * dw + x] =
                        (det_input.data[(y * dw + x) * 3 + c] as f32 - mean[c]) / std[c];
                }
            }
        }
        let input = Tensor::from_shape(&[1, 3, dh, dw], &data).map_err(|_| OcrError::Unreadable)?;
        let run = self
            .runnable_for(&self.det_path, (dw, dh))
            .map_err(|_| OcrError::Unreadable)?;
        let output = run
            .run(tvec![input.into()])
            .map_err(|_| OcrError::Unreadable)?;
        let prob = output[0]
            .to_plain_array_view::<f32>()
            .map_err(|_| OcrError::Unreadable)?;

        let shape = prob.shape().to_vec();
        let pw = shape[shape.len() - 1];
        let ph = shape[shape.len() - 2];
        let flat: Vec<f32> = prob.iter().copied().collect();
        if flat.len() != pw * ph {
            return Err(OcrError::Unreadable);
        }
        let at = |x: usize, y: usize| flat[y * pw + x] > DET_THRESHOLD;
        let mut visited = vec![false; pw * ph];
        let mut regions: Vec<(usize, usize, usize, usize)> = Vec::new();
        for y in 0..ph {
            for x in 0..pw {
                if visited[y * pw + x] || !at(x, y) {
                    continue;
                }
                let mut q = VecDeque::new();
                q.push_back((x, y));
                visited[y * pw + x] = true;
                let (mut x0, mut y0, mut x1, mut y1) = (x, y, x, y);
                while let Some((cx, cy)) = q.pop_front() {
                    x0 = x0.min(cx);
                    y0 = y0.min(cy);
                    x1 = x1.max(cx);
                    y1 = y1.max(cy);
                    for (dx, dy) in [(1i64, 0i64), (-1, 0), (0, 1), (0, -1)] {
                        let nx = cx as i64 + dx;
                        let ny = cy as i64 + dy;
                        if nx < 0 || ny < 0 || nx >= pw as i64 || ny >= ph as i64 {
                            continue;
                        }
                        let (nx, ny) = (nx as usize, ny as usize);
                        if !visited[ny * pw + nx] && at(nx, ny) {
                            visited[ny * pw + nx] = true;
                            q.push_back((nx, ny));
                        }
                    }
                }
                if x1 - x0 >= 2 && y1 - y0 >= 1 && regions.len() < MAX_LINES {
                    regions.push((x0, y0, x1, y1));
                }
            }
        }
        regions.sort_by_key(|b| (b.1, b.0));

        // DB probmaps are shrunk text kernels: expand each region by the
        // unclip distance (axis-aligned approximation of PaddleOCR's polygon
        // offset, `L = ratio × area / perimeter` per side) before mapping to
        // image coordinates.
        let unclipped: Vec<(usize, usize, usize, usize)> = regions
            .iter()
            .map(|&(x0, y0, x1, y1)| {
                let (w, h) = (x1 - x0, y1 - y0);
                let off =
                    (DET_UNCLIP_RATIO * (w * h) as f32 / (2.0 * (w + h) as f32)).ceil() as usize;
                (
                    x0.saturating_sub(off),
                    y0.saturating_sub(off),
                    (x1 + off).min(pw - 1),
                    (y1 + off).min(ph - 1),
                )
            })
            .collect();

        // Probmap coordinates → image coordinates.
        let sx = img.w as f32 / pw as f32;
        let sy = img.h as f32 / ph as f32;
        Ok(unclipped
            .into_iter()
            .map(|(x0, y0, x1, y1)| {
                (
                    ((x0 as f32 * sx) as usize)
                        .saturating_sub(2)
                        .min(img.w.saturating_sub(1)),
                    ((y0 as f32 * sy) as usize)
                        .saturating_sub(2)
                        .min(img.h.saturating_sub(1)),
                    (((x1 + 1) as f32 * sx).ceil() as usize).min(img.w),
                    (((y1 + 1) as f32 * sy).ceil() as usize).min(img.h),
                )
            })
            .collect())
    }

    /// Recognize one text line, CTC greedy. `None` skips the line (region
    /// wider than the recognition window is unreadable, not clean).
    fn recognize(&self, img: &Rgb, region: (usize, usize, usize, usize)) -> Option<String> {
        let (x0, y0, x1, y1) = region;
        let cw = x1.saturating_sub(x0);
        let ch = y1.saturating_sub(y0);
        if cw == 0 || ch == 0 {
            return None;
        }
        let mut crop = vec![0u8; cw * ch * 3];
        for ry in 0..ch {
            let src = (y0 + ry) * img.w * 3 + x0 * 3;
            crop[ry * cw * 3..(ry + 1) * cw * 3].copy_from_slice(&img.data[src..src + cw * 3]);
        }
        let rw = (cw * REC_HEIGHT)
            .div_ceil(ch)
            .max(REC_WIDTH_STEP)
            .div_ceil(REC_WIDTH_STEP)
            * REC_WIDTH_STEP;
        if rw > REC_WIDTH_MAX {
            return None;
        }
        let line = resize_bilinear(
            &Rgb {
                w: cw,
                h: ch,
                data: crop,
            },
            rw,
            REC_HEIGHT,
        );
        let mut data = vec![0f32; 3 * REC_HEIGHT * rw];
        for c in 0..3 {
            for y in 0..REC_HEIGHT {
                for x in 0..rw {
                    data[c * REC_HEIGHT * rw + y * rw + x] =
                        line.data[(y * rw + x) * 3 + c] as f32 / 127.5 - 1.0;
                }
            }
        }
        let input = Tensor::from_shape(&[1, 3, REC_HEIGHT, rw], &data).ok()?;
        let run = self.runnable_for(&self.rec_path, (rw, REC_HEIGHT)).ok()?;
        let output = run.run(tvec![input.into()]).ok()?;
        let logits = output[0].to_plain_array_view::<f32>().ok()?;
        let shape = logits.shape().to_vec();
        let (t, classes) = (shape[shape.len() - 2], shape[shape.len() - 1]);
        let flat: Vec<f32> = logits.iter().copied().collect();
        if flat.len() / classes.max(1) < t {
            return None;
        }
        let mut text = String::new();
        let mut prev = usize::MAX;
        for ti in 0..t {
            let mut best = 0usize;
            let mut bestv = f32::NEG_INFINITY;
            for ci in 0..classes {
                let v = flat[ti * classes + ci];
                if v > bestv {
                    bestv = v;
                    best = ci;
                }
            }
            // Class 0 is CTC blank; a repeat is collapsed, a new class emits.
            // Class `len+1` is the space PP-OCR appends after the dict (the
            // dict's own trailing space sits at `len`), everything beyond is
            // out of vocabulary and skipped.
            if best != 0 && best != prev {
                if best <= self.charset.len() {
                    text.push_str(&self.charset[best - 1]);
                } else if best == self.charset.len() + 1 {
                    text.push(' ');
                }
            }
            prev = best;
        }
        Some(text)
    }
}

impl OcrEngine for PpOcrEngine {
    fn read_text(&self, image_bytes: &[u8], media_type: &str) -> Result<Vec<String>, OcrError> {
        let img = decode(media_type, image_bytes)?;
        let regions = self.detect_regions(&img)?;
        let mut lines = Vec::new();
        for region in regions {
            if let Some(text) = self.recognize(&img, region) {
                if !text.trim().is_empty() {
                    lines.push(text);
                }
            }
        }
        Ok(lines)
    }
}
