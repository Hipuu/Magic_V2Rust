//! `theme.js`: app appearance — light / dark / system theme, accent palette
//! (system / default / custom), wallpaper, and the CSS variables set on
//! `<html>` (`--md-*`, `--blue`, `--mv-bg-*`).
//!
//! Globals exported to the page (same names as the original):
//! * `MVTheme` class with the static methods the original object exposed:
//!   `get`, `set`, `apply`, `hasImage`, `getImage`, `setImage`, `clearImage`,
//!   `systemColorSupported`, `defaultSeed`, `hexToRgb`, `rgbToHex`, `hexToLch`,
//!   `lch`, `paletteFromSeed`, `paletteFromSystem`, `buildScheme`.
//! * `mvThemeSystemChanged()` — native / media-query callback that re-applies
//!   the theme when it follows the system.
//!
//! Pure colour math (CIELAB/LCH, gamut clipping, palettes, scheme, settings
//! sanitizer, resolution) is host-testable and checked against the reference
//! JS via `rust/tools/webui-oracle.mjs`. The preferences live in the APK host
//! (`ksu.getAppSettings` / `setAppSettings`), falling back to `localStorage`
//! (`mv_app_settings`, wallpaper under `mv_bg_image`) like the original.

use mv2r_core::util::{js_number_to_string, js_to_string, to_number, truthy};
use serde_json::{json, Map, Value};
use wasm_bindgen::prelude::*;

pub const DEFAULT_SEED: &str = "#006E1C";
pub const BG_KEY: &str = "mv_bg_image";
pub const MIN_SDK_SYSTEM_COLOR: f64 = 33.0;

// ---------------------------------------------------------------------------
// JS Math helpers (NaN propagates through Math.min/Math.max in JS)
// ---------------------------------------------------------------------------

pub(crate) fn js_min(a: f64, b: f64) -> f64 {
    if a.is_nan() || b.is_nan() {
        f64::NAN
    } else if a <= b {
        a
    } else {
        b
    }
}

pub(crate) fn js_max(a: f64, b: f64) -> f64 {
    if a.is_nan() || b.is_nan() {
        f64::NAN
    } else if a >= b {
        a
    } else {
        b
    }
}

/// JS `Math.round(x)`: nearest integer, ties toward +∞. Computed from the
/// floor and the fractional part so values like 127.49999999999999 do not
/// round up through `x + 0.5` precision loss.
pub(crate) fn js_round(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    if (0.0..0.5).contains(&x) {
        return 0.0;
    }
    if (-0.5..0.0).contains(&x) {
        return -0.0;
    }
    let floor = x.floor();
    if x - floor >= 0.5 {
        floor + 1.0
    } else {
        floor
    }
}

// ---------------------------------------------------------------------------
// Colour math (CIELAB)
// ---------------------------------------------------------------------------

const WP: [f64; 3] = [0.95047, 1.0, 1.08883];

fn lin(c: f64) -> f64 {
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

fn gam(c: f64) -> f64 {
    if c <= 0.0031308 {
        12.92 * c
    } else {
        1.055 * c.powf(1.0 / 2.4) - 0.055
    }
}

/// JS `parseInt(s, 16)`.
fn parse_int_16(s: &str) -> f64 {
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() && mv2r_core::util::is_js_whitespace(chars[i]) {
        i += 1;
    }
    let mut sign = 1.0;
    if i < chars.len() && (chars[i] == '+' || chars[i] == '-') {
        if chars[i] == '-' {
            sign = -1.0;
        }
        i += 1;
    }
    if i + 1 < chars.len() && chars[i] == '0' && (chars[i + 1] == 'x' || chars[i + 1] == 'X') {
        i += 2;
    }
    let mut value = 0.0;
    let mut digits = 0;
    while i < chars.len() {
        if let Some(d) = chars[i].to_digit(16) {
            value = value * 16.0 + d as f64;
            digits += 1;
            i += 1;
        } else {
            break;
        }
    }
    if digits == 0 {
        f64::NAN
    } else {
        sign * value
    }
}

/// `hexToRgb(h)`: `String(h).replace('#','')`, then `parseInt(h.substr(i, 2), 16)`
/// for i = 0, 2, 4 (UTF-16 code units, like JS).
pub fn hex_to_rgb(h: &str) -> [f64; 3] {
    let cleaned = h.replacen('#', "", 1);
    let units: Vec<u16> = cleaned.encode_utf16().collect();
    let mut out = [f64::NAN; 3];
    for (j, slot) in out.iter_mut().enumerate() {
        let start = j * 2;
        let end = (start + 2).min(units.len());
        let part = if start < units.len() {
            String::from_utf16_lossy(&units[start..end])
        } else {
            String::new()
        };
        *slot = parse_int_16(&part);
    }
    out
}

fn hex_byte(v: f64) -> String {
    let v = js_max(0.0, js_min(255.0, js_round(v)));
    if v.is_nan() {
        return "NaN".to_string();
    }
    let n = v as i64;
    if n < 16 {
        format!("0{:x}", n)
    } else {
        format!("{:x}", n)
    }
}

/// `rgbToHex(rgb)`: clamps to 0..255, rounds, two hex digits per channel,
/// upper-cased (NaN channels render as `NAN`, like `NaN.toString(16)`).
pub fn rgb_to_hex(rgb: [f64; 3]) -> String {
    let joined: String = rgb.iter().map(|&v| hex_byte(v)).collect();
    format!("#{}", joined.to_ascii_uppercase())
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Lch {
    pub l: f64,
    pub c: f64,
    pub h: f64,
}

fn lab_f(t: f64) -> f64 {
    if t > 216.0 / 24389.0 {
        t.cbrt()
    } else {
        (24389.0 / 27.0 * t + 16.0) / 116.0
    }
}

/// `hexToLch(hex)` -> `{ L, C, h }`.
pub fn hex_to_lch(hex: &str) -> Lch {
    let rgb = hex_to_rgb(hex);
    let c: Vec<f64> = rgb.iter().map(|&v| lin(v / 255.0)).collect();
    let x = 0.4124564 * c[0] + 0.3575761 * c[1] + 0.1804375 * c[2];
    let y = 0.2126729 * c[0] + 0.7151522 * c[1] + 0.0721750 * c[2];
    let z = 0.0193339 * c[0] + 0.1191920 * c[1] + 0.9503041 * c[2];
    let fx = lab_f(x / WP[0]);
    let fy = lab_f(y / WP[1]);
    let fz = lab_f(z / WP[2]);
    let a = 500.0 * (fx - fy);
    let b = 200.0 * (fy - fz);
    Lch {
        l: 116.0 * fy - 16.0,
        c: a.hypot(b),
        h: (b.atan2(a) * 180.0 / std::f64::consts::PI + 360.0) % 360.0,
    }
}

/// Linear-light RGB (may be out of gamut) for L*, C, h.
pub fn lch_to_lin(l: f64, c: f64, h: f64) -> [f64; 3] {
    let hr = h * std::f64::consts::PI / 180.0;
    let a = c * hr.cos();
    let b = c * hr.sin();
    let fy = (l + 16.0) / 116.0;
    let fx = fy + a / 500.0;
    let fz = fy - b / 200.0;
    let inv = |t: f64| -> f64 {
        if t * t * t > 216.0 / 24389.0 {
            t * t * t
        } else {
            (116.0 * t - 16.0) / (24389.0 / 27.0)
        }
    };
    let x = WP[0] * inv(fx);
    let y = WP[1] * inv(fy);
    let z = WP[2] * inv(fz);
    [
        3.2404542 * x - 1.5371385 * y - 0.4985314 * z,
        -0.9692660 * x + 1.8760108 * y + 0.0415560 * z,
        0.0556434 * x - 0.2040259 * y + 1.0572252 * z,
    ]
}

pub fn in_gamut(c: [f64; 3]) -> bool {
    c.iter().all(|&v| (-0.0005..=1.0005).contains(&v))
}

/// Colour at tone L* with the requested chroma, chroma reduced by bisection
/// until it fits sRGB.
pub fn lch(l: f64, c: f64, h: f64) -> String {
    if l <= 0.0 {
        return "#000000".to_string();
    }
    if l >= 100.0 {
        return "#FFFFFF".to_string();
    }
    let mut lo = 0.0;
    let mut hi = c;
    let mut col = lch_to_lin(l, c, h);
    if !in_gamut(col) {
        for _ in 0..24 {
            let mid = (lo + hi) / 2.0;
            if in_gamut(lch_to_lin(l, mid, h)) {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        col = lch_to_lin(l, lo, h);
    }
    rgb_to_hex(col.map(|v| gam(js_max(0.0, js_min(1.0, v))) * 255.0))
}

/// `mix(h1, h2, f)`: linear interpolation between two `#RRGGBB` colours.
pub fn mix(h1: &str, h2: &str, f: f64) -> String {
    let a = hex_to_rgb(h1);
    let b = hex_to_rgb(h2);
    rgb_to_hex([
        a[0] + (b[0] - a[0]) * f,
        a[1] + (b[1] - a[1]) * f,
        a[2] + (b[2] - a[2]) * f,
    ])
}

// ---------------------------------------------------------------------------
// Palettes
// ---------------------------------------------------------------------------

/// A shade function, equivalent to the JS `tonal(h, C)` closure: `tone(t)` is
/// the colour at tone `t` (0..100).
#[derive(Debug, Clone, PartialEq)]
pub enum ToneSource {
    Tonal { h: f64, c: f64 },
    Shades(Shades),
}

impl ToneSource {
    pub fn tone(&self, t: f64) -> String {
        match self {
            ToneSource::Tonal { h, c } => lch(t, *c, *h),
            ToneSource::Shades(s) => s.tone(t),
        }
    }
}

/// Interpolated Android system shades (`system_accentN_*`).
#[derive(Debug, Clone, PartialEq)]
pub struct Shades {
    /// `(tone, colour)` sorted by tone ascending; colours are stringified
    /// shade values (truthy shades only).
    pub points: Vec<(f64, String)>,
}

impl Shades {
    pub fn tone(&self, t: f64) -> String {
        if self.points.is_empty() {
            // JS would throw when indexing the empty array; invalid host data
            // is guarded like `systemPalette()`'s try/catch.
            return "#000000".to_string();
        }
        for i in 0..self.points.len() - 1 {
            let (t0, h0) = &self.points[i];
            let (t1, h1) = &self.points[i + 1];
            if (*t0..=*t1).contains(&t) {
                let span = *t1 - *t0;
                if span != 0.0 && !span.is_nan() {
                    return mix(h0, h1, (t - *t0) / span);
                }
                return h0.clone();
            }
        }
        let idx = if t < self.points[0].0 {
            0
        } else {
            self.points.len() - 1
        };
        self.points[idx].1.clone()
    }
}

/// `SHADE_TONE` in declaration order.
pub const SHADE_TONE: [(&str, f64); 13] = [
    ("0", 100.0),
    ("10", 99.0),
    ("50", 95.0),
    ("100", 90.0),
    ("200", 80.0),
    ("300", 70.0),
    ("400", 60.0),
    ("500", 50.0),
    ("600", 40.0),
    ("700", 30.0),
    ("800", 20.0),
    ("900", 10.0),
    ("1000", 0.0),
];

/// `fromShades(shades)`: the Android shades object -> tone function.
pub fn from_shades(shades: &Value) -> Shades {
    let mut points: Vec<(f64, String)> = Vec::new();
    for (k, tone) in SHADE_TONE {
        if let Some(v) = shades.get(k).filter(|v| truthy(Some(v))) {
            points.push((tone, js_to_string(v)));
        }
    }
    points.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    Shades { points }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Palette {
    pub a1: ToneSource,
    pub a2: ToneSource,
    pub a3: ToneSource,
    pub n1: ToneSource,
    pub n2: ToneSource,
}

/// `paletteFromSeed(seedHex)`: tonal palettes around the seed hue. Low-chroma
/// seeds (grey) stay neutral.
pub fn palette_from_seed(seed_hex: &str) -> Palette {
    let s = hex_to_lch(seed_hex);
    let gray = s.c < 6.0;
    let h = s.h;
    let a1 = if gray {
        6.0
    } else {
        js_min(90.0, js_max(64.0, s.c))
    };
    let tonal = |h: f64, c: f64| ToneSource::Tonal { h, c };
    Palette {
        a1: tonal(h, a1),
        a2: tonal(h, if gray { 4.0 } else { 15.0 }),
        a3: tonal((h + 60.0) % 360.0, if gray { 4.0 } else { 28.0 }),
        n1: tonal(h, if gray { 1.0 } else { 3.0 }),
        n2: tonal(h, if gray { 2.0 } else { 7.0 }),
    }
}

/// `paletteFromSystem(sys)`: `{a1, a2, a3, n1, n2}` shade maps from the host,
/// or `None` when `a1` or `n1` is missing/falsy. `a2`/`a3` fall back to `a1`,
/// `n2` falls back to `n1`.
pub fn palette_from_system(sys: Option<&Value>) -> Option<Palette> {
    let sys = sys.filter(|v| truthy(Some(v)))?;
    let a1 = sys.get("a1").filter(|v| truthy(Some(v)))?;
    let n1 = sys.get("n1").filter(|v| truthy(Some(v)))?;
    let a2 = sys.get("a2").filter(|v| truthy(Some(v))).unwrap_or(a1);
    let a3 = sys.get("a3").filter(|v| truthy(Some(v))).unwrap_or(a1);
    let n2 = sys.get("n2").filter(|v| truthy(Some(v))).unwrap_or(n1);
    Some(Palette {
        a1: ToneSource::Shades(from_shades(a1)),
        a2: ToneSource::Shades(from_shades(a2)),
        a3: ToneSource::Shades(from_shades(a3)),
        n1: ToneSource::Shades(from_shades(n1)),
        n2: ToneSource::Shades(from_shades(n2)),
    })
}

// ---------------------------------------------------------------------------
// Scheme
// ---------------------------------------------------------------------------

/// `buildScheme(p, dark)`: ordered CSS custom properties (`--md-*`, `--blue`
/// and the four `--md-*-rgb` triplets appended at the end, in JS key order).
pub fn build_scheme(p: &Palette, dark: bool) -> Vec<(String, String)> {
    let mut s: Vec<(String, String)> = Vec::new();
    let mut push = |k: &str, v: String| s.push((k.to_string(), v));
    if dark {
        push("--md-primary", p.a1.tone(80.0));
        push("--md-on-primary", p.a1.tone(20.0));
        push("--md-primary-container", p.a1.tone(30.0));
        push("--md-on-primary-container", p.a1.tone(90.0));
        push("--md-secondary", p.a2.tone(80.0));
        push("--md-on-secondary", p.a2.tone(20.0));
        push("--md-secondary-container", p.a2.tone(30.0));
        push("--md-on-secondary-container", p.a2.tone(90.0));
        push("--md-tertiary", p.a3.tone(80.0));
        push("--md-on-tertiary", p.a3.tone(20.0));
        push("--md-tertiary-container", p.a3.tone(30.0));
        push("--md-on-tertiary-container", p.a3.tone(90.0));
        push("--md-error", "#F2B8B5".into());
        push("--md-on-error", "#601410".into());
        push("--md-error-container", "#8C1D18".into());
        push("--md-on-error-container", "#F9DEDC".into());
        push("--md-success", "#6DD58C".into());
        push("--md-success-container", "#0A3818".into());
        push("--md-on-success-container", "#6DD58C".into());
        push("--md-warning", "#FFC457".into());
        push("--blue", "#82B4FF".into());
        push("--md-surface", p.n1.tone(6.0));
        push("--md-surface-1", p.n1.tone(10.0));
        push("--md-surface-2", p.n1.tone(12.0));
        push("--md-surface-3", p.n1.tone(15.0));
        push("--md-surface-4", p.n1.tone(17.0));
        push("--md-surface-5", p.n1.tone(19.0));
        push("--md-on-surface", p.n1.tone(90.0));
        push("--md-on-surface-variant", p.n2.tone(80.0));
        push("--md-outline", p.n2.tone(60.0));
        push("--md-outline-variant", p.n2.tone(30.0));
    } else {
        push("--md-primary", p.a1.tone(40.0));
        push("--md-on-primary", p.a1.tone(100.0));
        push("--md-primary-container", p.a1.tone(90.0));
        push("--md-on-primary-container", p.a1.tone(10.0));
        push("--md-secondary", p.a2.tone(40.0));
        push("--md-on-secondary", p.a2.tone(100.0));
        push("--md-secondary-container", p.a2.tone(90.0));
        push("--md-on-secondary-container", p.a2.tone(10.0));
        push("--md-tertiary", p.a3.tone(40.0));
        push("--md-on-tertiary", p.a3.tone(100.0));
        push("--md-tertiary-container", p.a3.tone(90.0));
        push("--md-on-tertiary-container", p.a3.tone(10.0));
        push("--md-error", "#BA1A1A".into());
        push("--md-on-error", "#FFFFFF".into());
        push("--md-error-container", "#FFDAD6".into());
        push("--md-on-error-container", "#410002".into());
        push("--md-success", "#1E7A3C".into());
        push("--md-success-container", "#C9F0D3".into());
        push("--md-on-success-container", "#0A3818".into());
        push("--md-warning", "#8A5100".into());
        push("--blue", "#1C5DB5".into());
        push("--md-surface", p.n1.tone(98.0));
        push("--md-surface-1", p.n1.tone(96.0));
        push("--md-surface-2", p.n1.tone(94.0));
        push("--md-surface-3", p.n1.tone(92.0));
        push("--md-surface-4", p.n1.tone(91.0));
        push("--md-surface-5", p.n1.tone(90.0));
        push("--md-on-surface", p.n1.tone(10.0));
        push("--md-on-surface-variant", p.n2.tone(30.0));
        push("--md-outline", p.n2.tone(50.0));
        push("--md-outline-variant", p.n2.tone(80.0));
    }
    // r, g, b triplets for rgba(var(--x-rgb), alpha) in style.css
    for k in ["primary", "on-surface", "error", "success"] {
        let key = format!("--md-{k}");
        let value = s
            .iter()
            .find(|(name, _)| name == &key)
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let rgb = hex_to_rgb(&value);
        let triplet: Vec<String> = rgb.iter().map(|&n| js_number_to_string(n)).collect();
        s.push((format!("{key}-rgb"), triplet.join(", ")));
    }
    s
}

/// Look up a scheme value by CSS variable name.
pub fn scheme_get<'a>(scheme: &'a [(String, String)], key: &str) -> Option<&'a str> {
    scheme
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

// ---------------------------------------------------------------------------
// Settings sanitizer + resolution
// ---------------------------------------------------------------------------

fn is_hex_color(v: &Value) -> bool {
    match v {
        Value::String(s) => {
            let b = s.as_bytes();
            b.len() == 7 && b[0] == b'#' && b[1..].iter().all(|c| c.is_ascii_hexdigit())
        }
        _ => false,
    }
}

fn color_or_empty(v: Option<&Value>) -> String {
    match v {
        Some(v) if truthy(Some(v)) => {
            let s = js_to_string(v);
            if is_hex_color(&Value::String(s.clone())) {
                s.to_ascii_uppercase()
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

/// `sanitize(o)`: normalizes stored app appearance settings, applying the
/// same defaults and clamping as the original.
pub fn sanitize(o: Option<&Value>) -> Value {
    let empty = json!({});
    let o = match o {
        Some(v) if truthy(Some(v)) => v,
        _ => &empty,
    };
    let seed_val = o.get("seed").filter(|v| truthy(Some(v)));
    let seed = match seed_val {
        Some(v) => {
            let s = js_to_string(v);
            if is_hex_color(&Value::String(s.clone())) {
                s.to_ascii_uppercase()
            } else {
                DEFAULT_SEED.to_string()
            }
        }
        None => DEFAULT_SEED.to_string(),
    };
    let theme = match o.get("theme").and_then(Value::as_str) {
        Some(t @ ("system" | "light" | "dark")) => t.to_string(),
        _ => "system".to_string(),
    };
    let color = match o.get("color").and_then(Value::as_str) {
        Some(c @ ("system" | "default" | "custom")) => c.to_string(),
        _ => "default".to_string(),
    };
    let bg = o.get("bg") == Some(&Value::Bool(true));
    let bg_theme = o.get("bgTheme") == Some(&Value::Bool(true));
    let bg_seed = color_or_empty(o.get("bgSeed"));

    let dpi_num = to_number(o.get("dpi"));
    let dpi_in = match dpi_num {
        Some(x) if x >= 60.0 => js_round(x),
        _ => 100.0,
    };
    let dpi = js_max(60.0, js_min(200.0, dpi_in));

    let dim_num = to_number(o.get("bgDim"));
    let dim_in = match dim_num {
        Some(x) if x >= 0.0 => js_round(x),
        _ => 35.0,
    };
    let bg_dim = js_max(0.0, js_min(80.0, dim_in));

    let mut out = Map::new();
    out.insert("theme".to_string(), Value::String(theme));
    out.insert("color".to_string(), Value::String(color));
    out.insert("seed".to_string(), Value::String(seed));
    out.insert(
        "testLog".to_string(),
        Value::Bool(o.get("testLog") == Some(&Value::Bool(true))),
    );
    out.insert("bg".to_string(), Value::Bool(bg));
    out.insert("bgTheme".to_string(), Value::Bool(bg_theme));
    out.insert("bgSeed".to_string(), Value::String(bg_seed));
    out.insert("dpi".to_string(), mv2r_core::util::number_value(dpi));
    out.insert("bgDim".to_string(), mv2r_core::util::number_value(bg_dim));
    Value::Object(out)
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedTheme {
    pub dark: bool,
    pub scheme: Vec<(String, String)>,
}

/// `resolve(prefs)`: chooses dark/light and the palette (system dynamic
/// colours when allowed, wallpaper-seed colours when enabled, otherwise the
/// custom or default seed).
pub fn resolve(
    prefs: &Value,
    system_dark: bool,
    system_color_supported: bool,
    system_palette: Option<&Palette>,
    has_bg_image: bool,
) -> ResolvedTheme {
    let theme = prefs.get("theme").and_then(Value::as_str).unwrap_or("");
    let dark = theme == "dark" || (theme == "system" && system_dark);
    let color = prefs.get("color").and_then(Value::as_str).unwrap_or("");
    let mode = if color == "system" && !system_color_supported {
        "default"
    } else {
        color
    };
    let mut pal: Option<Palette> = if mode == "system" {
        system_palette.cloned()
    } else {
        None
    };
    let bg_on = truthy(prefs.get("bg")) && has_bg_image;
    let bg_theme = truthy(prefs.get("bgTheme"));
    let bg_seed = prefs
        .get("bgSeed")
        .filter(|v| truthy(Some(v)))
        .filter(|_| bg_on && bg_theme);
    if let Some(seed) = bg_seed {
        pal = Some(palette_from_seed(&js_to_string(seed)));
    } else if pal.is_none() {
        let seed = if mode == "custom" {
            js_to_string(prefs.get("seed").unwrap_or(&Value::Null))
        } else {
            DEFAULT_SEED.to_string()
        };
        pal = Some(palette_from_seed(&seed));
    }
    let pal = pal.unwrap_or_else(|| palette_from_seed(DEFAULT_SEED));
    ResolvedTheme {
        dark,
        scheme: build_scheme(&pal, dark),
    }
}

// ---------------------------------------------------------------------------
// Exported palette class (returned by paletteFromSeed / paletteFromSystem)
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = ThemePalette)]
pub struct ThemePalette {
    inner: Palette,
}

#[wasm_bindgen(js_class = ThemePalette)]
impl ThemePalette {
    pub fn a1(&self, t: f64) -> String {
        self.inner.a1.tone(t)
    }
    pub fn a2(&self, t: f64) -> String {
        self.inner.a2.tone(t)
    }
    pub fn a3(&self, t: f64) -> String {
        self.inner.a3.tone(t)
    }
    pub fn n1(&self, t: f64) -> String {
        self.inner.n1.tone(t)
    }
    pub fn n2(&self, t: f64) -> String {
        self.inner.n2.tone(t)
    }
}

#[cfg(target_arch = "wasm32")]
fn scheme_to_js(scheme: &[(String, String)]) -> js_sys::Object {
    let obj = js_sys::Object::new();
    for (k, v) in scheme {
        let _ = js_sys::Reflect::set(&obj, &JsValue::from_str(k), &JsValue::from_str(v));
    }
    obj
}

// ---------------------------------------------------------------------------
// DOM glue / host bridge (wasm32 only)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
pub(crate) mod web {
    use super::*;
    use crate::dom;
    use std::sync::Mutex;
    use wasm_bindgen::JsCast;

    struct ThemeState {
        prefs: Option<Value>,
        img: String,
    }

    static THEME: Mutex<ThemeState> = Mutex::new(ThemeState {
        prefs: None,
        img: String::new(),
    });

    fn host_has(name: &str) -> bool {
        dom::ksu_has(name)
    }

    fn host_call(name: &str, args: &[JsValue]) -> Option<JsValue> {
        dom::ksu_call(name, args)
    }

    fn sdk() -> f64 {
        if host_has("sdk") {
            let n = host_call("sdk", &[])
                .map(|v| dom::to_number_js(&v))
                .unwrap_or(f64::NAN);
            if n.is_nan() || n == 0.0 {
                0.0
            } else {
                n
            }
        } else {
            0.0
        }
    }

    fn system_color_supported() -> bool {
        if !host_has("sdk") {
            true
        } else {
            sdk() >= MIN_SDK_SYSTEM_COLOR
        }
    }

    fn get_image_storage() -> String {
        dom::store_get(BG_KEY).unwrap_or_default()
    }

    fn put_image_storage(d: &str) -> bool {
        let Some(storage) = dom::window().and_then(|w| w.local_storage().ok().flatten()) else {
            return false;
        };
        let result = if !d.is_empty() {
            storage.set_item(BG_KEY, d)
        } else {
            storage.remove_item(BG_KEY)
        };
        result.is_ok()
    }

    fn load_prefs() -> Value {
        let mut raw: Option<String> = None;
        if host_has("getAppSettings") {
            if let Some(v) = host_call("getAppSettings", &[]) {
                if v.is_truthy() {
                    raw = v.as_string();
                }
            }
        } else {
            raw = dom::store_get("mv_app_settings");
        }
        let parsed = raw.and_then(|s| serde_json::from_str::<Value>(&s).ok());
        sanitize(parsed.as_ref())
    }

    fn save_prefs(p: &Value) {
        let raw = mv2r_core::util::to_js_json(p);
        if host_has("setAppSettings") {
            let _ = host_call("setAppSettings", &[JsValue::from_str(&raw)]);
        } else {
            dom::store_set("mv_app_settings", &raw);
        }
    }

    fn system_is_dark() -> bool {
        if host_has("isSystemNight") {
            if let Some(v) = host_call("isSystemNight", &[]) {
                return v.is_truthy();
            }
        }
        dom::window()
            .and_then(|w| w.match_media("(prefers-color-scheme: dark)").ok().flatten())
            .map(|mq| mq.matches())
            .unwrap_or(false)
    }

    fn system_palette() -> Option<Palette> {
        let raw = if host_has("getSystemPalette") {
            host_call("getSystemPalette", &[])?
        } else {
            return None;
        };
        if !raw.is_truthy() {
            return None;
        }
        let text = raw.as_string()?;
        let val: Value = serde_json::from_str(&text).ok()?;
        palette_from_system(Some(&val))
    }

    fn with_theme<R>(f: impl FnOnce(&mut ThemeState) -> R) -> R {
        let mut g = THEME.lock().unwrap_or_else(|e| e.into_inner());
        if g.prefs.is_none() {
            g.prefs = Some(load_prefs());
            g.img = get_image_storage();
        }
        f(&mut g)
    }

    fn prefs_snapshot() -> Value {
        with_theme(|s| s.prefs.clone().unwrap_or_else(|| sanitize(None)))
    }

    pub fn prefs_json() -> Value {
        prefs_snapshot()
    }

    pub fn system_supported() -> bool {
        system_color_supported()
    }

    fn scheme_for(prefs: &Value, img: &str) -> ResolvedTheme {
        let dark_sys = system_is_dark();
        let supported = system_color_supported();
        let sys_pal = if prefs.get("color").and_then(Value::as_str) == Some("system") {
            system_palette()
        } else {
            None
        };
        resolve(
            prefs,
            dark_sys,
            supported,
            sys_pal.as_ref(),
            !img.is_empty(),
        )
    }

    fn apply_theme() -> JsValue {
        let (prefs, img) = with_theme(|s| {
            (
                s.prefs.clone().unwrap_or_else(|| sanitize(None)),
                s.img.clone(),
            )
        });
        let resolved = scheme_for(&prefs, &img);
        if let Some(doc) = dom::document() {
            if let Some(root_el) = doc.document_element() {
                if let Ok(root) = root_el.clone().dyn_into::<web_sys::HtmlElement>() {
                    let style = root.style();
                    for (k, v) in &resolved.scheme {
                        let _ = style.set_property(k, v);
                    }
                    let bg_on = truthy(prefs.get("bg")) && !img.is_empty();
                    if bg_on {
                        for k in ["--md-surface-1", "--md-surface-2", "--md-surface-3"] {
                            if let Some(v) = scheme_get(&resolved.scheme, k) {
                                let rgb = hex_to_rgb(v);
                                let alpha = if resolved.dark { 0.72 } else { 0.78 };
                                let rgba = format!(
                                    "rgba({},{},{},{})",
                                    js_number_to_string(rgb[0]),
                                    js_number_to_string(rgb[1]),
                                    js_number_to_string(rgb[2]),
                                    js_number_to_string(alpha)
                                );
                                let _ = style.set_property(k, &rgba);
                            }
                        }
                        let _ = style.set_property("--mv-bg-image", &format!("url(\"{img}\")"));
                        if let Some(surface) = scheme_get(&resolved.scheme, "--md-surface") {
                            let rgb = hex_to_rgb(surface);
                            let tuple = format!(
                                "{},{},{}",
                                js_number_to_string(rgb[0]),
                                js_number_to_string(rgb[1]),
                                js_number_to_string(rgb[2])
                            );
                            let dim = prefs.get("bgDim").and_then(Value::as_f64).unwrap_or(35.0);
                            let _ = style.set_property(
                                "--mv-bg-dim",
                                &format!("rgba({tuple},{})", js_number_to_string(dim / 100.0)),
                            );
                            let _ = style
                                .set_property("--mv-surface-glass", &format!("rgba({tuple},0.6)"));
                        }
                    } else {
                        for k in ["--mv-bg-image", "--mv-bg-dim", "--mv-surface-glass"] {
                            let _ = style.remove_property(k);
                        }
                    }
                    let _ = root_el.class_list().toggle_with_force("has-bg", bg_on);
                    let _ = root_el
                        .set_attribute("data-theme", if resolved.dark { "dark" } else { "light" });
                    let _ = style
                        .set_property("color-scheme", if resolved.dark { "dark" } else { "light" });
                }
            }
        }
        if host_has("setChrome") {
            if let Some(surface) = scheme_get(&resolved.scheme, "--md-surface") {
                let _ = host_call(
                    "setChrome",
                    &[
                        JsValue::from_str(surface),
                        JsValue::from_bool(!resolved.dark),
                    ],
                );
            }
        }
        let out = js_sys::Object::new();
        let _ = js_sys::Reflect::set(
            &out,
            &JsValue::from_str("dark"),
            &JsValue::from_bool(resolved.dark),
        );
        let _ = js_sys::Reflect::set(
            &out,
            &JsValue::from_str("scheme"),
            scheme_to_js(&resolved.scheme).as_ref(),
        );
        out.into()
    }

    pub fn get() -> JsValue {
        dom::json_to_js(&prefs_snapshot())
    }

    pub fn update(patch: JsValue) -> JsValue {
        let mut merged = prefs_snapshot();
        if patch.is_object() {
            if let Ok(obj) = patch.dyn_into::<js_sys::Object>() {
                for key in js_sys::Object::keys(&obj).iter() {
                    let name = key.as_string().unwrap_or_default();
                    let val = dom::get_prop(&obj, &name);
                    if let Value::Object(map) = &mut merged {
                        if val.is_undefined() {
                            map.shift_remove(&name);
                        } else if let Some(j) = dom::js_to_json(&val) {
                            map.insert(name, j);
                        } else {
                            map.shift_remove(&name);
                        }
                    }
                }
            }
        }
        let next = sanitize(Some(&merged));
        with_theme(|s| s.prefs = Some(next.clone()));
        save_prefs(&next);
        apply_theme()
    }

    pub fn apply() -> JsValue {
        apply_theme()
    }

    pub fn has_image() -> bool {
        with_theme(|s| !s.img.is_empty())
    }

    pub fn get_image() -> String {
        with_theme(|s| s.img.clone())
    }

    pub fn set_image(data_url: &str, seed: JsValue) -> bool {
        if !put_image_storage(data_url) {
            return false;
        }
        with_theme(|s| s.img = data_url.to_string());
        let bg_seed: Value = if seed.is_truthy() {
            dom::js_to_json(&seed).unwrap_or(Value::Null)
        } else {
            Value::String(String::new())
        };
        let patch = js_sys::Object::new();
        let _ = js_sys::Reflect::set(&patch, &JsValue::from_str("bg"), &JsValue::TRUE);
        let _ = js_sys::Reflect::set(
            &patch,
            &JsValue::from_str("bgSeed"),
            &dom::json_to_js(&bg_seed),
        );
        update(patch.into());
        true
    }

    pub fn clear_image() {
        put_image_storage("");
        with_theme(|s| s.img.clear());
        let patch = js_sys::Object::new();
        let _ = js_sys::Reflect::set(&patch, &JsValue::from_str("bg"), &JsValue::FALSE);
        let _ = js_sys::Reflect::set(&patch, &JsValue::from_str("bgTheme"), &JsValue::FALSE);
        let _ = js_sys::Reflect::set(&patch, &JsValue::from_str("bgSeed"), &JsValue::from_str(""));
        update(patch.into());
    }

    pub fn system_changed() {
        let prefs = prefs_snapshot();
        let is_system = |key: &str| prefs.get(key).and_then(Value::as_str) == Some("system");
        if is_system("theme") || is_system("color") {
            apply_theme();
        }
    }

    pub fn init() {
        // `MVTheme.defaultSeed` is a plain data property in the original
        // object literal; expose it on the class once the loader has put
        // MVTheme on the global object.
        let t = dom::global_prop("MVTheme");
        if t.is_object() {
            if let Ok(obj) = t.dyn_into::<js_sys::Object>() {
                dom::define_data_property(
                    &obj,
                    "defaultSeed",
                    &JsValue::from_str(DEFAULT_SEED),
                    true,
                    true,
                );
            }
        }
        // Lazy state must be loaded and applied once at startup.
        let _ = apply_theme();
        if let Some(win) = dom::window() {
            if let Ok(Some(mq)) = win.match_media("(prefers-color-scheme: dark)") {
                let target: web_sys::EventTarget = mq.unchecked_into();
                dom::add_listener(&target, "change", |_| system_changed());
            }
        }
        if let Some(doc) = dom::document() {
            let doc2 = doc.clone();
            dom::add_listener(&doc, "visibilitychange", move |_| {
                if !doc2.hidden() {
                    system_changed();
                }
            });
        }
    }

    // ---- pure helpers exposed on MVTheme ------------------------------------------------

    pub fn hex_to_rgb_js(hex: JsValue) -> JsValue {
        let rgb = hex_to_rgb(&dom::js_to_string(&hex));
        let arr = js_sys::Array::new();
        for v in rgb {
            arr.push(&JsValue::from_f64(v));
        }
        arr.into()
    }

    pub fn rgb_to_hex_js(rgb: JsValue) -> String {
        let get = |i: usize| -> f64 { dom::to_number_js(&dom::get_prop(&rgb, &i.to_string())) };
        rgb_to_hex([get(0), get(1), get(2)])
    }

    pub fn hex_to_lch_js(hex: JsValue) -> JsValue {
        let lch = hex_to_lch(&dom::js_to_string(&hex));
        let obj = js_sys::Object::new();
        let _ = js_sys::Reflect::set(&obj, &JsValue::from_str("L"), &JsValue::from_f64(lch.l));
        let _ = js_sys::Reflect::set(&obj, &JsValue::from_str("C"), &JsValue::from_f64(lch.c));
        let _ = js_sys::Reflect::set(&obj, &JsValue::from_str("h"), &JsValue::from_f64(lch.h));
        obj.into()
    }

    pub fn palette_from_seed_js(seed: JsValue) -> ThemePalette {
        ThemePalette {
            inner: palette_from_seed(&dom::js_to_string(&seed)),
        }
    }

    pub fn palette_from_system_js(sys: JsValue) -> Option<ThemePalette> {
        let val = dom::js_to_json(&sys)?;
        palette_from_system(Some(&val)).map(|inner| ThemePalette { inner })
    }

    pub fn build_scheme_js(pal: &ThemePalette, dark: bool) -> JsValue {
        scheme_to_js(&build_scheme(&pal.inner, dark)).into()
    }
}

/// Current appearance prefs as JSON (used by exportlogs where the JS original
/// called `MVTheme.get()`).
#[cfg(target_arch = "wasm32")]
pub(crate) fn current_prefs_json() -> Value {
    web::prefs_json()
}

// ---------------------------------------------------------------------------
// MVTheme (static methods, same names as theme.js's object)
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = MVTheme)]
pub struct MvTheme;

#[wasm_bindgen(js_class = MVTheme)]
impl MvTheme {
    pub fn get() -> JsValue {
        #[cfg(target_arch = "wasm32")]
        {
            web::get()
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            JsValue::NULL
        }
    }

    pub fn set(patch: JsValue) -> JsValue {
        #[cfg(target_arch = "wasm32")]
        {
            web::update(patch)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = patch;
            JsValue::NULL
        }
    }

    pub fn apply() -> JsValue {
        #[cfg(target_arch = "wasm32")]
        {
            web::apply()
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            JsValue::NULL
        }
    }

    #[wasm_bindgen(js_name = hasImage)]
    pub fn has_image() -> bool {
        #[cfg(target_arch = "wasm32")]
        {
            web::has_image()
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            false
        }
    }

    #[wasm_bindgen(js_name = getImage)]
    pub fn get_image() -> String {
        #[cfg(target_arch = "wasm32")]
        {
            web::get_image()
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            String::new()
        }
    }

    #[wasm_bindgen(js_name = setImage)]
    pub fn set_image(data_url: &str, seed: JsValue) -> bool {
        #[cfg(target_arch = "wasm32")]
        {
            web::set_image(data_url, seed)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (data_url, seed);
            false
        }
    }

    #[wasm_bindgen(js_name = clearImage)]
    pub fn clear_image() {
        #[cfg(target_arch = "wasm32")]
        web::clear_image();
    }

    #[wasm_bindgen(js_name = systemColorSupported)]
    pub fn system_color_supported() -> bool {
        #[cfg(target_arch = "wasm32")]
        {
            web::system_supported()
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            true
        }
    }

    #[wasm_bindgen(js_name = hexToRgb)]
    pub fn hex_to_rgb(hex: JsValue) -> JsValue {
        #[cfg(target_arch = "wasm32")]
        {
            web::hex_to_rgb_js(hex)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = hex;
            JsValue::NULL
        }
    }

    #[wasm_bindgen(js_name = rgbToHex)]
    pub fn rgb_to_hex(rgb: JsValue) -> String {
        #[cfg(target_arch = "wasm32")]
        {
            web::rgb_to_hex_js(rgb)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = rgb;
            String::new()
        }
    }

    #[wasm_bindgen(js_name = hexToLch)]
    pub fn hex_to_lch(hex: JsValue) -> JsValue {
        #[cfg(target_arch = "wasm32")]
        {
            web::hex_to_lch_js(hex)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = hex;
            JsValue::NULL
        }
    }

    pub fn lch(l: f64, c: f64, h: f64) -> String {
        lch(l, c, h)
    }

    #[wasm_bindgen(js_name = paletteFromSeed)]
    pub fn palette_from_seed(seed: JsValue) -> ThemePalette {
        #[cfg(target_arch = "wasm32")]
        {
            web::palette_from_seed_js(seed)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = seed;
            ThemePalette {
                inner: palette_from_seed(DEFAULT_SEED),
            }
        }
    }

    #[wasm_bindgen(js_name = paletteFromSystem)]
    pub fn palette_from_system(sys: JsValue) -> Option<ThemePalette> {
        #[cfg(target_arch = "wasm32")]
        {
            web::palette_from_system_js(sys)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = sys;
            None
        }
    }

    #[wasm_bindgen(js_name = buildScheme)]
    pub fn build_scheme(pal: &ThemePalette, dark: bool) -> JsValue {
        #[cfg(target_arch = "wasm32")]
        {
            web::build_scheme_js(pal, dark)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (pal, dark);
            JsValue::NULL
        }
    }
}

/// `global.mvThemeSystemChanged = function () { ... }`.
#[wasm_bindgen(js_name = mvThemeSystemChanged)]
pub fn mv_theme_system_changed() {
    #[cfg(target_arch = "wasm32")]
    web::system_changed();
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn init() {
    web::init();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rgb_eq(a: [f64; 3], b: [f64; 3]) -> bool {
        a.iter()
            .zip(b.iter())
            .all(|(x, y)| (x.is_nan() && y.is_nan()) || x == y)
    }

    #[test]
    fn js_round_does_not_double_round_near_half() {
        assert_eq!(js_round(127.49999999999999), 127.0);
        assert_eq!(js_round(127.5), 128.0);
        assert_eq!(js_round(-1.5), -1.0);
        assert_eq!(js_round(-1.6), -2.0);
        assert_eq!(js_round(-0.5), 0.0);
        assert_eq!(js_round(0.49999999999999994), 0.0);
        assert_eq!(js_round(0.5), 1.0);
        assert!(js_round(f64::NAN).is_nan());
        assert_eq!(js_round(1e300), 1e300);
    }

    #[test]
    fn hex_rgb_round_trips_and_matches_js_coercions() {
        assert_eq!(hex_to_rgb("#006E1C"), [0.0, 110.0, 28.0]);
        assert_eq!(hex_to_rgb("006E1C"), [0.0, 110.0, 28.0]);
        // Only the first '#' is stripped, so "##006E1C" keeps a leading '#' and
        // the 2-char chunks become "#0", "06", "E1" (parseInt("#0") is NaN).
        assert!(rgb_eq(hex_to_rgb("##006E1C"), [f64::NAN, 6.0, 225.0]));
        assert_eq!(rgb_to_hex([0.0, 110.0, 28.0]), "#006E1C");
        assert_eq!(rgb_to_hex([-5.0, 300.0, 15.4]), "#00FF0F");
        assert_eq!(rgb_to_hex([15.5, 16.0, 255.0]), "#1010FF");
        // parseInt semantics on 2-char chunks.
        assert!(rgb_eq(hex_to_rgb("#f"), [15.0, f64::NAN, f64::NAN]));
        assert!(rgb_eq(hex_to_rgb("#1g2"), [1.0, 2.0, f64::NAN]));
        assert!(rgb_eq(hex_to_rgb("#+f"), [15.0, f64::NAN, f64::NAN]));
        assert!(rgb_eq(hex_to_rgb("#0x1"), [f64::NAN, 1.0, f64::NAN]));
        assert!(rgb_eq(hex_to_rgb("#  f"), [f64::NAN, 15.0, f64::NAN]));
        assert!(rgb_eq(hex_to_rgb("#-1"), [-1.0, f64::NAN, f64::NAN]));
        assert!(rgb_to_hex([f64::NAN, 0.0, 0.0]).starts_with("#NAN"));
        assert_eq!(rgb_to_hex([f64::NAN, f64::NAN, f64::NAN]), "#NANNANNAN");
        assert_eq!(
            rgb_to_hex([1e9, f64::INFINITY, f64::NEG_INFINITY]),
            "#FFFF00"
        );
    }

    #[test]
    fn lch_hex_math_is_stable() {
        let c = hex_to_lch("#006E1C");
        assert!((c.l - 40.8).abs() < 1.0, "L={}", c.l);
        assert!(c.c > 40.0 && c.c < 60.0, "C={}", c.c);
        assert!(c.h > 140.0 && c.h < 150.0, "h={}", c.h);
        assert_eq!(lch(0.0, 50.0, 100.0), "#000000");
        assert_eq!(lch(-3.0, 50.0, 100.0), "#000000");
        assert_eq!(lch(100.0, 50.0, 100.0), "#FFFFFF");
        assert_eq!(lch(40.0, 0.0, 0.0), "#5E5E5E");
        // Deterministic colours checked against the reference JS.
        assert_eq!(lch(80.0, 5.0, 140.0), "#C1C8C0");
        assert_eq!(lch(80.0, 90.0, 140.0), "#42E351");
        assert_eq!(mix("#000000", "#FFFFFF", 0.5), "#808080");
        assert_eq!(mix("#006E1C", "#FFFFFF", 0.0), "#006E1C");
        assert_eq!(mix("#006E1C", "#FFFFFF", 1.0), "#FFFFFF");
        assert_eq!(mix("#000000", "#FFFFFF", 0.25), "#404040");
    }

    #[test]
    fn palette_from_seed_builds_expected_shades() {
        let p = palette_from_seed(DEFAULT_SEED);
        // Reference values from the JS implementation.
        assert_eq!(p.a1.tone(40.0), "#006E1C");
        assert_eq!(p.a1.tone(100.0), "#FFFFFF");
        assert_eq!(p.n1.tone(0.0), "#000000");
        assert_eq!(p.a1.tone(80.0), "#78DC78");
        assert_eq!(p.a2.tone(80.0), "#B7CCB4");
        assert_eq!(p.a3.tone(80.0), "#7BD5D8");
        assert_eq!(p.n1.tone(98.0), "#F6FAF5");
        assert_eq!(p.n2.tone(30.0), "#414940");
        // A low-chroma seed takes the neutral branches (hue of #808080 is 0,
        // so the low-chroma tints keep a slight green cast, like the original).
        let grey = palette_from_seed("#808080");
        assert_eq!(grey.a1.tone(40.0), "#56615A");
        assert_eq!(grey.n1.tone(98.0), "#F8FAF8");
        assert_eq!(grey.a2.tone(80.0), "#C0C8C3");
        assert_eq!(grey.a1.tone(80.0), "#BDC9C2");
    }

    #[test]
    fn system_palette_interpolates_shades() {
        let sys = json!({
            "a1": {"0": "#FFFFFF", "10": "#F0F0F0", "50": "#907777", "100": "#808080", "500": "#800000", "1000": "#000000"},
            "n1": {"0": "#FFFFFF", "50": "#AAAAAA", "100": "#999999", "500": "#444444", "1000": "#000000"}
        });
        let p = palette_from_system(Some(&sys)).unwrap();
        // SHADE_TONE maps key "100" -> tone 90, key "500" -> tone 50, etc.
        assert_eq!(p.a1.tone(90.0), "#808080");
        assert_eq!(p.a1.tone(50.0), "#800000");
        // Midpoint between tone 90 (#808080) and tone 50 (#800000) at tone 70.
        assert_eq!(p.a1.tone(70.0), "#804040");
        // Tone 5 sits between tone 0 (key "1000" -> #000000) and tone 50
        // (key "500" -> #800000); tone 100 is the highest point (key "0").
        assert_eq!(p.a1.tone(5.0), "#0D0000");
        assert_eq!(p.a1.tone(100.0), "#FFFFFF");
        assert_eq!(p.n1.tone(98.0), "#DDDDDD");
        // a2/a3 fall back to a1, n2 falls back to n1.
        assert_eq!(p.a2.tone(50.0), p.a1.tone(50.0));
        assert_eq!(p.n2.tone(90.0), p.n1.tone(90.0));
        assert_eq!(p.n1.tone(90.0), "#999999");
        // Empty/garbage system shades are rejected only when a1/n1 are missing.
        assert!(palette_from_system(None).is_none());
        assert!(palette_from_system(Some(&json!({}))).is_none());
        assert!(palette_from_system(Some(&json!({"a1": {}, "n1": null}))).is_none());
        assert!(palette_from_system(Some(&json!({"a1": [], "n1": {}}))).is_some());
    }

    #[test]
    fn build_scheme_has_js_key_order_and_rgb_triplets() {
        let p = palette_from_seed(DEFAULT_SEED);
        let light = build_scheme(&p, false);
        let keys: Vec<&str> = light.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys.len(), 35); // 31 vars + 4 rgb triplets
        assert_eq!(keys[0], "--md-primary");
        assert_eq!(keys[1], "--md-on-primary");
        assert_eq!(keys[3], "--md-on-primary-container");
        assert_eq!(keys[20], "--blue");
        assert_eq!(keys[21], "--md-surface");
        assert_eq!(keys[30], "--md-outline-variant");
        assert_eq!(keys[31], "--md-primary-rgb");
        assert_eq!(keys[32], "--md-on-surface-rgb");
        assert_eq!(keys[33], "--md-error-rgb");
        assert_eq!(keys[34], "--md-success-rgb");
        assert_eq!(scheme_get(&light, "--md-error"), Some("#BA1A1A"));
        assert_eq!(scheme_get(&light, "--md-error-rgb"), Some("186, 26, 26"));
        assert_eq!(scheme_get(&light, "--md-primary"), Some("#006E1C"));
        assert_eq!(scheme_get(&light, "--md-primary-rgb"), Some("0, 110, 28"));
        let dark = build_scheme(&p, true);
        assert_eq!(scheme_get(&dark, "--md-error"), Some("#F2B8B5"));
        assert_eq!(scheme_get(&dark, "--md-error-rgb"), Some("242, 184, 181"));
        assert_eq!(scheme_get(&dark, "--blue"), Some("#82B4FF"));
        assert_eq!(scheme_get(&dark, "--md-on-primary"), Some("#003A08"));
        assert_eq!(scheme_get(&dark, "--md-primary"), Some("#78DC78"));
    }

    #[test]
    fn sanitize_applies_defaults_validation_and_clamps() {
        let d = sanitize(None);
        assert_eq!(
            mv2r_core::util::to_js_json(&d),
            "{\"theme\":\"system\",\"color\":\"default\",\"seed\":\"#006E1C\",\"testLog\":false,\"bg\":false,\"bgTheme\":false,\"bgSeed\":\"\",\"dpi\":100,\"bgDim\":35}"
        );
        // Non-object / falsy inputs give defaults.
        assert_eq!(sanitize(Some(&json!(null))), d);
        assert_eq!(sanitize(Some(&json!("x"))), d);
        assert_eq!(sanitize(Some(&json!({}))), d);

        let s = sanitize(Some(&json!({
            "theme": "dark", "color": "custom", "seed": "#a1b2c3", "bg": true,
            "bgTheme": 1, "bgSeed": "#d4e5f6", "dpi": "140.4", "bgDim": 79.5
        })));
        assert_eq!(s["theme"], "dark");
        assert_eq!(s["color"], "custom");
        assert_eq!(s["seed"], "#A1B2C3");
        assert_eq!(s["bg"], true);
        assert_eq!(s["bgTheme"], false); // only strict true counts
        assert_eq!(s["bgSeed"], "#D4E5F6");
        assert_eq!(s["dpi"], 140);
        assert_eq!(s["bgDim"], 80);

        // Invalid enum/color values fall back.
        let bad = sanitize(Some(&json!({
            "theme": "blue", "color": "red", "seed": "#12345", "bgSeed": "not",
            "dpi": 59.9, "bgDim": -1
        })));
        assert_eq!(bad["theme"], "system");
        assert_eq!(bad["color"], "default");
        assert_eq!(bad["seed"], DEFAULT_SEED);
        assert_eq!(bad["bgSeed"], "");
        assert_eq!(bad["dpi"], 100);
        assert_eq!(bad["bgDim"], 35);

        // Clamps and rounding quirks.
        assert_eq!(sanitize(Some(&json!({"dpi": 60.4})))["dpi"], 60);
        assert_eq!(sanitize(Some(&json!({"dpi": 60.5})))["dpi"], 61);
        assert_eq!(sanitize(Some(&json!({"dpi": 59.6})))["dpi"], 100);
        assert_eq!(sanitize(Some(&json!({"dpi": 500})))["dpi"], 200);
        assert_eq!(sanitize(Some(&json!({"dpi": "abc"})))["dpi"], 100);
        assert_eq!(sanitize(Some(&json!({"dpi": null})))["dpi"], 100);
        assert_eq!(sanitize(Some(&json!({"dpi": true})))["dpi"], 100);
        assert_eq!(sanitize(Some(&json!({"dpi": "0x64"})))["dpi"], 100);
        assert_eq!(sanitize(Some(&json!({"dpi": [120]})))["dpi"], 120);
        assert_eq!(sanitize(Some(&json!({"bgDim": 0})))["bgDim"], 0);
        assert_eq!(sanitize(Some(&json!({"bgDim": 0.4})))["bgDim"], 0);
        assert_eq!(sanitize(Some(&json!({"bgDim": 100})))["bgDim"], 80);
        assert_eq!(sanitize(Some(&json!({"bgDim": null})))["bgDim"], 0);
    }

    #[test]
    fn resolve_chooses_theme_and_palette() {
        let sys = json!({"theme": "system", "color": "default", "seed": "#006E1C", "testLog": false, "bg": false, "bgTheme": false, "bgSeed": "", "dpi": 100, "bgDim": 35});
        let light = resolve(&sys, false, false, None, false);
        assert!(!light.dark);
        assert_eq!(scheme_get(&light.scheme, "--md-primary"), Some("#006E1C"));
        let dark = resolve(&sys, true, false, None, false);
        assert!(dark.dark);
        assert_eq!(scheme_get(&dark.scheme, "--md-error"), Some("#F2B8B5"));

        // Explicit dark ignores system; explicit light ignores system dark.
        let mut p = sys.clone();
        p["theme"] = json!("dark");
        assert!(resolve(&p, false, false, None, false).dark);
        p["theme"] = json!("light");
        assert!(!resolve(&p, true, false, None, false).dark);

        // color=system without dynamic-colour support falls back to the default palette,
        // with support it uses the system palette.
        let mut cs = sys.clone();
        cs["color"] = json!("system");
        let sys_pal = palette_from_system(Some(&json!({
            "a1": {"0": "#FFFFFF", "1000": "#000000"}, "n1": {"0": "#FFFFFF", "1000": "#000000"}
        })))
        .unwrap();
        let fallback = resolve(&cs, false, false, Some(&sys_pal), false);
        let default = resolve(&sys, false, false, None, false);
        assert_eq!(fallback.scheme, default.scheme);
        let dynamic = resolve(&cs, false, true, Some(&sys_pal), false);
        assert_ne!(dynamic.scheme, default.scheme);
        // a1(40) interpolates the 0 -> #000000 .. 100 -> #FFFFFF shades to #666666.
        assert_eq!(scheme_get(&dynamic.scheme, "--md-primary"), Some("#666666"));

        // Custom seed is used only for color=custom (and only when a custom
        // palette actually applies).
        let mut cc = sys.clone();
        cc["color"] = json!("custom");
        cc["seed"] = json!("#6750A4");
        let custom = resolve(&cc, false, false, None, false);
        let default_custom_seed = resolve(&cc, false, false, None, false);
        assert_eq!(custom.scheme, default_custom_seed.scheme);
        assert_ne!(scheme_get(&custom.scheme, "--md-primary"), Some("#006E1C"));

        // Wallpaper with bgTheme + bgSeed overrides the palette while an image exists.
        let mut wp = cc.clone();
        wp["bg"] = json!(true);
        wp["bgTheme"] = json!(true);
        wp["bgSeed"] = json!("#808080");
        let with_bg = resolve(&wp, false, false, None, true);
        let no_img = resolve(&wp, false, false, None, false);
        assert_ne!(with_bg.scheme, no_img.scheme);
        assert_eq!(scheme_get(&with_bg.scheme, "--md-primary"), Some("#56615A"));
    }
}
