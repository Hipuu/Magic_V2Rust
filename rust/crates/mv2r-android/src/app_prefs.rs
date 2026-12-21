//! Pure logic of `AppPrefs.java`, `RunMode.java` and `Terms.java`.
//!
//! The Java classes only wrap `SharedPreferences`; the decisions they make
//! (which theme wins, the DPI clamp, the day/night resource override, the
//! density rounding, run-mode constants and terms acceptance) are collected
//! here so they can be tested on the host. Reading/writing the preference
//! files, `Configuration.uiMode`, `createConfigurationContext` and the
//! `TERM.md` link stay in the Android glue.

use crate::org_json;
use crate::remote_json;
use serde_json::Value;

// ------------------------------------------------------------------ AppPrefs

/// `AppPrefs.theme`: `"system"` (default), `"light"` or `"dark"`.
pub fn theme(settings_json: Option<&str>) -> &'static str {
    let Some(text) = settings_json else {
        return "system";
    };
    let Ok(v) = remote_json::parse(text) else {
        return "system";
    };
    if !v.is_object() {
        return "system";
    }
    match org_json::opt_string(&v, "theme", "system").as_str() {
        "light" => "light",
        "dark" => "dark",
        _ => "system",
    }
}

/// `AppPrefs.uiScale`: UI size in percent, 100 (system) when outside 60..=200
/// or when the stored settings are not a JSON object.
pub fn ui_scale(settings_json: Option<&str>) -> i32 {
    let Some(text) = settings_json else {
        return 100;
    };
    let Ok(v) = remote_json::parse(text) else {
        return 100;
    };
    if !v.is_object() {
        return 100;
    }
    let value = org_json::opt_int(&v, "dpi", 100);
    if !(60..=200).contains(&value) {
        100
    } else {
        value as i32
    }
}

/// `AppPrefs.setJson` guard: only a JSON object is stored.
pub fn is_valid_settings_json(text: &str) -> bool {
    remote_json::parse(text)
        .map(|v| v.is_object())
        .unwrap_or(false)
}

/// `AppPrefs.isNight`: the user's choice, else the system's.
pub fn is_night(theme_choice: &str, system_is_night: bool) -> bool {
    theme_choice == "dark" || (theme_choice == "system" && system_is_night)
}

/// The day/night override `AppPrefs.wrap` applies to `Configuration.uiMode`:
/// `Some(true)` forces night, `Some(false)` forces day, `None` leaves the
/// system qualifier alone.
pub fn forced_night(theme_choice: &str) -> Option<bool> {
    match theme_choice {
        "dark" => Some(true),
        "light" => Some(false),
        _ => None,
    }
}

/// `AppPrefs.wrap`: whether the base context can be returned unwrapped.
pub fn needs_wrapped_context(theme_choice: &str, scale: i32) -> bool {
    !(theme_choice == "system" && scale == 100)
}

/// Java `Math.round(cfg.densityDpi * scale / 100f)` clamped to at least 60:
/// float arithmetic and floor(x + 0.5).
pub fn scaled_density(base_density_dpi: i32, scale: i32) -> i32 {
    let product = (base_density_dpi as f32) * (scale as f32) / 100.0f32;
    let rounded = (product + 0.5f32).floor() as i32;
    rounded.max(60)
}

// ------------------------------------------------------------------ RunMode

pub const RUN_MODE_ROOT: &str = "root";
pub const RUN_MODE_NONROOT: &str = "nonroot";
pub const RUN_MODE_PREFS: &str = "run_mode";
pub const RUN_MODE_KEY: &str = "mode";

/// `RunMode.isNonRoot`: only the exact string `"nonroot"` counts.
pub fn is_non_root(mode: Option<&str>) -> bool {
    mode == Some(RUN_MODE_NONROOT)
}

// ------------------------------------------------------------------ Terms

pub const TERMS_VERSION: i32 = 1;
pub const TERMS_URL: &str = "https://github.com/vincentng295/Magic_V2Ray/tree/alpha/TERM.md";
pub const TERMS_PREFS: &str = "terms";
pub const TERMS_KEY: &str = "accepted_version";

/// `Terms.accepted`: the stored accepted version is at least [`TERMS_VERSION`].
pub fn terms_accepted(stored_version: i32) -> bool {
    stored_version >= TERMS_VERSION
}

/// JSON probe kept for callers that validate a WebUI settings blob.
pub fn settings_object(text: &str) -> Option<Value> {
    remote_json::parse(text).ok().filter(Value::is_object)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_and_scale_parse_like_app_prefs() {
        assert_eq!(theme(None), "system");
        assert_eq!(theme(Some("not json")), "system");
        assert_eq!(theme(Some("[1]")), "system");
        assert_eq!(theme(Some(r#"{"theme":"dark"}"#)), "dark");
        assert_eq!(theme(Some(r#"{"theme":"light"}"#)), "light");
        assert_eq!(theme(Some(r#"{"theme":"blue"}"#)), "system");
        assert_eq!(theme(Some(r#"{"theme":null}"#)), "system");

        assert_eq!(ui_scale(None), 100);
        assert_eq!(ui_scale(Some(r#"{"dpi":150}"#)), 150);
        assert_eq!(ui_scale(Some(r#"{"dpi":60}"#)), 60);
        assert_eq!(ui_scale(Some(r#"{"dpi":200}"#)), 200);
        assert_eq!(ui_scale(Some(r#"{"dpi":59}"#)), 100);
        assert_eq!(ui_scale(Some(r#"{"dpi":201}"#)), 100);
        assert_eq!(ui_scale(Some(r#"{"dpi":"140"}"#)), 140);
        assert_eq!(ui_scale(Some(r#"{"dpi":"x"}"#)), 100);
        assert_eq!(ui_scale(Some(r#"{"dpi":150.9}"#)), 150);
    }

    #[test]
    fn settings_blob_must_be_a_json_object() {
        assert!(is_valid_settings_json(r#"{"theme":"dark"}"#));
        assert!(!is_valid_settings_json("[]"));
        assert!(!is_valid_settings_json("null"));
        assert!(!is_valid_settings_json(""));
        assert!(!is_valid_settings_json("{"));
    }

    #[test]
    fn night_mode_and_wrap_decisions() {
        assert!(is_night("dark", false));
        assert!(!is_night("light", true));
        assert!(is_night("system", true));
        assert!(!is_night("system", false));
        assert_eq!(forced_night("dark"), Some(true));
        assert_eq!(forced_night("light"), Some(false));
        assert_eq!(forced_night("system"), None);
        assert!(!needs_wrapped_context("system", 100));
        assert!(needs_wrapped_context("system", 120));
        assert!(needs_wrapped_context("dark", 100));
        assert_eq!(scaled_density(420, 100), 420);
        assert_eq!(scaled_density(420, 150), 630);
        assert_eq!(scaled_density(420, 70), 294);
        assert_eq!(scaled_density(80, 60), 60);
        assert_eq!(scaled_density(20, 200), 60);
        // 320 * 0.5 = 160; 401 * 1.5 = 601.5 -> 602 (floor(x + 0.5))
        assert_eq!(scaled_density(401, 150), 602);
    }

    #[test]
    fn run_mode_and_terms() {
        assert!(is_non_root(Some("nonroot")));
        assert!(!is_non_root(Some("root")));
        assert!(!is_non_root(Some("NONROOT")));
        assert!(!is_non_root(None));
        assert!(!terms_accepted(0));
        assert!(terms_accepted(TERMS_VERSION));
        assert!(terms_accepted(TERMS_VERSION + 1));
    }
}
