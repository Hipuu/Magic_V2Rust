//! Oracle fixtures for the ported WebUI modules.
//!
//! `rust/tools/webui-oracle.mjs` evaluates the reference JS files in
//! `app/src/main/assets/webroot/` in Node and writes the golden files under
//! `tests/fixtures/`. These tests replay every fixture against the pure Rust
//! implementations (host build, no WASM needed).

use mv2r_core::context::ConvertContext;
use mv2r_core::util::{js_to_string, js_trim, to_js_json, truthy};
use mv2r_webui::excludeapps::{self, App, ExcludeState, Instance, OtherUser};
use mv2r_webui::exportlogs::{self, Session};
use mv2r_webui::geoassets::{self, GeoPaths, GeoRow};
use mv2r_webui::settingsio;
use mv2r_webui::{
    appsettings, dashboard, external, hoststab, i18n, logtab, main_logic, node_modal, remote_login,
    remote_override, remote_shim, remotewebui, state_flow, theme, updatecheck,
};
use serde_json::{json, Map, Value};

fn fixture(name: &str) -> Value {
    let text = match name {
        "i18n" => include_str!("fixtures/i18n.json"),
        "updatecheck" => include_str!("fixtures/updatecheck.json"),
        "exportlogs" => include_str!("fixtures/exportlogs.json"),
        "settingsio" => include_str!("fixtures/settingsio.json"),
        "theme" => include_str!("fixtures/theme.json"),
        "appsettings" => include_str!("fixtures/appsettings.json"),
        "excludeapps" => include_str!("fixtures/excludeapps.json"),
        "geoassets" => include_str!("fixtures/geoassets.json"),
        "external" => include_str!("fixtures/external.json"),
        "remote_shim" => include_str!("fixtures/remote_shim.json"),
        "remote_override" => include_str!("fixtures/remote_override.json"),
        "remotewebui" => include_str!("fixtures/remotewebui.json"),
        "remote_login" => include_str!("fixtures/remote_login.json"),
        "main_logic" => include_str!("fixtures/main_logic.json"),
        "state_flow" => include_str!("fixtures/state_flow.json"),
        other => panic!("unknown fixture {other}"),
    };
    serde_json::from_str(text).expect("fixture is valid JSON")
}

fn arr(v: &Value) -> &Vec<Value> {
    v.as_array().expect("fixture array")
}

fn s(v: &Value) -> &str {
    v.as_str().expect("fixture string")
}

fn approx(a: f64, b: f64) {
    let tol = 1e-9 * a.abs().max(b.abs()).max(1.0);
    assert!((a - b).abs() <= tol, "{a} != {b}");
}

fn var_value(v: &Value) -> String {
    match v {
        Value::String(x) => x.clone(),
        Value::Number(n) => mv2r_core::util::js_number_to_string(n.as_f64().unwrap()),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        _ => js_to_string(v),
    }
}

// ---------------------------------------------------------------------------
// i18n
// ---------------------------------------------------------------------------

#[test]
fn i18n_translations_match_js() {
    let f = fixture("i18n");
    let cases = arr(&f["translate"]);
    assert!(cases.len() > 60);
    for c in cases {
        let lang = s(&c["lang"]);
        let key = s(&c["key"]);
        let vars: Vec<(String, String)> = arr(&c["vars"])
            .iter()
            .map(|p| (s(&p[0]).to_string(), var_value(&p[1])))
            .collect();
        let got =
            i18n::translate_with(lang, key, &vars).unwrap_or_else(|e| panic!("{lang}/{key}: {e}"));
        assert_eq!(
            got,
            s(&c["expected"]),
            "lang={lang} key={key} vars={vars:?}"
        );
    }
}

#[test]
fn i18n_language_detection_matches_js() {
    let f = fixture("i18n");
    for c in arr(&f["detect"]) {
        let list: Vec<String> = arr(&c["list"]).iter().map(|v| s(v).to_string()).collect();
        assert_eq!(
            i18n::detect_language(&list),
            s(&c["detected"]),
            "list={list:?}"
        );
        assert_eq!(
            i18n::resolve_language(None, &list),
            s(&c["resolved"]),
            "list={list:?} implicit"
        );
        for r in arr(&c["resolvers"]) {
            let explicit = r["explicit"].as_str();
            assert_eq!(
                i18n::resolve_language(explicit, &list),
                s(&r["resolved"]),
                "list={list:?} explicit={explicit:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// updatecheck
// ---------------------------------------------------------------------------

#[test]
fn updatecheck_pure_helpers_match_js() {
    let f = fixture("updatecheck");
    for c in arr(&f["markdown"]) {
        assert_eq!(
            updatecheck::markdown(s(&c["input"])),
            s(&c["expected"]),
            "input={:?}",
            s(&c["input"])
        );
    }
    for c in arr(&f["inline"]) {
        assert_eq!(
            updatecheck::inline(s(&c["input"])),
            s(&c["expected"]),
            "input={:?}",
            s(&c["input"])
        );
    }
    for c in arr(&f["esc"]) {
        assert_eq!(
            updatecheck::esc(s(&c["input"])),
            s(&c["expected"]),
            "input={:?}",
            s(&c["input"])
        );
    }
    for c in arr(&f["safeUrl"]) {
        assert_eq!(
            updatecheck::safe_url(s(&c["input"])),
            s(&c["expected"]),
            "input={:?}",
            s(&c["input"])
        );
    }
    for c in arr(&f["tok"]) {
        assert_eq!(
            updatecheck::tok(&c["input"]),
            s(&c["expected"]),
            "input={}",
            c["input"]
        );
    }
}

// ---------------------------------------------------------------------------
// exportlogs helpers
// ---------------------------------------------------------------------------

fn session_from_fixture(v: &Value) -> Session {
    let settings = v.get("settings").filter(|x| !x.is_null()).cloned();
    let strings = |key: &str| -> Vec<String> {
        v.get(key)
            .and_then(Value::as_array)
            .map(|a| a.iter().map(js_to_string).collect())
            .unwrap_or_default()
    };
    Session {
        state: v.get("state").cloned().unwrap_or_else(|| json!({})),
        meta: v.get("meta").cloned().unwrap_or_else(|| json!({})),
        settings,
        override_exclude: strings("overrideExclude"),
        session_exclude: strings("sessionExclude"),
    }
}

#[test]
fn exportlogs_masking_matches_js() {
    let f = fixture("exportlogs");
    for c in arr(&f["maskText"]) {
        assert_eq!(
            exportlogs::mask_text(s(&c["input"])),
            s(&c["expected"]),
            "input={:?}",
            s(&c["input"])
        );
    }
    for c in arr(&f["maskUri"]) {
        assert_eq!(
            exportlogs::mask_uri(s(&c["input"])),
            s(&c["expected"]),
            "input={:?}",
            s(&c["input"])
        );
    }
    // JS `$` does not match before a trailing newline: decoded key "token\n"
    // stays unmasked.
    assert!(!exportlogs::is_secret_param("token\n"));
    assert!(exportlogs::is_secret_param("ToKeN"));
    assert!(exportlogs::is_secret_param("private-key"));
    assert!(!exportlogs::is_secret_param("pbk"));
}

#[test]
fn exportlogs_count_by_scheme_matches_js() {
    let f = fixture("exportlogs");
    for c in arr(&f["countByScheme"]) {
        let input = &c["input"];
        let got = if input.is_null() {
            exportlogs::count_by_scheme(None)
        } else {
            exportlogs::count_by_scheme(Some(input))
        };
        let exp = &c["expected"];
        assert_eq!(
            got.cats as u64,
            exp["cats"].as_u64().unwrap(),
            "input={input}"
        );
        assert_eq!(
            got.nodes as u64,
            exp["nodes"].as_u64().unwrap(),
            "input={input}"
        );
        let pairs: Vec<(String, String)> = arr(&exp["by"])
            .iter()
            .map(|p| (s(&p[0]).to_string(), js_to_string(&p[1])))
            .collect();
        assert_eq!(got.by_pairs_js_order(), pairs, "input={input}");
    }
}

#[test]
fn exportlogs_session_diff_and_summary_match_js() {
    let f = fixture("exportlogs");
    for c in arr(&f["sessionDiff"]) {
        let got = exportlogs::session_diff(&c["user"], &c["eff"]);
        let expected: Vec<String> = arr(&c["expected"])
            .iter()
            .map(|v| s(v).to_string())
            .collect();
        assert_eq!(got, expected, "user={} eff={}", c["user"], c["eff"]);
    }
    for c in arr(&f["buildSessionText"]) {
        let sess = session_from_fixture(&c["session"]);
        let got = exportlogs::build_session_text(&sess, s(&c["started"]));
        let expected: Vec<String> = arr(&c["expected"])
            .iter()
            .map(|v| s(v).to_string())
            .collect();
        assert_eq!(got, expected, "session={}", c["session"]);
    }
}

#[test]
fn exportlogs_build_config_text_matches_js() {
    let f = fixture("exportlogs");
    let cases = arr(&f["buildConfigText"]);
    assert!(cases.len() >= 20);
    for (idx, c) in cases.iter().enumerate() {
        let profiles = &c["profiles"];
        let groups = c["groups"].as_object().expect("groups object");
        let group_nodes = arr(&c["groupNodes"]);
        let ext_groups = c["extPolicyGroups"]
            .as_object()
            .expect("extPolicyGroups object");
        let find_group = |id: &str| groups.get(id).cloned();
        let nodes_for = |g: &Value| -> Vec<Value> {
            g.get("members")
                .and_then(Value::as_array)
                .map(|members| {
                    members
                        .iter()
                        .filter_map(|m| {
                            let id = m.as_str()?;
                            group_nodes
                                .iter()
                                .find(|n| n.get("id").and_then(Value::as_str) == Some(id))
                                .cloned()
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let ext_parse = |uri: &str| -> Option<Vec<String>> {
            ext_groups
                .get(uri)
                .and_then(Value::as_array)
                .map(|members| members.iter().map(js_to_string).collect())
        };
        let active_config = c["activeConfig"].as_str();
        let resolved =
            exportlogs::resolve_active_node(active_config, profiles, &find_group, &nodes_for);
        let sess = if c["sess"].is_null() {
            None
        } else {
            Some(session_from_fixture(&c["sess"]))
        };
        let got = exportlogs::build_config_text(sess.as_ref(), resolved, Some(&ext_parse));
        assert_eq!(
            got,
            s(&c["expected"]),
            "case {idx} activeConfig={active_config:?}"
        );
    }
}

#[test]
fn exportlogs_build_settings_text_matches_js() {
    let f = fixture("exportlogs");
    let cases = arr(&f["buildSettingsText"]);
    assert!(cases.len() >= 7);
    for (idx, c) in cases.iter().enumerate() {
        let user_adv = &c["advSettings"];
        let sess = if c["sess"].is_null() {
            None
        } else {
            Some(session_from_fixture(&c["sess"]))
        };
        // a = (sess && sess.settings) || userA
        let effective_owned = sess
            .as_ref()
            .and_then(|s| s.settings.as_ref())
            .filter(|v| truthy(Some(v)))
            .cloned();
        let effective_adv = effective_owned.as_ref().unwrap_or(user_adv);
        let strings =
            |key: &str| -> Vec<String> { arr(&c[key]).iter().map(|v| s(v).to_string()).collect() };
        let inputs = exportlogs::SettingsInputs {
            non_root: c["nonRoot"].as_bool().unwrap_or(false),
            user_adv,
            effective_adv,
            theme: &c["theme"],
            module_version: Some(s(&c["moduleVersion"]).to_string()),
            ui_language: s(&c["uiLanguage"]).to_string(),
            profiles: &c["profiles"],
            traffic_tab: strings("trafficTab"),
            network_tab: strings("networkTab"),
            exclude_list: strings("excludeList"),
            engine_status: s(&c["engineStatus"]).to_string(),
            generated_at: s(&c["generatedAt"]).to_string(),
            sess: sess.as_ref(),
            session_started: s(&c["sessionStarted"]).to_string(),
        };
        let got = exportlogs::build_settings_text(&inputs);
        assert_eq!(got, s(&c["expected"]), "case {idx}");
    }
}

// ---------------------------------------------------------------------------
// settingsio
// ---------------------------------------------------------------------------

#[test]
fn settingsio_helpers_match_js() {
    let f = fixture("settingsio");
    for c in arr(&f["classify"]) {
        let key = s(&c["key"]);
        assert_eq!(settingsio::classify(key), s(&c["expected"]), "key={key:?}");
    }
    for c in arr(&f["advSubset"]) {
        let got = settingsio::adv_subset(Some(&c["adv"]), s(&c["scope"]));
        assert_eq!(
            to_js_json(&got),
            s(&c["expectedJson"]),
            "scope={}",
            s(&c["scope"])
        );
    }
    for c in arr(&f["themeSubset"]) {
        let got = settingsio::theme_subset(&c["theme"]);
        assert_eq!(
            to_js_json(&got),
            s(&c["expectedJson"]),
            "theme={}",
            c["theme"]
        );
    }
    for c in arr(&f["mergeAdv"]) {
        let mut settings = c["initial"].clone();
        let count = settingsio::merge_adv(s(&c["scope"]), Some(&c["adv"]), &mut settings);
        assert_eq!(
            count as u64,
            c["expectedCount"].as_u64().unwrap(),
            "scope={} adv={}",
            s(&c["scope"]),
            c["adv"]
        );
        assert_eq!(
            to_js_json(&settings),
            s(&c["expectedSettingsJson"]),
            "scope={} adv={}",
            s(&c["scope"]),
            c["adv"]
        );
    }
    for c in arr(&f["validProfiles"]) {
        let got = settingsio::valid_profiles(Some(&c["input"]));
        if c["valid"].as_bool().unwrap() {
            let got = got.unwrap_or_else(|| panic!("expected valid profiles for {}", c["input"]));
            assert_eq!(
                to_js_json(&got),
                s(&c["expectedJson"]),
                "input={}",
                c["input"]
            );
        } else {
            assert!(
                got.is_none(),
                "expected invalid profiles for {}",
                c["input"]
            );
        }
    }
    for c in arr(&f["parseFile"]) {
        let got = settingsio::parse_file(s(&c["text"]));
        if c["expected"].is_null() {
            assert!(
                got.is_none(),
                "expected parse failure for {:?}",
                s(&c["text"])
            );
        } else {
            let got =
                got.unwrap_or_else(|| panic!("expected parse success for {:?}", s(&c["text"])));
            let exp = &c["expected"];
            let have: Vec<String> = arr(&exp["have"]).iter().map(|v| s(v).to_string()).collect();
            assert_eq!(got.have, have, "text={:?}", s(&c["text"]));
            if exp["hasExported"].as_bool().unwrap() {
                assert_eq!(
                    got.exported,
                    Some(exp["exported"].clone()),
                    "text={:?}",
                    s(&c["text"])
                );
            } else {
                assert_eq!(got.exported, None, "text={:?}", s(&c["text"]));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// theme
// ---------------------------------------------------------------------------

fn scheme_json(scheme: &[(String, String)]) -> String {
    let mut m = Map::new();
    for (k, v) in scheme {
        m.insert(k.clone(), Value::String(v.clone()));
    }
    to_js_json(&Value::Object(m))
}

fn tone_of(p: &theme::Palette, name: &str, t: f64) -> String {
    match name {
        "a1" => p.a1.tone(t),
        "a2" => p.a2.tone(t),
        "a3" => p.a3.tone(t),
        "n1" => p.n1.tone(t),
        "n2" => p.n2.tone(t),
        other => panic!("unknown tone fn {other}"),
    }
}

#[test]
fn theme_palettes_and_schemes_match_js() {
    let f = fixture("theme");
    let mut cache: std::collections::HashMap<String, theme::Palette> =
        std::collections::HashMap::new();
    for c in arr(&f["paletteTones"]) {
        let seed = s(&c["seed"]);
        let p = cache
            .entry(seed.to_string())
            .or_insert_with(|| theme::palette_from_seed(seed));
        let got = tone_of(p, s(&c["fn"]), c["tone"].as_f64().unwrap());
        assert_eq!(
            got,
            s(&c["expected"]),
            "seed={seed} fn={} tone={}",
            s(&c["fn"]),
            c["tone"]
        );
    }
    for c in arr(&f["schemes"]) {
        let seed = s(&c["seed"]);
        let p = theme::palette_from_seed(seed);
        let scheme = theme::build_scheme(&p, c["dark"].as_bool().unwrap());
        let keys: Vec<Value> = scheme
            .iter()
            .map(|(k, _)| Value::String(k.clone()))
            .collect();
        assert_eq!(
            &keys,
            arr(&c["expectedOrder"]),
            "seed={seed} dark={}",
            c["dark"]
        );
        assert_eq!(
            scheme_json(&scheme),
            s(&c["expectedJson"]),
            "seed={seed} dark={}",
            c["dark"]
        );
    }
}

#[test]
fn theme_colour_math_matches_js() {
    let f = fixture("theme");
    for c in arr(&f["lch"]) {
        let got = theme::lch(
            c["l"].as_f64().unwrap(),
            c["c"].as_f64().unwrap(),
            c["h"].as_f64().unwrap(),
        );
        assert_eq!(
            got,
            s(&c["expected"]),
            "lch {}/{}/{}",
            c["l"],
            c["c"],
            c["h"]
        );
    }
    for c in arr(&f["hexToLch"]) {
        let hex = s(&c["hex"]);
        let got = theme::hex_to_lch(hex);
        let exp = &c["expected"];
        for (name, g) in [("L", got.l), ("C", got.c), ("h", got.h)] {
            match exp.get(name).and_then(Value::as_f64) {
                Some(e) if e.is_finite() => approx(g, e),
                _ => assert!(
                    g.is_nan(),
                    "hex={hex} {name}={g} expected NaN (fixture {})",
                    exp[name]
                ),
            }
        }
    }
    for c in arr(&f["rgbToHex"]) {
        let mut rgb = [0.0f64; 3];
        for (i, slot) in rgb.iter_mut().enumerate() {
            *slot = match &arr(&c["rgb"])[i] {
                Value::Number(n) => n.as_f64().unwrap(),
                Value::String(tag) => match tag.as_str() {
                    "NaN" => f64::NAN,
                    "Infinity" => f64::INFINITY,
                    "-Infinity" => f64::NEG_INFINITY,
                    other => panic!("bad rgb tag {other}"),
                },
                other => panic!("bad rgb value {other}"),
            };
        }
        assert_eq!(
            theme::rgb_to_hex(rgb),
            s(&c["expected"]),
            "rgb={}",
            c["rgb"]
        );
    }
    for c in arr(&f["hexToRgb"]) {
        let hex = s(&c["hex"]);
        let got = theme::hex_to_rgb(hex);
        let nan = arr(&c["nan"]);
        let exp = arr(&c["expected"]);
        for i in 0..3 {
            if nan[i].as_bool().unwrap() {
                assert!(
                    got[i].is_nan(),
                    "hex={hex} channel {i} should be NaN, got {}",
                    got[i]
                );
            } else {
                assert_eq!(got[i], exp[i].as_f64().unwrap(), "hex={hex} channel {i}");
            }
        }
    }
}

#[test]
fn theme_system_palettes_match_js() {
    let f = fixture("theme");
    for c in arr(&f["sysPalettes"]) {
        let got = theme::palette_from_system(Some(&c["sys"]));
        if c["valid"].as_bool().unwrap() {
            let p = got.unwrap_or_else(|| panic!("expected valid system palette for {}", c["sys"]));
            for t in arr(&c["tones"]) {
                let g = tone_of(&p, s(&t["fn"]), t["tone"].as_f64().unwrap());
                assert_eq!(
                    g,
                    s(&t["expected"]),
                    "sys={} fn={} tone={}",
                    c["sys"],
                    s(&t["fn"]),
                    t["tone"]
                );
            }
        } else {
            assert!(
                got.is_none(),
                "expected invalid system palette for {}",
                c["sys"]
            );
        }
    }
    for c in arr(&f["sysInvalid"]) {
        assert_eq!(
            theme::palette_from_system(Some(&c["sys"])).is_some(),
            c["valid"].as_bool().unwrap(),
            "sys={}",
            c["sys"]
        );
    }
}

#[test]
fn theme_sanitize_and_resolve_match_js() {
    let f = fixture("theme");
    for c in arr(&f["sanitize"]) {
        let got = if c["undefinedInput"].as_bool().unwrap() {
            theme::sanitize(None)
        } else {
            theme::sanitize(Some(&c["input"]))
        };
        assert_eq!(
            to_js_json(&got),
            s(&c["expectedJson"]),
            "input={}",
            c["input"]
        );
    }
    assert_eq!(
        to_js_json(&theme::sanitize(None)),
        s(&f["defaultGetJson"]),
        "default prefs"
    );
    for (idx, c) in arr(&f["resolve"]).iter().enumerate() {
        let ksu = &c["ksu"];
        let (system_dark, supported, sys_pal) = if ksu.is_null() {
            (c["matchMediaDark"].as_bool().unwrap(), true, None)
        } else {
            // oracle wrapped missing isSystemNight as () => false
            let dark = ksu
                .get("isSystemNight")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let supported = match ksu.get("sdk").and_then(Value::as_f64) {
                Some(sdk) => sdk >= theme::MIN_SDK_SYSTEM_COLOR,
                None => true,
            };
            let pal = ksu
                .get("getSystemPalette")
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
                .and_then(|t| serde_json::from_str::<Value>(t).ok())
                .and_then(|v| theme::palette_from_system(Some(&v)));
            (dark, supported, pal)
        };
        let has_img = c["img"].as_bool().unwrap();
        let resolved = theme::resolve(
            &c["prefs"],
            system_dark,
            supported,
            sys_pal.as_ref(),
            has_img,
        );
        let mut out = Map::new();
        out.insert("dark".to_string(), Value::Bool(resolved.dark));
        out.insert(
            "scheme".to_string(),
            serde_json::from_str(&scheme_json(&resolved.scheme)).unwrap(),
        );
        assert_eq!(
            to_js_json(&Value::Object(out)),
            s(&c["expectedJson"]),
            "resolve case {idx} prefs={} ksu={} matchMediaDark={} img={has_img}",
            c["prefs"],
            ksu,
            c["matchMediaDark"]
        );
    }
}

// ---------------------------------------------------------------------------
// appsettings
// ---------------------------------------------------------------------------

#[test]
fn appsettings_helpers_match_js() {
    let f = fixture("appsettings");
    for c in arr(&f["hsvToHex"]) {
        let h = if c["nanH"].as_bool().unwrap() {
            f64::NAN
        } else {
            c["h"].as_f64().unwrap()
        };
        let sv = if c["nanS"].as_bool().unwrap() {
            f64::NAN
        } else {
            c["s"].as_f64().unwrap()
        };
        let v = if c["nanV"].as_bool().unwrap() {
            f64::NAN
        } else {
            c["v"].as_f64().unwrap()
        };
        assert_eq!(
            appsettings::hsv_to_hex(h, sv, v),
            s(&c["expected"]),
            "hsv=({}, {}, {})",
            c["h"],
            c["s"],
            c["v"]
        );
    }
    for c in arr(&f["hexToHsv"]) {
        let hex = s(&c["hex"]);
        let (h, sv, v) = appsettings::hex_to_hsv(hex);
        for (name, g, flag) in [
            ("h", h, c["nan"]["h"].as_bool().unwrap()),
            ("s", sv, c["nan"]["s"].as_bool().unwrap()),
            ("v", v, c["nan"]["v"].as_bool().unwrap()),
        ] {
            if flag {
                assert!(g.is_nan(), "hex={hex} {name} should be NaN, got {g}");
            } else {
                approx(g, c[name].as_f64().unwrap());
            }
        }
    }
    for c in arr(&f["dominantColor"]) {
        let mut rgba: Vec<u8> = Vec::new();
        for px in arr(&c["pixels"]) {
            for ch in arr(px) {
                rgba.push(ch.as_u64().unwrap() as u8);
            }
        }
        assert_eq!(
            appsettings::dominant_color_from_rgba(&rgba),
            s(&c["expected"]),
            "pixels len {}",
            rgba.len()
        );
    }
}

// ---------------------------------------------------------------------------
// excludeapps
// ---------------------------------------------------------------------------

fn app_from_fixture(v: &Value) -> App {
    App {
        package_name: s(&v["packageName"]).to_string(),
        app_label: s(&v["appLabel"]).to_string(),
        is_system: v["isSystem"].as_bool().unwrap_or(false),
        owner: match v.get("owner") {
            Some(Value::Bool(b)) => Some(*b),
            _ => None,
        },
        users: v
            .get("users")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|u| OtherUser {
                        id: match u.get("id") {
                            Some(Value::String(x)) => x.clone(),
                            Some(Value::Number(n)) => {
                                mv2r_core::util::js_number_to_string(n.as_f64().unwrap_or(0.0))
                            }
                            _ => String::new(),
                        },
                        name: u["name"].as_str().unwrap_or("").to_string(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
    }
}

fn app_to_fixture(a: &App) -> Value {
    json!({
        "packageName": a.package_name,
        "appLabel": a.app_label,
        "isSystem": a.is_system,
        "owner": match a.owner { Some(b) => json!(b), None => Value::Null },
        "users": a.users.iter().map(|u| json!({"id": u.id, "name": u.name})).collect::<Vec<_>>(),
    })
}

fn apps_to_fixture(apps: &[App]) -> Value {
    Value::Array(apps.iter().map(app_to_fixture).collect())
}

fn instances_to_fixture(insts: &[Instance]) -> Value {
    Value::Array(
        insts
            .iter()
            .map(|i| json!({"user": i.user, "name": i.name, "key": i.key}))
            .collect(),
    )
}

fn filter_test_apps() -> Vec<App> {
    vec![
        app_from_fixture(&json!({
            "packageName": "com.user.b", "appLabel": "Beta", "isSystem": false
        })),
        app_from_fixture(&json!({
            "packageName": "com.sys.a", "appLabel": "Alpha System", "isSystem": true
        })),
        app_from_fixture(&json!({
            "packageName": "com.clone", "appLabel": "Clone", "isSystem": false, "owner": false,
            "users": [{"id": "999", "name": "Dual"}]
        })),
        app_from_fixture(&json!({
            "packageName": "com.work.c", "appLabel": "Chat", "isSystem": false,
            "users": [{"id": "10", "name": "Work"}]
        })),
    ]
}

#[test]
fn excludeapps_helpers_match_js() {
    let f = fixture("excludeapps");
    for c in arr(&f["parse"]) {
        let expected: Vec<String> = arr(&c["expected"])
            .iter()
            .map(|v| s(v).to_string())
            .collect();
        assert_eq!(
            excludeapps::parse_exclude_list(s(&c["text"])),
            expected,
            "text={:?}",
            s(&c["text"])
        );
    }
    for c in arr(&f["suffix"]) {
        let inst = Instance {
            user: s(&c["inst"]["user"]).to_string(),
            name: s(&c["inst"]["name"]).to_string(),
            key: s(&c["inst"]["key"]).to_string(),
        };
        assert_eq!(excludeapps::inst_suffix(&inst), s(&c["expected"]));
        assert_eq!(excludeapps::ex_key("com.a", &inst.user), s(&c["key"]));
    }
    for c in arr(&f["instances"]) {
        let app = app_from_fixture(&c["app"]);
        assert_eq!(
            instances_to_fixture(&excludeapps::instances(&app)),
            c["expectedAll"],
            "app={}",
            app.package_name
        );
        assert_eq!(
            instances_to_fixture(&excludeapps::visible_instances(&app, "10")),
            c["expectedWork"]
        );
        assert_eq!(
            instances_to_fixture(&excludeapps::visible_instances(&app, "999")),
            c["expectedWorkers"]
        );
    }
    for c in arr(&f["collect"]) {
        let mut st = ExcludeState::new();
        st.apps = arr(&c["apps"]).iter().map(app_from_fixture).collect();
        st.user_filter = s(&c["filter"]).to_string();
        st.collect_exclude_users();
        let users: Vec<Value> = st
            .users
            .iter()
            .map(|u| json!({"id": u.id, "name": u.name}))
            .collect();
        assert_eq!(
            Value::Array(users),
            c["expectedUsers"],
            "filter={}",
            s(&c["filter"])
        );
        assert_eq!(st.user_filter, s(&c["expectedFilter"]));
    }
    for c in arr(&f["filters"]) {
        let inp = &c["input"];
        let mut st = ExcludeState::new();
        st.apps = filter_test_apps();
        st.set_replace(
            arr(&inp["set"])
                .iter()
                .map(|v| s(v).to_string())
                .collect::<Vec<_>>(),
        );
        st.filter = s(&inp["filter"]).to_string();
        st.user_filter = s(&inp["userFilter"]).to_string();
        st.query = s(&inp["query"]).to_string();
        st.render_list();
        let rows: Vec<Value> = st
            .filtered
            .iter()
            .map(|r| {
                json!({
                    "pkg": st.apps[r.app_index].package_name,
                    "key": r.inst.key,
                })
            })
            .collect();
        assert_eq!(
            Value::Array(rows),
            c["expected"]["rows"],
            "filter={} user={} query={}",
            st.filter,
            st.user_filter,
            st.query
        );
        let count = st.count();
        let text = i18n::tr_for("en", "exclude_count", &[("count", &count.to_string())]);
        assert_eq!(text, s(&c["expected"]["countText"]));
    }
    // pagination
    {
        let fpage = &f["pagination"];
        let n = fpage["apps"].as_u64().unwrap() as usize;
        let mut st = ExcludeState::new();
        st.apps = (0..n)
            .map(|i| App {
                package_name: format!("com.p{i}"),
                app_label: format!("App {i:02}"),
                is_system: false,
                owner: None,
                users: Vec::new(),
            })
            .collect();
        st.filter = "user".into();
        st.user_filter = "all".into();
        st.render_list();
        let mut got: Vec<Value> = Vec::new();
        let mut children = 0usize;
        for _ in 0..4 {
            let page = st.next_page();
            children += page.len();
            got.push(json!(children));
            got.push(json!(st.end_reached));
            got.push(json!(st.loaded_count));
        }
        assert_eq!(Value::Array(got), fpage["pages"]);
    }
    // with other users (UsersMain JSON / pm fallback / direct pm merge)
    for c in arr(&f["withOther"]) {
        let mut apps: Vec<App> = arr(&c["apps"]).iter().map(app_from_fixture).collect();
        let kind = s(&c["kind"]);
        if kind == "pm-direct" {
            excludeapps::merge_other_users_pm(s(&c["pmOut"]), &mut apps);
        } else if excludeapps::merge_other_users_java(s(&c["usersJavaOut"]), &mut apps).is_some() {
            // UsersMain JSON path
        } else {
            excludeapps::merge_other_users_pm(s(&c["pmOut"]), &mut apps);
        }
        assert_eq!(apps_to_fixture(&apps), c["expected"], "kind={kind}");
    }
    for c in arr(&f["pmFallback"]) {
        let apps = excludeapps::parse_pm_fallback(s(&c["out"]));
        assert_eq!(
            apps_to_fixture(&apps),
            c["expected"],
            "out={:?}",
            s(&c["out"])
        );
    }
}

// ---------------------------------------------------------------------------
// geoassets
// ---------------------------------------------------------------------------

fn geopaths() -> GeoPaths {
    GeoPaths::new("/data/adb/modules/magic_v2ray", "/data/adb/magic_v2ray")
}

#[test]
fn geoassets_helpers_match_js() {
    let f = fixture("geoassets");
    assert_eq!(s(&f["paths"]["moddir"]), "/data/adb/modules/magic_v2ray");
    assert_eq!(
        s(&f["paths"]["geoDir"]),
        "/data/adb/magic_v2ray/location_assets"
    );
    for c in arr(&f["fmtSize"]) {
        let inp = s(&c["input"]);
        assert_eq!(
            geoassets::fmt_size_str(inp),
            s(&c["expected"]),
            "fmtSize({inp})"
        );
    }
    for c in arr(&f["fmtDate"]) {
        let inp = s(&c["input"]);
        assert_eq!(
            geoassets::fmt_date_utc(inp),
            s(&c["expected"]),
            "fmtDate({inp})"
        );
    }
    let paths = geopaths();
    for c in arr(&f["reseed"]) {
        assert_eq!(
            geoassets::reseed_script(s(&c["name"]), &paths),
            s(&c["expected"]),
            "reseed {}",
            s(&c["name"])
        );
    }
    let rows = geoassets::parse_list_rows(s(&f["listOut"]));
    let rows_json: Vec<Value> = rows
        .iter()
        .map(|r| json!({"name": r.name, "size": r.size, "mtime": r.mtime, "bundled": r.bundled}))
        .collect();
    assert_eq!(Value::Array(rows_json), f["listRows"]);
    assert_eq!(geoassets::list_cmd(&paths), s(&f["listCmd"]));
    // rendered rows: subtitle + buttons
    let rendered: Vec<Value> = rows
        .iter()
        .map(|r| {
            let buttons: Vec<String> = if r.bundled {
                vec![]
            } else {
                vec![
                    i18n::lookup("en", "geo_btn_rename"),
                    i18n::lookup("en", "geo_btn_delete"),
                ]
            };
            json!({
                "name": r.name,
                "subtitle": geoassets::row_subtitle(r, "en", 0),
                "buttons": buttons,
            })
        })
        .collect();
    assert_eq!(Value::Array(rendered), f["rendered"]);
    assert_eq!(
        s(&f["emptyRender"]["texts"][0]),
        i18n::lookup("en", "geo_empty")
    );

    // flows: replay the pure decision logic against the commands/toasts the
    // reference workflow produced
    let status_cmd = "/data/adb/modules/magic_v2ray/bin/xhuskydg_helper proxy_control status";
    for flow in arr(&f["flows"]) {
        let kind = s(&flow["kind"]);
        let input = &flow["input"];
        let expected = &flow["expected"];
        let mut toasts: Vec<Value> = Vec::new();
        let mut cmds: Vec<String> = Vec::new();
        let mut push_toast = |key: &str, params: &[(&str, &str)], kind: &str| {
            toasts.push(json!({"m": i18n::tr_for("en", key, params), "k": kind}));
        };
        match kind {
            "rename" => {
                let old = s(&input["oldName"]);
                let new = s(&input["newName"]);
                let out = s(&input["out"]);
                let mut ret = false;
                match geoassets::normalize_rename_name(old, new) {
                    geoassets::RenameName::Invalid => push_toast("geo_err_name", &[], "error"),
                    geoassets::RenameName::Same => ret = true,
                    geoassets::RenameName::Renamed(target) => {
                        let cmd = geoassets::rename_cmd(old, &target, &paths);
                        cmds.push(cmd);
                        match geoassets::classify_rename_out(out) {
                            geoassets::RenameOutcome::Exists => {
                                push_toast("geo_err_exists", &[("name", &target)], "error")
                            }
                            geoassets::RenameOutcome::Fail => {
                                push_toast("geo_toast_failed", &[("err", "rename")], "error")
                            }
                            geoassets::RenameOutcome::Ok => {
                                push_toast("geo_toast_renamed", &[("name", &target)], "success");
                                cmds.push(status_cmd.to_string());
                                ret = true;
                            }
                        }
                    }
                }
                assert_eq!(
                    expected["ret"].as_bool().unwrap_or(false),
                    ret,
                    "rename {old}->{new}"
                );
                assert_eq!(
                    Value::Array(toasts),
                    expected["toasts"],
                    "rename {old}->{new} toasts"
                );
                let cmds_json: Vec<Value> = cmds.iter().map(|c| json!(c)).collect();
                assert_eq!(
                    Value::Array(cmds_json),
                    expected["cmds"],
                    "rename {old}->{new} cmds"
                );
            }
            "remove" => {
                let name = s(&input["name"]);
                let confirm = input["confirm"].as_bool().unwrap_or(false);
                if geoassets::valid_name(name) && confirm {
                    cmds.push(geoassets::remove_cmd(name, &paths));
                    cmds.push(status_cmd.to_string());
                    push_toast("geo_toast_deleted", &[("name", name)], "success");
                }
                assert_eq!(Value::Array(toasts), expected["toasts"], "remove {name}");
                let cmds_json: Vec<Value> = cmds.iter().map(|c| json!(c)).collect();
                assert_eq!(
                    Value::Array(cmds_json),
                    expected["cmds"],
                    "remove {name} cmds"
                );
            }
            "download" => {
                let url = s(&input["url"]);
                let dl = &input["dl"];
                let out = s(&input["out"]);
                let mut dl_opts: Value = Value::Null;
                if !geoassets::valid_download_url(url) {
                    push_toast("geo_err_url", &[], "error");
                } else {
                    let target = geoassets::download_target(url);
                    if !geoassets::valid_name(&target) {
                        push_toast("geo_err_name", &[], "error");
                    } else {
                        push_toast("geo_downloading", &[], "success");
                        dl_opts = json!({
                            "url": url, "schemes": "http,https", "maxRedirects": 5,
                            "connectTimeoutMs": 15000, "timeoutMs": 600000,
                        });
                        let ok = truthy(dl.get("ok"));
                        let path = dl.get("path").and_then(Value::as_str).unwrap_or("");
                        let shell_out: &str = if !ok || path.is_empty() {
                            "FAIL_DL"
                        } else {
                            cmds.push(geoassets::download_move_cmd(&target, path, &paths));
                            out
                        };
                        let outcome = geoassets::classify_download_out(shell_out);
                        if outcome == geoassets::DownloadOutcome::Ok {
                            push_toast("geo_toast_downloaded", &[("name", &target)], "success");
                            cmds.push(status_cmd.to_string());
                        } else {
                            let why = i18n::lookup("en", geoassets::download_error_key(&outcome));
                            push_toast("geo_toast_failed", &[("err", &why)], "error");
                        }
                    }
                }
                assert_eq!(Value::Array(toasts), expected["toasts"], "download {url}");
                let cmds_json: Vec<Value> = cmds.iter().map(|c| json!(c)).collect();
                assert_eq!(
                    Value::Array(cmds_json),
                    expected["cmds"],
                    "download {url} cmds"
                );
                assert_eq!(dl_opts, expected["dlOpts"], "download {url} dlOpts");
            }
            other => panic!("unknown geo flow {other}"),
        }
    }
    let _ = GeoRow {
        name: "x".into(),
        size: "0".into(),
        mtime: "".into(),
        bundled: false,
    };
}

// ---------------------------------------------------------------------------
// external
// ---------------------------------------------------------------------------

fn pick_resolve_node(n: Option<&Value>) -> Value {
    match n {
        Some(n) if n.is_object() => json!({
            "protocol": n.get("protocol").cloned().unwrap_or(Value::Null),
            "address": n.get("address").cloned().unwrap_or(Value::Null),
            "port": n.get("port").cloned().unwrap_or(Value::Null),
            "rawUri": n.get("rawUri").cloned().unwrap_or(Value::Null),
        }),
        _ => Value::Null,
    }
}

fn project_resolve(r: &Value) -> Value {
    json!({
        "ok": r.get("ok").cloned().unwrap_or(Value::Null),
        "error": r.get("error").cloned().unwrap_or(Value::Null),
        "rawUri": r.get("rawUri").cloned().unwrap_or(Value::Null),
        "text": r.get("text").cloned().unwrap_or(Value::Null),
        "node": pick_resolve_node(r.get("node")),
        "entry": pick_resolve_node(r.get("entry")),
        "group": r.get("group").cloned().unwrap_or(Value::Null),
        "logUri": r.get("logUri").cloned().unwrap_or(Value::Null),
    })
}

fn base_raw_uri(active_config: &Value, profiles: &Value) -> String {
    if let Some(active) = active_config.as_str() {
        if !active.is_empty() {
            if let Some(i) = active.find(':') {
                let cat = &active[..i];
                let id = &active[i + 1..];
                if let Some(nodes) = profiles
                    .get(cat)
                    .and_then(|c| c.get("nodes"))
                    .and_then(Value::as_array)
                {
                    if let Some(n) = nodes
                        .iter()
                        .find(|n| n.get("id").and_then(Value::as_str) == Some(id))
                    {
                        if let Some(raw) = n.get("rawUri").filter(|v| truthy(Some(v))) {
                            return js_to_string(raw);
                        }
                    }
                }
            }
        }
    }
    external::DIRECT_NODE_URI.to_string()
}

fn sim_log(logs: &mut Vec<Value>, kind: &str, detail: &str) {
    logs.push(json!({"kind": kind, "detail": detail}));
}

fn sim_msg(
    req: &Value,
    logs: &mut Vec<Value>,
    toasts: &mut Vec<Value>,
    ksu_calls: &mut Vec<Value>,
    text: &str,
    kind: &str,
) {
    if kind == "error" {
        // The oracle harness replaces `_extLog` with an unconditional recorder,
        // so every `_extMsg(..., 'error')` call shows up as connect_failed.
        sim_log(logs, "connect_failed", text);
    }
    if req.get("approved") == Some(&Value::Bool(true)) {
        ksu_calls.push(json!({"fn": "toast", "args": [text]}));
    } else {
        toasts.push(json!({"m": text, "k": kind}));
    }
}

#[allow(clippy::too_many_arguments)]
fn sim_result(
    confirm: Value,
    start: Value,
    logs: &[Value],
    toasts: &[Value],
    ksu_calls: &[Value],
    resolved_raw_uri: Value,
    adv_during: Value,
    hosts_during: Value,
    adv: &Value,
    hosts_text: &str,
) -> Value {
    json!({
        "confirm": confirm,
        "start": start,
        "logs": logs,
        "toasts": toasts,
        "ksuCalls": ksu_calls,
        "resolvedRawUri": resolved_raw_uri,
        "advDuringBuild": adv_during,
        "hostsDuringBuild": hosts_during,
        "advAfter": to_js_json(adv),
        "hostsAfter": hosts_text,
        "extGroup": Value::Null,
    })
}

fn sim_handle_connect(input: &Value) -> Value {
    let lang = "en";
    let req = &input["req"];
    let adv = input
        .get("adv")
        .cloned()
        .unwrap_or_else(|| json!({"mux": true, "bypassVpnService": false}));
    let profiles = input.get("profiles").cloned().unwrap_or_else(|| json!({}));
    let active_config = input.get("activeConfig").cloned().unwrap_or(Value::Null);
    let hosts_text = input
        .get("hostsFileText")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let local_addrs = input
        .get("localAddrs")
        .cloned()
        .unwrap_or_else(|| json!([]));
    let node_access: Vec<String> = input
        .get("nodeAccess")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(|v| s(v).to_string()).collect())
        .unwrap_or_default();

    let mut ksu_calls: Vec<Value> = Vec::new();
    let mut logs: Vec<Value> = Vec::new();
    let mut toasts: Vec<Value> = Vec::new();
    let mut resolved_raw_uri = Value::Null;
    let mut adv_during = Value::Null;
    let mut hosts_during = Value::Null;

    let silent = req.get("approved") == Some(&Value::Bool(true));
    let caller_truthy = req.get("caller").is_some_and(|v| truthy(Some(v)));
    let browser_truthy = req.get("browser").is_some_and(|v| truthy(Some(v)));
    let native = caller_truthy && !browser_truthy;

    if truthy(adv.get("proMode")) {
        let text = i18n::lookup(lang, "ext_err_promode");
        sim_msg(req, &mut logs, &mut toasts, &mut ksu_calls, &text, "error");
        return sim_result(
            Value::Null,
            Value::Null,
            &logs,
            &toasts,
            &ksu_calls,
            resolved_raw_uri,
            adv_during,
            hosts_during,
            &adv,
            &hosts_text,
        );
    }
    let ov = match req.get("overrides") {
        Some(v) if v.is_object() => v.clone(),
        _ => json!({}),
    };
    let uri_s = match req.get("uri") {
        Some(v) if truthy(Some(v)) => js_to_string(v),
        _ => String::new(),
    };
    let has_uri = !mv2r_core::util::js_trim(&uri_s).is_empty();
    let resolved: Option<Value> = if has_uri {
        let may = native
            && req
                .get("caller")
                .map(|c| node_access.contains(&js_to_string(c)))
                .unwrap_or(false);
        let r = external::ext_resolve_uri(req, &profiles, Some(&local_addrs), may, lang);
        if r.get("ok") != Some(&Value::Bool(true)) {
            let text = r.get("error").map(js_to_string).unwrap_or_default();
            sim_msg(req, &mut logs, &mut toasts, &mut ksu_calls, &text, "error");
            return sim_result(
                Value::Null,
                Value::Null,
                &logs,
                &toasts,
                &ksu_calls,
                resolved_raw_uri,
                adv_during,
                hosts_during,
                &adv,
                &hosts_text,
            );
        }
        Some(r)
    } else {
        None
    };
    let node = resolved
        .as_ref()
        .and_then(|r| r.get("node"))
        .filter(|v| v.is_object())
        .cloned();
    let entry = resolved
        .as_ref()
        .and_then(|r| r.get("entry"))
        .filter(|v| v.is_object())
        .cloned();
    let raw_uri = resolved
        .as_ref()
        .and_then(|r| r.get("rawUri"))
        .filter(|v| truthy(Some(v)))
        .map(js_to_string)
        .unwrap_or_else(|| base_raw_uri(&active_config, &profiles));

    let sections = external::ext_ov_sections(&ov);
    resolved_raw_uri = json!(raw_uri);
    if sections.is_empty() {
        adv_during = json!(to_js_json(&adv));
        hosts_during = json!(hosts_text);
    } else {
        let merged = external::ext_merge_settings(&adv, &ov);
        let hosts_opt = external::ext_merge_hosts_text(&ov, Some(&hosts_text));
        adv_during = json!(to_js_json(&merged));
        hosts_during = json!(hosts_opt.clone().unwrap_or_else(|| hosts_text.clone()));
    }
    let build_result = input
        .get("build")
        .cloned()
        .unwrap_or_else(|| json!({"ok": true, "config": "{\"c\":1}"}));
    if !truthy(build_result.get("ok")) {
        let reason = js_to_string(build_result.get("error").unwrap_or(&Value::Null));
        let text = i18n::tr_for(lang, "toast_config_invalid", &[("reason", &reason)]);
        sim_msg(req, &mut logs, &mut toasts, &mut ksu_calls, &text, "error");
        return sim_result(
            Value::Null,
            Value::Null,
            &logs,
            &toasts,
            &ksu_calls,
            resolved_raw_uri,
            adv_during,
            hosts_during,
            &adv,
            &hosts_text,
        );
    }
    let built_text = js_to_string(build_result.get("config").unwrap_or(&Value::Null));
    let name = external::ext_display_name(req, node.as_ref(), lang);
    let excludes = external::ext_excludes(req, entry.as_ref(), Some(&local_addrs));
    let warnings = external::ext_warnings(
        req,
        resolved.as_ref(),
        &raw_uri,
        has_uri,
        &name,
        entry.as_ref(),
        &excludes,
        &ov,
        Some(&local_addrs),
        lang,
    );
    let auto = external::ext_is_auto(silent, req, warnings.len(), &excludes);
    let ov_names = sections.join(", ");
    let base_log = resolved
        .as_ref()
        .and_then(|r| r.get("text"))
        .filter(|v| truthy(Some(v)))
        .map(js_to_string)
        .unwrap_or_else(|| name.clone());
    let log_what = if ov_names.is_empty() {
        base_log
    } else {
        format!("{base_log} · {ov_names}")
    };
    let mut confirm = Value::Null;
    let mut trust = false;
    if !auto {
        let node_proj = match &node {
            Some(n) => json!({
                "protocol": n.get("protocol").cloned().unwrap_or(Value::Null),
                "address": n.get("address").cloned().unwrap_or(Value::Null),
                "port": n.get("port").cloned().unwrap_or(Value::Null),
            }),
            None => Value::Null,
        };
        let node_text = resolved
            .as_ref()
            .and_then(|r| r.get("text"))
            .map(js_to_string)
            .unwrap_or_default();
        confirm = json!({
            "name": name,
            "excludes": excludes,
            "warnings": warnings,
            "nodeText": node_text,
            "node": node_proj,
        });
        let confirm_result = input
            .get("confirmResult")
            .cloned()
            .unwrap_or_else(|| json!({"ok": false, "trust": false}));
        if !truthy(confirm_result.get("ok")) {
            sim_log(&mut logs, "connect_denied", &log_what);
            return sim_result(
                confirm,
                Value::Null,
                &logs,
                &toasts,
                &ksu_calls,
                resolved_raw_uri,
                adv_during,
                hosts_during,
                &adv,
                &hosts_text,
            );
        }
        trust = truthy(confirm_result.get("trust"));
        sim_log(
            &mut logs,
            if trust {
                "connect_always"
            } else {
                "connect_once"
            },
            &log_what,
        );
    } else if !silent {
        sim_log(&mut logs, "connect_auto", &log_what);
    }
    let log_uri = resolved
        .as_ref()
        .and_then(|r| r.get("logUri"))
        .filter(|v| truthy(Some(v)))
        .map(js_to_string)
        .unwrap_or_else(|| raw_uri.clone());
    let start = json!({
        "name": name,
        "excludes": excludes,
        "configText": built_text,
        "nodeInfo": {"rawUri": log_uri, "nodeFromApp": has_uri},
    });
    let start_result = input
        .get("startResult")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !start_result {
        return sim_result(
            confirm,
            start,
            &logs,
            &toasts,
            &ksu_calls,
            resolved_raw_uri,
            adv_during,
            hosts_during,
            &adv,
            &hosts_text,
        );
    }
    if trust && truthy(req.get("trustable")) && caller_truthy {
        ksu_calls.push(json!({
            "fn": "trustAdd",
            "args": [js_to_string(req.get("caller").unwrap_or(&Value::Null))],
        }));
    }
    sim_log(&mut logs, "connected", &name);
    let text = i18n::tr_for(lang, "ext_connected", &[("name", &name)]);
    sim_msg(
        req,
        &mut logs,
        &mut toasts,
        &mut ksu_calls,
        &text,
        "success",
    );
    let should_back = if silent {
        req.get("cold") == Some(&Value::Bool(true))
    } else {
        caller_truthy && !browser_truthy
    };
    if should_back {
        ksu_calls.push(json!({"fn": "moveToBack"}));
    }
    if let Some(stage) = req.get("stageId").filter(|v| truthy(Some(v))) {
        ksu_calls.push(json!({
            "fn": "extDiscardStage",
            "args": [js_to_string(stage)],
        }));
    }
    sim_result(
        confirm,
        start,
        &logs,
        &toasts,
        &ksu_calls,
        resolved_raw_uri,
        adv_during,
        hosts_during,
        &adv,
        &hosts_text,
    )
}

#[test]
fn external_helpers_match_js() {
    let f = fixture("external");
    for c in arr(&f["remarkCases"]) {
        let uri = s(&c["uri"]);
        let node =
            mv2r_core::profiles::parse_proxy_uri(uri).unwrap_or_else(|| panic!("parse {uri}"));
        assert_eq!(
            external::ext_remark(&node),
            s(&c["expectedRemark"]),
            "remark {uri}"
        );
        assert_eq!(
            external::ext_display_name(&json!({}), Some(&node), "en"),
            s(&c["expectedDisplay"]),
            "display {uri}"
        );
    }
    for c in arr(&f["displayCases"]) {
        let node = c.get("node").filter(|v| v.is_object()).cloned();
        assert_eq!(
            external::ext_display_name(&c["req"], node.as_ref(), s(&c["lang"])),
            s(&c["expected"]),
            "display case {:?}",
            c["req"]
        );
    }
    for c in arr(&f["localCases"]) {
        assert_eq!(
            external::ext_is_local_target(s(&c["address"]), Some(&c["localAddresses"])),
            c["expected"].as_bool().unwrap(),
            "local {}",
            s(&c["address"])
        );
    }
    for c in arr(&f["excludeCases"]) {
        let entry = c.get("entry").filter(|v| v.is_object());
        let expected: Vec<String> = arr(&c["expected"])
            .iter()
            .map(|v| s(v).to_string())
            .collect();
        assert_eq!(
            external::ext_excludes(&c["req"], entry, Some(&c["localAddresses"])),
            expected
        );
    }
    for c in arr(&f["policyGroupParse"]) {
        let got = match external::parse_policy_group(s(&c["uri"])) {
            Some(g) => json!({"type": g.kind, "members": g.members}),
            None => Value::Null,
        };
        assert_eq!(got, c["expected"], "parse {}", s(&c["uri"]));
    }
    for c in arr(&f["policyGroupBuild"]) {
        let uris: Vec<String> = arr(&c["uris"]).iter().map(|v| s(v).to_string()).collect();
        assert_eq!(
            external::build_policy_group_uri(s(&c["type"]), &uris),
            s(&c["expected"])
        );
    }
    for c in arr(&f["resolveCases"]) {
        let input = &c["input"];
        let req = &input["req"];
        let node_access: Vec<String> = input
            .get("nodeAccess")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(|v| s(v).to_string()).collect())
            .unwrap_or_default();
        let caller = req.get("caller").and_then(Value::as_str).unwrap_or("");
        let native = !caller.is_empty() && !truthy(req.get("browser"));
        let may = native && node_access.iter().any(|x| x == caller);
        let r = external::ext_resolve_uri(req, &c["profiles"], Some(&json!([])), may, "en");
        assert_eq!(project_resolve(&r), c["expected"], "resolve {:?}", req);
    }
    for c in arr(&f["settingsCases"]) {
        assert_eq!(
            external::ext_settings_text(&c["merged"]),
            s(&c["expected"]),
            "settingsText {:?}",
            c["merged"]
        );
    }
    {
        let big_rules: Vec<Value> = (0..40000)
            .map(|i| json!({"remarks": format!("rule-{i}-padding-padding-padding")}))
            .collect();
        let big = json!({"a": 1, "routingRules": big_rules, "extOutbounds": {"k": "v"}});
        assert_eq!(
            external::ext_settings_text(&big),
            s(&f["settingsBigExpected"])
        );
    }
    {
        let logged = external::ext_ov_for_log(&f["ovSmallInput"]);
        assert_eq!(to_js_json(&logged), s(&f["ovSmallExpectedJson"]));
        let big_ov = json!({
            "routing": {"rules": (0..3000).map(|i| json!({"remarks": format!("rule-{i}-padding-padding-padding-padding")})).collect::<Vec<_>>()},
            "hosts": {"entries": {"a.com": ["1.1.1.1"], "b.com": ["2.2.2.2"]}},
            "assets": [{"name": "geoip.dat"}],
        });
        let logged_big = external::ext_ov_for_log(&big_ov);
        assert_eq!(to_js_json(&logged_big), s(&f["bigOvExpectedJson"]));
    }
    for c in arr(&f["mergeSettings"]) {
        let merged = external::ext_merge_settings(&c["adv"], &c["ov"]);
        assert_eq!(
            to_js_json(&merged),
            s(&c["expectedJson"]),
            "mergeSettings {:?}",
            c["ov"]
        );
    }
    for c in arr(&f["mergeHostsCases"]) {
        let hs = c["hostsFileText"].as_str();
        let got = external::ext_merge_hosts_text(&c["ov"], hs);
        match c["expected"].as_str() {
            Some(e) => assert_eq!(got.as_deref(), Some(e), "hosts {:?}", c["ov"]),
            None => assert!(got.is_none(), "hosts expected null for {:?}", c["ov"]),
        }
    }
    for c in arr(&f["bypassCases"]) {
        let got =
            external::ext_bypass_content(&c["ov"], s(&c["existing"]), c["vpn"].as_bool().unwrap());
        match c["expected"].as_str() {
            Some(e) => assert_eq!(got.as_deref(), Some(e), "bypass {:?}", c["ov"]),
            None => assert!(got.is_none(), "bypass expected null for {:?}", c["ov"]),
        }
        let cmds = arr(&c["cmds"]);
        let should_read = c["ov"].get("network").is_some_and(|n| {
            n.get("bypassIfaces").is_none() && n.get("bypassVpnService").is_some()
        });
        assert_eq!(
            cmds.len(),
            usize::from(should_read),
            "bypass cmds {:?}",
            c["ov"]
        );
        if should_read {
            assert!(s(&cmds[0])
                .starts_with("if [ -f '/data/adb/magic_v2ray/bypassIface.txt' ]; then cat "));
        }
    }
    for c in arr(&f["excludeListCases"]) {
        let got = external::ext_exclude_list_content(&c["ov"], s(&c["existing"]));
        assert_eq!(
            got.as_deref(),
            c["expected"].as_str(),
            "exclude list {:?}",
            c["ov"]
        );
        let cmds = arr(&c["cmds"]);
        let is_add = c["ov"]
            .get("exclude")
            .and_then(|e| e.get("mode"))
            .and_then(Value::as_str)
            == Some("add");
        assert_eq!(cmds.len(), usize::from(is_add));
    }
    for c in arr(&f["flowCases"]) {
        let got = sim_handle_connect(&c["input"]);
        let expected = &c["expected"];
        let name = s(&c["input"]["name"]);
        for key in [
            "confirm",
            "start",
            "logs",
            "toasts",
            "ksuCalls",
            "resolvedRawUri",
            "advDuringBuild",
            "hostsDuringBuild",
            "advAfter",
            "hostsAfter",
            "extGroup",
        ] {
            assert_eq!(
                got.get(key),
                expected.get(key),
                "flow {name} field {key}: got {:?}",
                got.get(key)
            );
        }
    }
}

// ---------------------------------------------------------------------------
// remote-shim
// ---------------------------------------------------------------------------

fn find_response<'a>(
    responses: &'a Value,
    method: &str,
    path: &str,
    nth: usize,
) -> Option<&'a Value> {
    let list = responses.as_array()?;
    list.iter()
        .filter(|r| {
            r.get("method").and_then(Value::as_str) == Some(method)
                && r.get("path").and_then(Value::as_str) == Some(path)
        })
        .nth(nth)
}

fn xhr_response_from_spec(spec: &Value) -> Option<Value> {
    if let Some(fail) = spec.get("fail").and_then(Value::as_str) {
        let why = match fail {
            "timeout" => "timeout",
            "abort" => "aborted",
            _ => "network error",
        };
        return Some(json!({"ok": false, "error": why, "_status": 0}));
    }
    let status = spec.get("status").and_then(Value::as_u64).unwrap_or(200);
    if status == 401 {
        return None;
    }
    if let Some(raw) = spec.get("raw").and_then(Value::as_str) {
        return Some(match serde_json::from_str::<Value>(raw) {
            Ok(Value::Object(mut m)) => {
                m.insert("_status".to_string(), json!(status));
                Value::Object(m)
            }
            Ok(_) => json!({"_status": status}),
            Err(_) => json!({"ok": false, "error": "bad response", "_status": status}),
        });
    }
    let mut m = spec
        .get("body")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    m.insert("_status".to_string(), json!(status));
    Some(Value::Object(m))
}

#[test]
fn remote_shim_matches_js() {
    let f = fixture("remote_shim");
    for c in arr(&f["timeout"]) {
        assert_eq!(
            remote_shim::timeout_for(s(&c["path"])),
            c["expected"].as_u64().unwrap() as u32
        );
    }
    for c in arr(&f["unq"]) {
        assert_eq!(
            remote_shim::unq(s(&c["input"])),
            s(&c["expected"]),
            "unq {:?}",
            s(&c["input"])
        );
    }
    let data = "/data/user/0/app/files";
    let moddir = "/mod";
    for c in arr(&f["fileKey"]) {
        let got = remote_shim::file_key(s(&c["path"]), data);
        assert_eq!(got, c["expected"].as_str(), "fileKey {}", s(&c["path"]));
    }
    for c in arr(&f["execCases"]) {
        let name = s(&c["name"]);
        let cmd = s(&c["cmd"]);
        let expected = &c["expected"];
        let expected_requests = arr(&expected["requests"]);
        let mut rust_requests: Vec<Value> = Vec::new();
        let mut callback = Value::Null;
        match remote_shim::route_command(cmd, data, moddir, "7.1.6") {
            remote_shim::ShimCommand::Finish(fin) => {
                callback = json!({"code": fin.code, "out": fin.out, "err": fin.err});
            }
            remote_shim::ShimCommand::Http(plan) => {
                rust_requests.push(json!({
                    "method": plan.method,
                    "path": plan.path,
                    "body": plan.body.clone().unwrap_or(Value::Null),
                }));
                if plan.kind == remote_shim::RespKind::TakePending {
                    let spec = find_response(&c["responses"], "GET", &plan.path, 0)
                        .unwrap_or(&Value::Null);
                    let resp = xhr_response_from_spec(spec);
                    let content = resp.as_ref().and_then(remote_shim::pending_content);
                    if let Some(content) = content {
                        rust_requests.push(json!({
                            "method": "DELETE", "path": "/api/files/pending", "body": Value::Null
                        }));
                        callback = json!({"code": 0, "out": content, "err": ""});
                    } else {
                        callback = json!({"code": 1, "out": "", "err": ""});
                    }
                } else {
                    let spec = find_response(&c["responses"], plan.method, &plan.path, 0)
                        .unwrap_or(&Value::Null);
                    if spec.get("status").and_then(Value::as_u64) == Some(401) {
                        // 401: reference redirects to /login.html and skips the callback
                        assert!(expected["callback"].is_null(), "case {name}");
                        assert_eq!(expected["located"], json!(["/login.html"]), "case {name}");
                    } else {
                        let resp = xhr_response_from_spec(spec)
                            .unwrap_or_else(|| panic!("case {name}: missing response"));
                        let fin = remote_shim::apply_response(&plan, &resp)
                            .unwrap_or_else(|| panic!("case {name}: apply_response returned None"));
                        callback = json!({"code": fin.code, "out": fin.out, "err": fin.err});
                    }
                }
            }
        }
        assert_eq!(
            Value::Array(rust_requests),
            Value::Array(expected_requests.clone()),
            "case {name} requests"
        );
        if !expected["callback"].is_null() {
            assert_eq!(callback, expected["callback"], "case {name} callback");
            if let Some(headers) = arr(&expected["headers"]).first() {
                assert_eq!(headers["X-MV-CSRF"], json!("csrf-token"));
                assert_eq!(headers["Content-Type"], json!("application/json"));
            }
        }
    }

    for c in arr(&f["httpRequest"]) {
        let input = s(&c["input"]);
        let expected = &c["expected"];
        let parsed: Option<Value> = if input.is_empty() {
            Some(json!({}))
        } else {
            serde_json::from_str(input).ok()
        };
        match parsed {
            None => {
                assert!(arr(&expected["requests"]).is_empty());
                let cb = &expected["callback"];
                assert_eq!(cb["code"], json!(1));
                assert_eq!(cb["body"], json!(""));
                assert_eq!(
                    cb["meta"],
                    json!("{\"ok\":false,\"error\":\"bad options\"}")
                );
            }
            Some(o) => {
                let reqs = arr(&expected["requests"]);
                assert_eq!(reqs.len(), 1);
                assert_eq!(s(&reqs[0]["method"]), "POST");
                assert_eq!(s(&reqs[0]["path"]), "/api/http");
                assert_eq!(reqs[0]["body"], o);
                let spec = find_response(&c["responses"], "POST", "/api/http", 0).unwrap();
                let resp = xhr_response_from_spec(spec).unwrap();
                let (code, body, meta) = remote_shim::http_request_result(&resp);
                let cb = &expected["callback"];
                assert_eq!(cb["code"], json!(code), "httpRequest {input}");
                assert_eq!(cb["body"], json!(body));
                assert_eq!(cb["meta"], json!(meta));
            }
        }
    }
    for c in arr(&f["httpDownload"]) {
        let input = s(&c["input"]);
        let expected = &c["expected"];
        let parsed: Option<Value> = if input.is_empty() {
            Some(json!({}))
        } else {
            serde_json::from_str(input).ok()
        };
        match parsed {
            None => {
                assert!(arr(&expected["requests"]).is_empty());
                let cb = &expected["callback"];
                assert_eq!(cb["code"], json!(1));
                assert_eq!(cb["path"], json!(""));
                assert_eq!(
                    cb["meta"],
                    json!("{\"ok\":false,\"error\":\"bad options\"}")
                );
            }
            Some(o) => {
                let reqs = arr(&expected["requests"]);
                assert_eq!(reqs.len(), 1);
                assert_eq!(s(&reqs[0]["method"]), "POST");
                assert_eq!(s(&reqs[0]["path"]), "/api/geo/download");
                let mut body = Map::new();
                if let Some(v) = o.get("url") {
                    body.insert("url".into(), v.clone());
                }
                if let Some(v) = o.get("maxRedirects") {
                    body.insert("maxRedirects".into(), v.clone());
                }
                assert_eq!(reqs[0]["body"], Value::Object(body));
                let spec = find_response(&c["responses"], "POST", "/api/geo/download", 0).unwrap();
                let resp = xhr_response_from_spec(spec).unwrap();
                let (code, path, meta) = remote_shim::http_download_result(&resp);
                let cb = &expected["callback"];
                assert_eq!(cb["code"], json!(code));
                assert_eq!(cb["path"], json!(path));
                assert_eq!(cb["meta"], json!(meta));
            }
        }
    }
    // apps helpers
    let apps = vec![
        json!({"packageName": "com.b", "appLabel": "B", "isSystem": true}),
        json!({"packageName": "com.a", "appLabel": "A", "isSystem": false}),
        json!({"packageName": "com.c", "appLabel": "C"}),
    ];
    let a = &f["apps"];
    assert_eq!(remote_shim::list_packages(&apps, "all"), s(&a["all"]));
    assert_eq!(remote_shim::list_packages(&apps, "user"), s(&a["user"]));
    assert_eq!(remote_shim::list_packages(&apps, "system"), s(&a["system"]));
    assert_eq!(remote_shim::list_packages(&apps, "other"), s(&a["other"]));
    assert_eq!(
        remote_shim::get_packages_info(&apps, r#"["com.a","zz"]"#),
        s(&a["infoA"])
    );
    assert_eq!(
        remote_shim::get_packages_info(&apps, "not json"),
        s(&a["infoBad"])
    );
    assert_eq!(
        remote_shim::get_packages_info(&apps, ""),
        s(&a["infoEmpty"])
    );
    assert_eq!(
        a["requests"],
        json!([{"method": "GET", "path": "/api/apps"}])
    );

    // ksu path helpers
    let default_info = json!({"datadir": "/data/user/0/app/files"});
    assert_eq!(
        s(&f["ksuProps"]["stubdir"]),
        remote_shim::stubdir(&default_info)
    );
    assert_eq!(
        s(&f["ksuProps"]["overrideDir"]),
        remote_shim::override_dir(&default_info)
    );
    assert_eq!(
        s(&f["fallbackInfo"]),
        format!(
            "{}|{}",
            remote_shim::stubdir(&default_info),
            remote_shim::override_dir(&default_info)
        )
    );
    let pc_info = json!({"datadir": "/d/f", "stubdir": "/stubs"});
    assert_eq!(s(&f["pc"]["stubdir"]), remote_shim::stubdir(&pc_info));
    assert_eq!(
        s(&f["pc"]["overrideDir"]),
        remote_shim::override_dir(&pc_info)
    );
    assert_eq!(s(&f["pc"]["traffic"]), r#"{"ok":true,"t":1,"_status":200}"#);
    assert_eq!(f["mvKeys"], json!(["fileKey", "info", "xhr"]));
    assert_eq!(
        remote_shim::file_key(&format!("{data}/hosts"), data),
        Some(s(&f["fileKeyValue"]))
    );
    // MV_REMOTE.xhr reference results
    assert_eq!(f["mvXhr"]["sync"]["_status"], json!(200));
    assert_eq!(f["mvXhr"]["asyncCallback"]["_status"], json!(200));
    assert_eq!(
        f["mvXhr"]["requests"],
        json!([
            {"method": "GET", "path": "/api/test", "body": null},
            {"method": "POST", "path": "/api/test", "body": {"a": 1}},
        ])
    );
    assert_eq!(
        f["pcOpenReq"],
        json!([{"method": "POST", "path": "/api/open"}])
    );
}

// ---------------------------------------------------------------------------
// remote-override
// ---------------------------------------------------------------------------

#[test]
fn remote_override_matches_js() {
    let f = fixture("remote_override");
    let data = "/data/user/0/app/files";
    for c in arr(&f["writeCases"]) {
        let input = &c["input"];
        let path = s(&input["path"]);
        let content = js_to_string(&input["content"]);
        let key = remote_shim::file_key(path, data);
        let expected = &c["expected"];
        match remote_override::write_plan(key, &content) {
            remote_override::WritePlan::NotAllowed => {
                assert!(arr(&expected["xhrs"]).is_empty(), "path {path}");
                assert_eq!(expected["cb"], json!(["", "not allowed", 1]));
            }
            remote_override::WritePlan::Put { key, body } => {
                let xhrs = vec![json!({
                    "method": "PUT",
                    "path": format!("/api/files/{key}"),
                    "body": body,
                    "async": true,
                })];
                assert_eq!(Value::Array(xhrs), expected["xhrs"], "path {path}");
                let (out, err, code) = remote_override::write_result(&input["resp"]);
                assert_eq!(expected["cb"], json!([out, err, code]), "path {path} cb");
            }
        }
    }
    let no_cb = arr(&f["noCbXhrs"]);
    assert_eq!(no_cb.len(), 1);
    assert_eq!(no_cb[0]["body"], json!({"content": "x"}));
    assert_eq!(no_cb[0]["path"], json!("/api/files/hosts"));
    assert_eq!(f["dns"], json!(["device"]));
    for c in arr(&f["resolveCases"]) {
        let input = &c["input"];
        let domain = s(&input["domain"]);
        let expected = &c["expected"];
        let reserved = matches!(
            domain.to_ascii_lowercase().as_str(),
            "localdns" | "gateway.local" | "dns-gateway.local"
        );
        let ips = if reserved {
            vec![]
        } else {
            remote_override::resolve_ips_from_response(&input["resp"])
        };
        assert_eq!(json!(ips), expected["ips"], "domain {domain}");
        let xhrs: Vec<Value> = if reserved {
            vec![]
        } else {
            vec![json!({
                "method": "POST", "path": "/api/resolve",
                "body": remote_override::resolve_body(domain), "async": true,
            })]
        };
        assert_eq!(Value::Array(xhrs), expected["xhrs"], "domain {domain}");
    }
    for c in arr(&f["probeCases"]) {
        let input = &c["input"];
        let expected = &c["expected"];
        let tmp_file = s(&input["tmpFile"]);
        let config = s(&input["config"]);
        match remote_override::probe_slot(tmp_file) {
            None => {
                assert_eq!(expected["handle"], json!(""), "tmpFile {tmp_file}");
                assert!(arr(&expected["xhrs"]).is_empty());
            }
            Some(slot) => {
                let handle = remote_override::probe_handle_from_response(&input["resp"]);
                assert_eq!(expected["handle"], json!(handle), "tmpFile {tmp_file}");
                let xhrs = vec![json!({
                    "method": "POST", "path": "/api/probe/start",
                    "body": remote_override::probe_start_body(slot, config), "async": true,
                })];
                assert_eq!(Value::Array(xhrs), expected["xhrs"], "tmpFile {tmp_file}");
            }
        }
    }
    for c in arr(&f["stopCases"]) {
        let handle = c["input"]["handle"].clone();
        let xhrs: Vec<Value> = if truthy(Some(&handle)) {
            vec![json!({
                "method": "POST", "path": "/api/probe/stop",
                "body": remote_override::probe_stop_body(&js_to_string(&handle)), "async": true,
            })]
        } else {
            vec![]
        };
        assert_eq!(
            Value::Array(xhrs),
            c["expected"]["xhrs"],
            "handle {handle:?}"
        );
    }
    for c in arr(&f["obsCases"]) {
        let input = &c["input"];
        let expected = &c["expected"];
        let build_throws = input["buildThrows"].as_bool().unwrap();
        let ms: i64;
        let xhrs: Vec<Value>;
        if build_throws {
            ms = -1;
            xhrs = vec![];
            assert_eq!(expected["pinnedArg"], Value::Null);
        } else {
            let ok = input["ok"].as_bool().unwrap();
            let out = s(&input["out"]);
            ms = if ok {
                remote_override::parse_obs_out(out, "proxy")
            } else {
                -1
            };
            xhrs = vec![json!({
                "method": "POST", "path": "/api/probe/obs",
                "body": remote_override::probe_obs_body(
                    3, &remote_override::obs_config_b64("{\"final\":true}"), 12000),
                "async": true,
            })];
            assert_eq!(expected["pinnedArg"], json!("{\"pinned\":3}"));
        }
        assert_eq!(expected["ms"], json!(ms), "obs ms");
        assert_eq!(Value::Array(xhrs), expected["xhrs"], "obs xhrs");
        assert_eq!(expected["released"], json!(3));
        assert_eq!(expected["acquired"], json!(true));
        assert_eq!(
            expected["xhrs"][0]["body"]["config"],
            json!(if build_throws {
                Value::Null
            } else {
                json!(remote_override::obs_config_b64("{\"final\":true}"))
            })
        );
    }
}

// ---------------------------------------------------------------------------
// remotewebui
// ---------------------------------------------------------------------------

#[test]
fn remotewebui_helpers_match_js() {
    let f = fixture("remotewebui");
    for c in arr(&f["paintCases"]) {
        let input = &c["input"];
        let expected = &c["expected"];
        let st = remotewebui::paint_state(input);
        assert_eq!(
            json!({
                "hasPassword": st.has_password,
                "user": st.user,
                "bind": st.bind,
                "port": st.port,
                "enabled": st.enabled,
            }),
            expected["state"],
            "paint {:?}",
            input
        );
        assert_eq!(remotewebui::summary_text(&st), s(&expected["summary"]));
        assert_eq!(
            remotewebui::status_text(input, &st, "en"),
            s(&expected["status"])
        );
        assert_eq!(st.enabled, expected["checked"].as_bool().unwrap());
    }
    // dialog default values
    let open_state = remotewebui::paint_state(&json!({
        "hasPassword": true, "user": "admin", "bind": "0.0.0.0,::", "port": 8080, "enabled": false
    }));
    assert_eq!(s(&f["dialogOpen"]["user"]), open_state.user);
    assert_eq!(s(&f["dialogOpen"]["pass"]), "");
    assert_eq!(s(&f["dialogOpen"]["bind"]), open_state.bind);
    assert_eq!(
        js_to_string(&f["dialogOpen"]["port"]),
        js_to_string(&open_state.port)
    );
    assert_eq!(s(&f["dialogOpen"]["msg"]), "");
    assert_eq!(s(&f["dialogOpen"]["display"]), "block");
    assert!(f["dialogOpen"]["focused"].as_bool().unwrap());
    assert_eq!(s(&f["dialogClosed"]), "none");

    assert_eq!(
        s(&f["dialogValidation"]["msg"]),
        i18n::lookup("en", "remote_need_login")
    );
    assert!(arr(&f["dialogValidation"]["applyCalls"]).is_empty());
    assert_eq!(
        remotewebui::dialog_error(false, ""),
        Some("remote_need_login")
    );
    assert_eq!(remotewebui::dialog_error(true, ""), None);

    let ok_body = remotewebui::dialog_body(true, "0.0.0.0", "9090", "newuser", "secret");
    assert_eq!(
        to_js_json(&ok_body),
        to_js_json(&f["dialogOk"]["applyCalls"][0])
    );
    assert_eq!(s(&f["dialogOk"]["modalDisplay"]), "none");

    let no_pass_state = remotewebui::paint_state(&json!({
        "hasPassword": false, "user": "u", "bind": "b", "port": 1, "enabled": false
    }));
    assert!(remotewebui::dialog_error(no_pass_state.has_password, "").is_some());
    assert_eq!(f["toggleNoPass"]["checked"], json!(false));
    assert_eq!(f["toggleNoPass"]["modalDisplay"], json!("block"));
    assert!(arr(&f["toggleNoPass"]["applyCalls"]).is_empty());

    let state = remotewebui::paint_state(&json!({
        "hasPassword": true, "user": "u", "bind": "b", "port": 1, "enabled": false
    }));
    let body = remotewebui::toggle_body(&state, true);
    assert_eq!(
        to_js_json(&body),
        to_js_json(&f["toggleFail"]["applyCalls"][0])
    );
    assert_eq!(
        to_js_json(&body),
        to_js_json(&f["toggleOk"]["applyCalls"][0])
    );
    assert_eq!(s(&f["toggleFail"]["status"]), "port busy");
    assert_eq!(f["toggleFail"]["checked"], json!(false));
    let mut enabled_state = state.clone();
    enabled_state.enabled = true;
    assert_eq!(
        json!({
            "hasPassword": enabled_state.has_password, "user": enabled_state.user,
            "bind": enabled_state.bind, "port": enabled_state.port, "enabled": enabled_state.enabled,
        }),
        f["toggleOk"]["state"]
    );
    assert_eq!(
        remotewebui::apply_error_text(&json!({"ok": false, "error": "port busy"})),
        "port busy"
    );
}

// ---------------------------------------------------------------------------
// remote-login
// ---------------------------------------------------------------------------

#[test]
fn remote_login_matches_js() {
    let f = fixture("remote_login");
    for c in arr(&f["labelCases"]) {
        let lang = s(&c["lang"]);
        let expected = &c["expected"];
        let detected = remote_login::detect_login_lang(lang);
        assert_eq!(detected, s(&expected["htmlLang"]), "lang {lang}");
        let l = remote_login::labels(detected);
        assert_eq!(l.sub, s(&expected["sub"]));
        assert_eq!(l.user, s(&expected["user"]));
        assert_eq!(l.pass, s(&expected["pass"]));
        assert_eq!(l.go, s(&expected["go"]));
    }
    let en = remote_login::labels("en");
    for c in arr(&f["submitCases"]) {
        let input = &c["input"];
        let expected = &c["expected"];
        let user = s(&input["user"]);
        let pass = s(&input["pass"]);
        let resp = &input["resp"];
        match remote_login::validate_credentials(user, pass) {
            None => {
                assert!(
                    arr(&expected["xhrs"]).is_empty(),
                    "user={user:?} pass={pass:?}"
                );
                assert_eq!(expected["msg"], json!(en.empty));
                assert_eq!(expected["passValue"], json!(pass));
                assert_eq!(expected["goDisabled"], json!(false));
                assert_eq!(expected["session"], json!({}));
                assert_eq!(expected["locations"], json!([]));
            }
            Some((u, p)) => {
                let body = remote_login::login_body(&u, &p);
                let xhrs = arr(&expected["xhrs"]);
                assert_eq!(xhrs.len(), 1);
                assert_eq!(xhrs[0]["method"], json!("POST"));
                assert_eq!(xhrs[0]["url"], json!("/api/login"));
                assert_eq!(
                    xhrs[0]["headers"],
                    json!({"Content-Type": "application/json"})
                );
                assert_eq!(xhrs[0]["body"], body, "login body");
                if resp.get("networkError").and_then(Value::as_bool) == Some(true) {
                    assert_eq!(expected["msg"], json!(en.net));
                    assert_eq!(expected["passValue"], json!(pass));
                    assert_eq!(expected["goDisabled"], json!(false));
                    assert_eq!(expected["session"], json!({}));
                    assert_eq!(expected["locations"], json!([]));
                } else {
                    let status = resp["status"].as_u64().unwrap() as u16;
                    match remote_login::login_outcome(status, s(&resp["body"])) {
                        remote_login::LoginOutcome::Success { csrf } => {
                            let stored = match csrf {
                                Some(Value::String(s)) => s,
                                Some(v) => js_to_string(&v),
                                None => "undefined".to_string(),
                            };
                            assert_eq!(expected["session"], json!({"mv_csrf": stored}));
                            assert_eq!(expected["locations"], json!(["/"]));
                            assert_eq!(expected["msg"], json!(""));
                            assert_eq!(expected["passValue"], json!(pass));
                            assert_eq!(expected["goDisabled"], json!(true));
                        }
                        remote_login::LoginOutcome::Failure { message } => {
                            assert_eq!(expected["msg"], json!(message));
                            assert_eq!(expected["passValue"], json!(""));
                            assert_eq!(expected["goDisabled"], json!(false));
                            assert_eq!(expected["session"], json!({}));
                            assert_eq!(expected["locations"], json!([]));
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// main.js remaining pure logic (main_logic.json)
// ---------------------------------------------------------------------------

fn main_fx() -> Value {
    fixture("main_logic")
}

#[test]
fn main_host_dns_helpers_match_js() {
    let f = main_fx();
    for c in arr(&f["hostOf"]) {
        assert_eq!(
            main_logic::host_of(s(&c["input"])),
            s(&c["expected"]),
            "hostOf({:?})",
            s(&c["input"])
        );
    }
    for c in arr(&f["reservedLocal"]) {
        assert_eq!(
            main_logic::is_reserved_local_name(s(&c["input"])),
            c["expected"].as_bool().unwrap(),
            "isReservedLocalName({:?})",
            s(&c["input"])
        );
    }
    for c in arr(&f["collectOutboundDomains"]) {
        let got: Vec<Value> = main_logic::collect_outbound_domains(&c["cfg"])
            .into_iter()
            .map(Value::String)
            .collect();
        assert_eq!(Value::Array(got), c["expected"], "cfg={}", c["cfg"]);
    }
    for c in arr(&f["collectDnsServerDomains"]) {
        let got: Vec<Value> = main_logic::collect_dns_server_domains(&c["cfg"])
            .into_iter()
            .map(Value::String)
            .collect();
        assert_eq!(Value::Array(got), c["expected"], "cfg={}", c["cfg"]);
    }
    for c in arr(&f["systemDns"]) {
        let got = if c["present"].as_bool().unwrap() && !c["throws"].as_bool().unwrap() {
            main_logic::parse_system_dns_servers(s(&c["ret"]))
        } else {
            Vec::new()
        };
        let got: Vec<Value> = got.into_iter().map(Value::String).collect();
        assert_eq!(Value::Array(got), c["expected"], "systemDns case {c}");
    }
    for c in arr(&f["outboundResolvers"]) {
        let sys = main_logic::parse_system_dns_servers(s(&c["sys"]));
        let got: Vec<Value> = main_logic::outbound_resolver_servers(&c["adv"], &sys)
            .into_iter()
            .map(Value::String)
            .collect();
        assert_eq!(
            Value::Array(got),
            c["expected"],
            "adv={} sys={}",
            c["adv"],
            c["sys"]
        );
    }
}

#[test]
fn main_validate_custom_config_matches_js() {
    let f = main_fx();
    let cases = arr(&f["validateCustomConfig"]);
    assert!(cases.len() >= 30);
    for c in cases {
        let lang = s(&c["lang"]);
        let env = main_logic::ValidateEnv {
            non_root: c["nonRoot"].as_bool().unwrap(),
            socks_test_addr: s(&c["socksAddr"]).to_string(),
            socks_test_port: s(&c["socksPort"]).to_string(),
        };
        let res = main_logic::validate_custom_config(s(&c["text"]), &env);
        let exp = &c["expected"];
        let render = |m: &main_logic::I18nMsg| -> String {
            let owned: Vec<(&str, &str)> = m
                .params
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            i18n::tr_for(lang, m.key, &owned)
        };
        if c["reasonAny"].as_bool().unwrap() {
            assert!(!res.ok, "{}", c["id"]);
            let err = res.error.expect("parse error");
            assert_eq!(err.key, "pro_err_json", "{}", c["id"]);
            assert!(
                err.params
                    .iter()
                    .any(|(k, v)| k == "reason" && !v.is_empty()),
                "{}: params missing reason",
                c["id"]
            );
            let rendered = render(&err);
            assert!(
                rendered.starts_with("not valid JSON ("),
                "{}: {rendered}",
                c["id"]
            );
            assert!(res.warnings.is_empty(), "{}", c["id"]);
            continue;
        }
        assert_eq!(res.ok, exp["ok"].as_bool().unwrap(), "id={} ok", c["id"]);
        if exp["ok"].as_bool().unwrap() {
            assert_eq!(res.config, s(&exp["config"]), "id={} config", c["id"]);
            assert!(res.error.is_none(), "id={}", c["id"]);
        } else {
            let got_err = render(res.error.as_ref().expect("error"));
            assert_eq!(got_err, s(&exp["error"]), "id={} error", c["id"]);
            assert!(res.config.is_empty(), "id={}", c["id"]);
        }
        let got_warnings: Vec<String> = res.warnings.iter().map(&render).collect();
        let exp_warnings: Vec<String> = arr(&exp["warnings"])
            .iter()
            .map(|v| s(v).to_string())
            .collect();
        assert_eq!(got_warnings, exp_warnings, "id={} warnings", c["id"]);
    }
}

#[test]
fn main_edit_form_helpers_match_js() {
    let f = main_fx();
    let input = |c: &Value, id: &str| -> String {
        c["inputs"].get(id).map(js_to_string).unwrap_or_default()
    };
    for c in arr(&f["editCollect"]) {
        let exp = &c["expected"];
        let id = s(&c["id"]);
        assert_eq!(
            main_logic::edit_json_field(&input(c, "edit-finalmask")),
            s(&exp["finalMask"]),
            "id={id} finalMask"
        );
        assert_eq!(
            main_logic::edit_json_field(&input(c, "edit-masque-headers")),
            s(&exp["masqueHeaders"]),
            "id={id} masqueHeaders"
        );
        assert_eq!(
            main_logic::edit_json_field(&input(c, "edit-xdrive-extra")),
            s(&exp["xdriveExtra"]),
            "id={id} xdriveExtra"
        );
        if s(&c["protocol"]) == "hysteria2" {
            let ty = input(c, "edit-hy2-obfs-type");
            let pw = input(c, "edit-hy2-obfs-password").trim().to_string();
            let mn = input(c, "edit-hy2-min-packet").trim().to_string();
            let mx = input(c, "edit-hy2-max-packet").trim().to_string();
            let (p, a, b) = main_logic::hy2_obfs_cleanup(&ty, pw, mn, mx);
            assert_eq!(p, s(&exp["hy2ObfsPassword"]), "id={id} hy2 password");
            assert_eq!(a, s(&exp["hy2MinPacket"]), "id={id} hy2 min");
            assert_eq!(b, s(&exp["hy2MaxPacket"]), "id={id} hy2 max");
        }
    }
    // defaults & defaults-with-custom-fields cases exercise the pure field helpers
    let cases = arr(&f["editCollect"]);
    let defaults = cases.iter().find(|c| s(&c["id"]) == "defaults").unwrap();
    let d = &defaults["expected"];
    assert_eq!(
        main_logic::edit_trim_default("", "Unnamed Node"),
        s(&d["name"])
    );
    assert_eq!(main_logic::edit_trim_default("", "443"), s(&d["port"]));
    assert_eq!(
        main_logic::edit_trim_default("", "none"),
        s(&d["vlessEncryption"])
    );
    for (key, path) in [
        ("tcpHttpPath", "/"),
        ("wsPath", "/"),
        ("httpupgradePath", "/"),
        ("xhttpPath", "/"),
        ("h2Path", "/"),
    ] {
        assert_eq!(main_logic::edit_trim_default("", path), s(&d[key]), "{key}");
    }
    assert_eq!(
        main_logic::edit_trim_default("", "172.16.0.2/32"),
        s(&d["wgLocalAddress"])
    );
    assert_eq!(main_logic::edit_trim_default("", "0"), s(&d["alterId"]));
    assert_eq!(main_logic::edit_wg_mtu(""), d["wgMTU"].as_i64().unwrap());
    let custom = cases
        .iter()
        .find(|c| s(&c["id"]) == "fields-custom")
        .unwrap();
    let ce = &custom["expected"];
    assert_eq!(
        main_logic::edit_trim_default(&input(custom, "edit-remarks"), "Unnamed Node"),
        s(&ce["name"])
    );
    assert_eq!(
        main_logic::edit_trim_default(&input(custom, "edit-port"), "443"),
        s(&ce["port"])
    );
    assert_eq!(
        main_logic::edit_trim_default(&input(custom, "edit-vless-encryption"), "none"),
        s(&ce["vlessEncryption"])
    );
    assert_eq!(
        main_logic::edit_wg_mtu(&input(custom, "edit-wg-mtu")),
        ce["wgMTU"].as_i64().unwrap()
    );
    for c in cases {
        if s(&c["id"]).starts_with("wg-mtu") {
            assert_eq!(
                main_logic::edit_wg_mtu(&input(c, "edit-wg-mtu")),
                c["expected"]["wgMTU"].as_i64().unwrap(),
                "id={}",
                s(&c["id"])
            );
        }
    }
    for c in arr(&f["editValidation"]) {
        let got = main_logic::edit_form_json_error(
            s(&c["protocol"]),
            s(&c["finalMask"]),
            s(&c["masqueHeaders"]),
        );
        assert_eq!(
            got.map(|x| x.to_string()),
            c["expected"].as_str().map(|x| x.to_string()),
            "protocol={} fm={:?} mh={:?}",
            s(&c["protocol"]),
            s(&c["finalMask"]),
            s(&c["masqueHeaders"])
        );
    }
}

#[test]
fn main_rule_and_domain_strategy_match_js() {
    let f = main_fx();
    for c in arr(&f["ruleMayNotWork"]) {
        let sdk = if c["sdkPresent"].as_bool().unwrap() {
            mv2r_core::util::to_number(Some(&c["sdk"])).unwrap_or(f64::NAN)
        } else {
            f64::NAN
        };
        let route_only = match &c["routeOnlyEl"] {
            Value::Bool(b) => *b,
            _ => c["advRouteOnly"].as_bool().unwrap(),
        };
        let _ = route_only;
        let got = main_logic::rule_may_not_work(Some(&c["rule"]), sdk);
        assert_eq!(
            got,
            c["expected"].as_bool().unwrap(),
            "rule={} sdkPresent={} sdk={} el={} adv={}",
            c["rule"],
            c["sdkPresent"],
            c["sdk"],
            c["routeOnlyEl"],
            c["advRouteOnly"]
        );
    }
    let ds = &f["domainStrategy"];
    let values: Vec<String> = serde_json::from_str::<Vec<String>>(s(&ds["values"])).unwrap();
    assert_eq!(
        values,
        main_logic::DOMAIN_STRATEGY_VALUES
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
    );
    for c in arr(&ds["current"]) {
        assert_eq!(
            main_logic::current_domain_strategy(&c["adv"]),
            s(&c["expected"]),
            "adv={}",
            c["adv"]
        );
    }
    for c in arr(&ds["changes"]) {
        let raw = s(&c["selectValue"]);
        let choice = main_logic::normalize_domain_strategy(raw);
        let hint_key = main_logic::domain_strategy_hint_key(choice);
        let exp = &c["expected"];
        assert_eq!(s(&exp["strategy"]), choice, "select={raw}");
        assert_eq!(s(&exp["selectValue"]), choice, "select={raw}");
        assert_eq!(s(&exp["hintKey"]), hint_key, "select={raw}");
        assert_eq!(
            s(&exp["hintHtml"]),
            i18n::tr_for(s(&c["lang"]), hint_key, &[]),
            "lang={} select={raw}",
            s(&c["lang"])
        );
        assert_eq!(exp["persistCount"].as_u64().unwrap(), 1);
        let hints = ds["hints"].as_object().unwrap();
        if let Some(hk) = hints.get(choice) {
            assert_eq!(s(hk), hint_key);
        }
    }
}

#[test]
fn main_reorder_helpers_match_js() {
    let f = main_fx();
    for c in arr(&f["dropRoutingRule"]) {
        let mut settings = json!({});
        if !c["rulesMissing"].as_bool().unwrap() {
            settings["routingRules"] = c["rules"].clone();
        }
        let from = c["from"].as_i64().unwrap();
        let to = c["to"].as_i64().unwrap();
        let changed = main_logic::reorder_routing_rules(&mut settings, from, to);
        let exp = &c["expected"];
        if exp["rulesJson"].is_null() {
            assert!(
                settings.get("routingRules").is_none(),
                "case {} from={from} to={to}",
                c["id"]
            );
        } else {
            assert_eq!(
                to_js_json(&settings["routingRules"]),
                s(&exp["rulesJson"]),
                "case {} from={from} to={to}",
                c["id"]
            );
        }
        let timer = exp["timerMs"].as_i64().unwrap();
        if timer > 0 {
            assert!(
                changed,
                "expected timer case {} from={from} to={to}",
                c["id"]
            );
            assert_eq!(timer, 800);
        } else {
            assert!(
                !changed,
                "unexpected change case {} from={from} to={to}",
                c["id"]
            );
        }
    }
    for c in arr(&f["dropCategory"]) {
        let mut profiles = json!({
            "A": {"nodes": [1]}, "B": {"nodes": [2]}, "C": {"nodes": [3]}, "D": {"nodes": [4]}
        });
        let order: Vec<String> = arr(&c["order"]).iter().map(|v| s(v).to_string()).collect();
        main_logic::reorder_profiles(&mut profiles, &order);
        assert_eq!(
            to_js_json(&profiles),
            s(&c["expectedJson"]),
            "order={order:?}"
        );
    }
}

#[test]
fn main_hosts_helpers_match_js() {
    let f = main_fx();
    for c in arr(&f["mergeHostsText"]) {
        let mut entries = main_logic::entries_from_value(&c["entries"]);
        let ret = main_logic::merge_hosts_entries(&mut entries, s(&c["text"]));
        let exp = &c["expected"];
        assert_eq!(ret as u64, exp["ret"].as_u64().unwrap(), "id={}", c["id"]);
        let got = main_logic::entries_to_json(&entries);
        assert_eq!(got, exp["entries"], "id={} entries", c["id"]);
        if !exp["persisted"].is_null() {
            assert_eq!(
                got,
                main_logic::entries_to_json(&main_logic::entries_from_value(&exp["persisted"])),
                "id={} persisted",
                c["id"]
            );
        }
        if let Some(toast) = arr(&exp["toasts"]).first() {
            assert_eq!(
                s(&toast["m"]),
                i18n::tr_for("en", "toast_hosts_imported", &[("count", &ret.to_string())]),
                "id={} toast",
                c["id"]
            );
            assert_eq!(s(&toast["k"]), "success");
        }
    }
    for c in arr(&f["saveHostEntry"]) {
        let mut entries = main_logic::entries_from_value(&c["entries"]);
        let exp = &c["expected"];
        match main_logic::validate_host_entry(s(&c["domain"]), s(&c["ips"])) {
            Err(key) => {
                assert_eq!(
                    main_logic::entries_to_json(&entries),
                    exp["entries"],
                    "id={} unchanged",
                    c["id"]
                );
                let toasts = arr(&exp["toasts"]);
                assert_eq!(toasts.len(), 1, "id={}", c["id"]);
                assert_eq!(s(&toasts[0]["m"]), i18n::tr_for("en", key, &[]));
                assert_eq!(s(&toasts[0]["k"]), "error");
                assert!(exp["persisted"].is_null());
                assert!(!exp["closed"].as_bool().unwrap());
            }
            Ok((domain, ips)) => {
                main_logic::upsert_host_entry(&mut entries, &domain, ips);
                let got = main_logic::entries_to_json(&entries);
                assert_eq!(got, exp["entries"], "id={} entries", c["id"]);
                assert_eq!(
                    got,
                    main_logic::entries_to_json(&main_logic::entries_from_value(&exp["persisted"])),
                    "id={} persisted",
                    c["id"]
                );
                let toasts = arr(&exp["toasts"]);
                assert_eq!(
                    s(&toasts[0]["m"]),
                    i18n::tr_for("en", "toast_host_saved", &[])
                );
                assert_eq!(s(&toasts[0]["k"]), "success");
                assert!(exp["closed"].as_bool().unwrap());
            }
        }
    }
    for c in arr(&f["filterHosts"]) {
        let entries = main_logic::entries_from_value(&c["entries"]);
        let got = main_logic::filter_hosts_entries(&entries, s(&c["query"]));
        assert_eq!(
            main_logic::entries_to_json(&got),
            c["expected"],
            "query={:?}",
            s(&c["query"])
        );
    }
    // The hosts tab DOM glue shares the page size constant from main.js.
    assert_eq!(hoststab::HOSTS_PAGE_SIZE, 40);
}

#[test]
fn main_hosts_init_matches_js() {
    use base64::Engine as _;
    let f = main_fx();
    for c in arr(&f["hostsInit"]) {
        let legacy = if c["legacy"].is_null() {
            None
        } else {
            Some(&c["legacy"])
        };
        let res = main_logic::hosts_init_result(s(&c["raw"]), legacy);
        let exp = &c["expected"];
        assert_eq!(
            main_logic::entries_to_json(&res.entries),
            exp["entries"],
            "id={} entries",
            c["id"]
        );
        assert_eq!(res.text, s(&exp["finalText"]), "id={} finalText", c["id"]);
        assert_eq!(
            res.changed,
            exp["hostsWritten"].as_bool().unwrap(),
            "id={} hostsWritten",
            c["id"]
        );
        if exp["hostsWriteText"].is_string() {
            assert_eq!(res.text, s(&exp["hostsWriteText"]), "id={}", c["id"]);
        }
        assert_eq!(
            exp["settingsWritten"].as_bool().unwrap(),
            legacy.is_some(),
            "id={} settingsWritten",
            c["id"]
        );
        if let Some(b64) = exp["settingsB64"].as_str() {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .expect("settings base64");
            let decoded = String::from_utf8(decoded).expect("utf8 settings");
            assert_eq!(decoded, s(&exp["advAfterText"]), "id={} settings", c["id"]);
            assert!(!decoded.contains("customHosts"), "id={}", c["id"]);
        }
    }
}

#[test]
fn main_usage_formatting_matches_js() {
    let f = main_fx();
    for c in arr(&f["fmtBytesGB"]) {
        let n = c["n"].as_f64().unwrap();
        let got = main_logic::fmt_bytes_gb_with(n, |x| {
            format!("\u{1}{}\u{2}", mv2r_core::util::js_number_to_string(x))
        });
        assert_eq!(got, s(&c["expected"]), "n={n}");
    }
    for c in arr(&f["subUsage"]) {
        let model = main_logic::sub_usage_model(&c["usage"], c["nowMs"].as_f64().unwrap());
        let exp = &c["expected"]["model"];
        assert_eq!(
            model.has_bar,
            exp["hasBar"].as_bool().unwrap(),
            "id={}",
            c["id"]
        );
        assert_eq!(
            mv2r_core::util::js_number_to_string(model.used),
            s(&exp["used"]),
            "id={} used",
            c["id"]
        );
        assert_eq!(
            mv2r_core::util::js_number_to_string(model.total),
            s(&exp["total"]),
            "id={} total",
            c["id"]
        );
        if exp["pct"].is_null() {
            assert!(!model.has_bar, "id={}", c["id"]);
        } else {
            assert_eq!(
                mv2r_core::util::js_number_to_string(model.pct),
                s(&exp["pct"]),
                "id={} pct",
                c["id"]
            );
        }
        assert_eq!(
            model.danger,
            exp["danger"].as_bool().unwrap(),
            "id={}",
            c["id"]
        );
        assert_eq!(
            mv2r_core::util::js_number_to_string(model.expire),
            s(&exp["expire"]),
            "id={} expire",
            c["id"]
        );
        match &exp["expired"] {
            Value::Null => assert_eq!(model.expired, None, "id={}", c["id"]),
            Value::Bool(b) => assert_eq!(model.expired, Some(*b), "id={}", c["id"]),
            other => panic!("bad expired tag {other}"),
        }
        assert_eq!(s(&c["expected"]["row"]["className"]), "sub-usage-row");
        assert_eq!(c["expected"]["nf"].as_u64().unwrap(), 1);
    }
}

#[test]
fn main_policy_group_and_shizuku_match_js() {
    let f = main_fx();
    for c in arr(&f["policyGroupMeta"]) {
        let got = main_logic::policy_group_meta(&c["profiles"], &c["group"], s(&c["lang"]));
        assert_eq!(
            got,
            s(&c["expected"]),
            "lang={} group={}",
            s(&c["lang"]),
            c["group"]
        );
    }
    let meta_entries = arr(&f["policyGroupMeta"]);
    let counts = arr(&f["policyGroupMetaCounts"]);
    assert!(meta_entries.len() >= counts.len());
    for (i, count) in counts.iter().enumerate() {
        let c = &meta_entries[i];
        let got = mv2r_core::routing_ui::policy_group_nodes(&c["profiles"], &c["group"]).len();
        assert_eq!(got as u64, count.as_u64().unwrap(), "group {i}");
    }
    for c in arr(&f["shizukuError"]) {
        let code = if c["codeUndefined"].as_bool().unwrap() {
            None
        } else {
            Some(&c["code"])
        };
        let detail = if c["detailUndefined"].as_bool().unwrap() {
            None
        } else {
            Some(&c["detail"])
        };
        let got = main_logic::shizuku_error_text(s(&c["lang"]), code, detail);
        assert_eq!(
            got,
            s(&c["expected"]),
            "lang={} code={} detail={}",
            s(&c["lang"]),
            c["code"],
            c["detail"]
        );
    }
}

#[test]
fn main_log_about_and_misc_match_js() {
    let f = main_fx();
    for c in arr(&f["logClassify"]) {
        assert_eq!(
            logtab::log_classify_line(s(&c["input"])),
            s(&c["expected"]),
            "input={:?}",
            s(&c["input"])
        );
    }
    for c in arr(&f["logSlide"]) {
        let old: Vec<String> = arr(&c["old"]).iter().map(|v| s(v).to_string()).collect();
        let new: Vec<String> = arr(&c["new"]).iter().map(|v| s(v).to_string()).collect();
        assert_eq!(
            logtab::log_slide_offset(&old, &new),
            c["expected"].as_i64().unwrap(),
            "old={old:?} new={new:?}"
        );
    }
    for c in arr(&f["escapeHtml"]) {
        assert_eq!(
            main_logic::escape_html(s(&c["input"])),
            s(&c["expected"]),
            "input={:?}",
            s(&c["input"])
        );
    }
    let about = &f["aboutUrl"];
    for c in arr(&about["valid"]) {
        let url = s(&c["url"]);
        assert_eq!(
            main_logic::is_valid_about_link(url),
            c["about"].as_bool().unwrap(),
            "about {url:?}"
        );
        assert_eq!(
            main_logic::is_valid_external_url(url),
            c["external"].as_bool().unwrap(),
            "external {url:?}"
        );
    }
    for (key, val) in about["links"].as_object().unwrap() {
        assert_eq!(
            main_logic::about_link(key),
            Some(s(val)),
            "about link {key}"
        );
    }
    assert_eq!(main_logic::about_link("nope"), None);
    let misc = &f["logMisc"];
    for c in arr(&misc["tail"]) {
        assert_eq!(
            logtab::log_tail_count(s(&c["raw"])).to_string(),
            s(&c["expected"]),
            "tail {:?}",
            s(&c["raw"])
        );
    }
    for c in arr(&misc["count"]) {
        let got = logtab::log_count_text(
            c["total"].as_u64().unwrap() as usize,
            s(&c["filter"]),
            c["visible"].as_u64().unwrap() as usize,
        );
        assert_eq!(got, s(&c["expected"]));
    }
    for c in arr(&misc["font"]) {
        assert_eq!(
            logtab::log_font_size_clamp(c["cur"].as_i64().unwrap(), c["delta"].as_i64().unwrap())
                .to_string(),
            s(&c["expected"])
        );
    }
    for c in arr(&misc["read"]) {
        assert_eq!(
            logtab::log_read_cmd(
                c["nonRoot"].as_bool().unwrap(),
                s(&c["moddir"]),
                s(&c["logFile"]),
                c["n"].as_i64().unwrap()
            ),
            s(&c["expected"]),
            "read {c}"
        );
    }
    for c in arr(&misc["flush"]) {
        assert_eq!(
            logtab::log_flush_cmd(
                c["nonRoot"].as_bool().unwrap(),
                s(&c["moddir"]),
                s(&c["logFile"])
            ),
            s(&c["expected"]),
            "flush {c}"
        );
    }
}

// ---------------------------------------------------------------------------
// state_flow / dashboard / node_modal (U9 batch 4)
// ---------------------------------------------------------------------------

fn state_fx() -> Value {
    fixture("state_flow")
}

fn state_view_to_snapshot(view: &Value, direct: &Value) -> Value {
    let menu_proj = |items: Option<&Vec<Value>>| -> Vec<Value> {
        items
            .map(|items| {
                items
                    .iter()
                    .map(|m| json!({ "label": m["label"], "class": m["class"] }))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };
    let categories: Vec<Value> = view["categories"]
        .as_array()
        .map(|cats| {
            cats.iter()
                .map(|c| {
                    let nodes: Vec<Value> = c["nodes"]
                        .as_array()
                        .map(|nodes| {
                            nodes
                                .iter()
                                .map(|n| {
                                    let flag = n["flag"].clone();
                                    let has_flag = flag.is_string();
                                    let has_ping = n["has_ping"].as_bool().unwrap_or(false);
                                    json!({
                                        "name": n["name"],
                                        "meta": n["meta"],
                                        "selected": n["selected"],
                                        "pinned": n["selected"],
                                        "flag": if has_flag { flag } else { Value::Null },
                                        "flag_node_id": if has_flag { n["id"].clone() } else { Value::Null },
                                        "has_ping": has_ping,
                                        "ping_id": if has_ping { n["ping_id"].clone() } else { Value::Null },
                                        "menu": menu_proj(n["menu"].as_array()),
                                    })
                                })
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    let website = if c["website"].is_object() {
                        c["website"].clone()
                    } else {
                        Value::Null
                    };
                    let loading_only = c["loading_only"].as_bool().unwrap_or(false);
                    json!({
                        "category": c["category"],
                        "title": format!(
                            "{} ({})",
                            c["category"].as_str().unwrap_or(""),
                            c["count"].as_u64().unwrap_or(0)
                        ),
                        "expanded": if loading_only { Value::Null } else { c["expanded"].clone() },
                        "loading_row": c["fetching"],
                        "loading_only": loading_only,
                        "website": website,
                        "usage": !c["usage"].is_null(),
                        "menu": menu_proj(c["cat_menu"].as_array()),
                        "nodes": nodes,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "direct": {
            "label": direct["label"],
            "meta": direct["meta"],
            "selected": direct["selected"],
            "pinned": direct["selected"],
        },
        "empty": view["empty"],
        "categories": categories,
    })
}

#[test]
fn state_render_profiles_matches_js() {
    let f = state_fx();
    let cases = arr(&f["renderProfiles"]);
    assert!(cases.len() >= 6);
    for c in cases {
        let fetching: Vec<String> = c["fetching"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| s(v).to_string())
            .collect();
        let lang = s(&c["lang"]);
        let active = c["active"].as_str();
        let view =
            dashboard::profiles_view(&c["profiles"], active, &fetching, &c["expanded"], lang);
        let direct = dashboard::direct_node_model(active, lang);
        let got = state_view_to_snapshot(&view, &direct);
        assert_eq!(got, c["expected"], "renderProfiles case {}", c["id"]);
    }
}

#[test]
fn state_active_label_and_provider_list_match_js() {
    let f = state_fx();
    for c in arr(&f["activeLabel"]) {
        let active = c["active"].as_str();
        let got = state_flow::active_node_label(
            &c["profiles"],
            &c["adv"],
            active,
            &c["ext"],
            s(&c["lang"]),
        );
        assert_eq!(got, s(&c["expected"]), "activeLabel {:?}", c["active"]);
    }
    for c in arr(&f["providerNodeList"]) {
        let got = state_flow::provider_node_list(&c["cat"]);
        assert_eq!(got, c["expected"], "providerNodeList {}", c["cat"]);
    }
}

#[test]
fn state_import_plans_match_js() {
    let f = state_fx();
    for c in arr(&f["importText"]) {
        let raw = s(&c["raw"]);
        let plan = state_flow::import_text_plan(raw);
        let kind = s(&plan["kind"]);
        let fetch_calls = arr(&c["fetch"]);
        let append_calls = arr(&c["append"]);
        let toasts = arr(&c["toasts"]);
        match kind {
            "empty" => {
                assert_eq!(c["ret"].as_f64().unwrap(), 0.0, "ret raw={raw:?}");
                assert!(fetch_calls.is_empty() && append_calls.is_empty());
                assert_eq!(toasts.len(), 1);
                assert_eq!(
                    s(&toasts[0][0]),
                    i18n::tr_for("en", "toast_clipboard_empty", &[])
                );
                assert_eq!(s(&toasts[0][1]), "error");
            }
            "invalid_url" => {
                assert_eq!(c["ret"].as_f64().unwrap(), 0.0, "ret raw={raw:?}");
                assert!(fetch_calls.is_empty() && append_calls.is_empty());
                assert_eq!(toasts.len(), 1);
                assert_eq!(
                    s(&toasts[0][0]),
                    i18n::tr_for("en", "toast_invalid_sub", &[])
                );
            }
            "subscription" => {
                assert_eq!(c["ret"].as_f64().unwrap(), 0.0, "ret raw={raw:?}");
                assert_eq!(fetch_calls.len(), 1);
                assert_eq!(s(&fetch_calls[0][0]), s(&plan["domain"]));
                assert_eq!(s(&fetch_calls[0][1]), s(&plan["url"]));
                assert!(append_calls.is_empty() && toasts.is_empty());
            }
            "uris" => {
                assert!(fetch_calls.is_empty() && toasts.is_empty());
                assert_eq!(append_calls.len(), 1);
                assert_eq!(s(&append_calls[0]["category"]), "Manual");
                assert_eq!(append_calls[0]["uris"], plan["uris"]);
                assert_eq!(
                    c["ret"].as_f64().unwrap(),
                    plan["uris"].as_array().unwrap().len() as f64,
                    "ret raw={raw:?}"
                );
            }
            "no_configs" => {
                assert_eq!(c["ret"].as_f64().unwrap(), 0.0, "ret raw={raw:?}");
                assert!(fetch_calls.is_empty() && append_calls.is_empty());
                assert_eq!(toasts.len(), 1);
                assert_eq!(
                    s(&toasts[0][0]),
                    i18n::tr_for("en", "toast_no_configs_extracted", &[])
                );
            }
            other => panic!("unknown kind {other}"),
        }
    }
    for c in arr(&f["processImport"]) {
        let input = s(&c["input"]);
        let trimmed = js_trim(input);
        let plan = state_flow::process_import_plan(trimmed);
        let kind = s(&plan["kind"]);
        let fetch_calls = arr(&c["fetch"]);
        let append_calls = arr(&c["append"]);
        let toasts = arr(&c["toasts"]);
        match kind {
            "empty" => {
                assert!(fetch_calls.is_empty() && append_calls.is_empty());
                assert_eq!(s(&c["inputAfter"]), input);
                assert_eq!(toasts.len(), 1);
                assert_eq!(
                    s(&toasts[0][0]),
                    i18n::tr_for("en", "toast_empty_import", &[])
                );
            }
            "invalid_url" => {
                assert!(fetch_calls.is_empty() && append_calls.is_empty());
                assert_eq!(s(&c["inputAfter"]), input);
                assert_eq!(toasts.len(), 1);
                assert_eq!(
                    s(&toasts[0][0]),
                    i18n::tr_for("en", "toast_invalid_sub", &[])
                );
            }
            "subscription" => {
                assert_eq!(fetch_calls.len(), 1);
                assert_eq!(s(&fetch_calls[0][0]), s(&plan["domain"]));
                assert_eq!(s(&fetch_calls[0][1]), s(&plan["url"]));
                assert!(append_calls.is_empty());
                assert_eq!(s(&c["inputAfter"]), "");
            }
            "uris" => {
                assert!(fetch_calls.is_empty());
                assert_eq!(append_calls.len(), 1);
                assert_eq!(s(&append_calls[0]["category"]), "Manual");
                assert_eq!(append_calls[0]["uris"], plan["uris"]);
                assert_eq!(s(&c["inputAfter"]), "");
            }
            other => panic!("unknown processImport kind {other}"),
        }
    }
}

#[test]
fn state_advanced_form_matches_js() {
    let f = state_fx();
    let cases = arr(&f["advancedForm"]);
    assert!(cases.len() >= 8);
    for c in cases {
        let lang_only = c["isLangOnly"].as_bool().unwrap();
        let res = state_flow::apply_advanced_settings_form(&c["adv"], &c["form"], lang_only);
        let exp = &c["expected"];
        assert_eq!(res.ok, exp["ret"].as_bool().unwrap(), "case {} ok", c["id"]);
        assert_eq!(
            to_js_json(&res.adv),
            s(&exp["advJson"]),
            "case {} advSettings",
            c["id"]
        );
        if res.ok {
            assert!(res.error.is_none());
            let writes = arr(&exp["writes"]);
            assert_eq!(writes.len(), 1, "case {} writes", c["id"]);
            assert_eq!(
                s(&writes[0]["path"]),
                "/data/adb/magic_v2ray/settings.base64"
            );
            let decoded = mv2r_core::util::decode_base64(s(&writes[0]["text"])).unwrap();
            assert_eq!(
                decoded,
                s(&exp["advJson"]),
                "case {} write content",
                c["id"]
            );
            let toasts = arr(&exp["toasts"]);
            if lang_only {
                assert!(toasts.is_empty());
                assert_eq!(exp["applied"], 0);
                assert!(arr(&exp["cleaned"]).is_empty());
            } else {
                assert_eq!(toasts.len(), 1);
                assert_eq!(
                    s(&toasts[0][0]),
                    i18n::tr_for("en", "toast_settings_saved", &[]),
                    "case {} toast",
                    c["id"]
                );
                assert_eq!(s(&toasts[0][1]), "success");
                assert_eq!(exp["applied"], 1);
                assert_eq!(exp["cleaned"], json!(["tab-settings"]));
            }
        } else {
            let key = res.error.expect("error key");
            assert!(arr(&exp["writes"]).is_empty());
            assert_eq!(exp["applied"], 0);
            assert!(arr(&exp["cleaned"]).is_empty());
            let toasts = arr(&exp["toasts"]);
            assert_eq!(toasts.len(), 1);
            assert_eq!(s(&toasts[0][0]), i18n::tr_for("en", key, &[]));
            assert_eq!(s(&toasts[0][1]), "error");
        }
    }
}

#[test]
fn state_resolve_checked_matches_js() {
    let f = state_fx();
    let default_adv = &f["defaultAdv"];
    let ctx = ConvertContext {
        hosts_file: Some(String::new()),
        ..ConvertContext::default()
    };
    let cases = arr(&f["resolveChecked"]);
    assert!(cases.len() >= 5);
    for c in cases {
        let uri = s(&c["uri"]);
        let got = state_flow::resolve_xray_config_checked(
            default_adv,
            &json!({}),
            uri,
            false,
            None,
            &ctx,
            "en",
        );
        let exp = &c["expected"];
        match got {
            Ok(cfg) => {
                assert_eq!(exp["ok"], true, "uri {uri:?}");
                assert_eq!(cfg, s(&exp["config"]), "config uri {uri:?}");
            }
            Err(err) => {
                assert_eq!(exp["ok"], false, "uri {uri:?}");
                assert_eq!(err, s(&exp["error"]), "error uri {uri:?}");
            }
        }
    }
}

#[test]
fn state_populate_edit_matches_js() {
    let f = state_fx();
    let cases = arr(&f["populateEdit"]);
    assert!(cases.len() >= 10);
    for c in cases {
        let protocol = s(&c["protocol"]);
        let is_new = c["isNew"].as_bool().unwrap();
        let details = node_modal::edit_modal_details(&c["node"], is_new);
        let plan = node_modal::populate_fields(&details, protocol, &c["options"]);
        let mut fields: Map<String, Value> = Map::new();
        for id in c["expected"]["fields"].as_object().unwrap().keys() {
            fields.insert(
                id.clone(),
                json!({"value": "", "checked": false, "display": ""}),
            );
        }
        let set_val = |fields: &mut Map<String, Value>, id: &str, v: &str| {
            if let Some(e) = fields.get_mut(id) {
                e["value"] = json!(v);
            }
        };
        let set_disp = |fields: &mut Map<String, Value>, id: &str, v: &str| {
            if let Some(e) = fields.get_mut(id) {
                e["display"] = json!(v);
            }
        };
        for (id, v) in plan["values"].as_object().unwrap() {
            if let Some(sv) = v.as_str() {
                set_val(&mut fields, id, sv);
            }
        }
        for (id, v) in plan["selects"].as_object().unwrap() {
            if let Some(sv) = v.as_str() {
                set_val(&mut fields, id, sv);
            }
        }
        for (id, v) in plan["checks"].as_object().unwrap() {
            if let Some(e) = fields.get_mut(id) {
                e["checked"] = json!(v.as_bool().unwrap_or(false));
            }
        }
        for (id, v) in plan["displays"].as_object().unwrap() {
            if let Some(sv) = v.as_str() {
                set_disp(&mut fields, id, sv);
            }
        }
        let net = plan["values"]["edit-network"].as_str().unwrap_or("");
        let sec = plan["values"]["edit-security"].as_str().unwrap_or("");
        let tcp = plan["values"]["edit-header-type"].as_str().unwrap_or("");
        let vis = node_modal::edit_visibility(net, sec, Some(protocol), tcp);
        for (id, v) in vis.as_object().unwrap() {
            if let Some(sv) = v.as_str() {
                set_disp(&mut fields, id, sv);
            }
        }
        let obfs = plan["values"]["edit-hy2-obfs-type"]
            .as_str()
            .unwrap_or("none");
        let hy2 = node_modal::hy2_obfs_visibility(obfs);
        for (id, v) in hy2.as_object().unwrap() {
            if let Some(sv) = v.as_str() {
                set_disp(&mut fields, id, sv);
            }
        }
        for (id, exp_f) in c["expected"]["fields"].as_object().unwrap() {
            let got_f = fields
                .get(id)
                .unwrap_or_else(|| panic!("missing field {id}"));
            assert_eq!(got_f, exp_f, "populateEdit {} field {id}", c["id"]);
        }
        let title = if is_new {
            Some("modal_edit_title")
        } else {
            None
        };
        assert_eq!(
            c["expected"]["titleI18n"].as_str(),
            title,
            "populateEdit {} title",
            c["id"]
        );
    }
}

#[test]
fn node_modal_collect_edit_form_matches_js() {
    let f = main_fx();
    let cases = arr(&f["editCollect"]);
    assert!(cases.len() >= 10);
    for c in cases {
        let d = node_modal::collect_edit_form_data(&c["inputs"], c["protocol"].as_str());
        let exp = c["expected"].as_object().unwrap();
        for (k, v) in exp {
            assert_eq!(d.get(k), Some(v), "editCollect {} key {}", c["id"], k);
        }
    }
}
