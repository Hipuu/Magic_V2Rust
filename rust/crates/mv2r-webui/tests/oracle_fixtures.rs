//! Oracle fixtures for the ported WebUI modules.
//!
//! `rust/tools/webui-oracle.mjs` evaluates the reference JS files in
//! `app/src/main/assets/webroot/` in Node and writes the golden files under
//! `tests/fixtures/`. These tests replay every fixture against the pure Rust
//! implementations (host build, no WASM needed).

use mv2r_core::util::{js_to_string, to_js_json, truthy};
use mv2r_webui::exportlogs::{self, Session};
use mv2r_webui::settingsio;
use mv2r_webui::{appsettings, i18n, theme, updatecheck};
use serde_json::{json, Map, Value};

fn fixture(name: &str) -> Value {
    let text = match name {
        "i18n" => include_str!("fixtures/i18n.json"),
        "updatecheck" => include_str!("fixtures/updatecheck.json"),
        "exportlogs" => include_str!("fixtures/exportlogs.json"),
        "settingsio" => include_str!("fixtures/settingsio.json"),
        "theme" => include_str!("fixtures/theme.json"),
        "appsettings" => include_str!("fixtures/appsettings.json"),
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
