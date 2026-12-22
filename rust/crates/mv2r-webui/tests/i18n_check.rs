//! Rust replacement for the old CI `check-i18n.js`: every `data-i18n` /
//! `data-i18n-placeholder` key used by the shipped `index.html` must be
//! defined in every language table of `data/i18n.json` (and the language
//! tables must agree on their key sets).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn attribute_keys(html: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for attr in ["data-i18n=\"", "data-i18n-placeholder=\""] {
        let mut rest = html;
        while let Some(pos) = rest.find(attr) {
            rest = &rest[pos + attr.len()..];
            let Some(end) = rest.find('"') else { break };
            let key = &rest[..end];
            if !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                keys.insert(key.to_string());
            }
            rest = &rest[end + 1..];
        }
    }
    keys
}

#[test]
fn shipped_index_i18n_keys_exist_in_every_language() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let html_path = repo.join("app/src/main/assets/webroot/index.html");
    let html = fs::read_to_string(&html_path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", html_path.display()));
    let used = attribute_keys(&html);
    assert!(
        used.len() > 100,
        "expected many data-i18n keys in index.html, found {}",
        used.len()
    );

    let tables: serde_json::Value =
        serde_json::from_str(include_str!("../data/i18n.json")).expect("parse data/i18n.json");
    let langs = tables
        .as_object()
        .expect("i18n.json must be an object keyed by language");
    assert!(!langs.is_empty());

    let mut problems = Vec::new();
    for key in &used {
        let missing: Vec<&str> = langs
            .iter()
            .filter(|(_, table)| !table.get(key).is_some_and(|v| v.is_string()))
            .map(|(lang, _)| lang.as_str())
            .collect();
        if !missing.is_empty() {
            problems.push(format!("key {key:?} missing in: {}", missing.join(", ")));
        }
    }
    assert!(
        problems.is_empty(),
        "i18n keys used in index.html are missing:\n{}",
        problems.join("\n")
    );

    // Every language table should carry the same key set as English.
    let english: BTreeSet<&str> = langs["en"]
        .as_object()
        .expect("en table")
        .keys()
        .map(String::as_str)
        .collect();
    for (lang, table) in langs {
        let keys: BTreeSet<&str> = table
            .as_object()
            .unwrap_or_else(|| panic!("language {lang} must be an object"))
            .keys()
            .map(String::as_str)
            .collect();
        let missing: Vec<&&str> = english.difference(&keys).collect();
        let extra: Vec<&&str> = keys.difference(&english).collect();
        assert!(
            missing.is_empty() && extra.is_empty(),
            "language {lang} key set differs from en: missing {missing:?}, extra {extra:?}"
        );
    }
}
