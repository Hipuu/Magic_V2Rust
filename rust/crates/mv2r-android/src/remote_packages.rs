//! Pure logic of `RemotePackages.java`: installed apps for the remote WebUI
//! (`ksu.listPackages` / `ksu.getPackagesInfo` / `ksu://icon/`).
//!
//! The system context reflection (`ActivityThread.systemMain()`), the
//! `PackageManager` queries and the 96x96 PNG icon rendering stay platform
//! glue; the JSON shape, label fallback and icon constants live here.
//!
//! `list()` returns a JSON array of
//! `{packageName, appLabel, versionName, versionCode, isSystem, uid}`
//! (`"[]"` when the packages cannot be read); entries with a null
//! `ApplicationInfo` or a null package name are skipped; a label that throws
//! falls back to the package name; null version names become `""`.

use crate::org_json;
use serde_json::{Map, Value};

/// `RemotePackages.ICON_PX`: launcher icons are rendered at 96x96 ARGB_8888
/// and PNG-compressed (`Bitmap.CompressFormat.PNG`, quality 100).
pub const ICON_PX: i32 = 96;
/// PNG compression quality passed to `Bitmap.compress`.
pub const ICON_PNG_QUALITY: i32 = 100;

/// One `PackageInfo` + `ApplicationInfo` row as read by `RemotePackages.list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemotePackage {
    /// `PackageInfo.packageName`; `None` skips the entry.
    pub package_name: Option<String>,
    /// `PackageInfo.applicationInfo != null`.
    pub has_application_info: bool,
    /// Result of `String.valueOf(ai.loadLabel(pm))`; `Err(())` = RuntimeException
    /// -> falls back to the package name.
    pub label: Result<String, ()>,
    pub version_name: Option<String>,
    pub version_code: i64,
    pub is_system: bool,
    pub uid: i64,
}

/// Platform access for `RemotePackages.list`: `context()` reflection +
/// `getInstalledPackages(0)`; `None` = ReflectiveOperationException /
/// RuntimeException (an empty list is returned).
pub trait PackagesHost {
    fn installed_packages(&mut self) -> Option<Vec<RemotePackage>>;
}

/// Converts the `PackageInfo` rows to the JSON array text of `list()`.
pub fn list_from_entries(entries: &[RemotePackage]) -> String {
    let mut out: Vec<Value> = Vec::new();
    for p in entries {
        if !p.has_application_info {
            continue;
        }
        let Some(pkg) = &p.package_name else {
            continue;
        };
        let label = match &p.label {
            Ok(l) => l.clone(),
            Err(()) => pkg.clone(),
        };
        let mut o = Map::new();
        o.insert("packageName".into(), Value::String(pkg.clone()));
        o.insert("appLabel".into(), Value::String(label));
        o.insert(
            "versionName".into(),
            Value::String(p.version_name.clone().unwrap_or_default()),
        );
        o.insert("versionCode".into(), Value::from(p.version_code));
        o.insert("isSystem".into(), Value::Bool(p.is_system));
        o.insert("uid".into(), Value::from(p.uid));
        out.push(Value::Object(o));
    }
    org_json::to_string(&Value::Array(out))
}

/// `RemotePackages.list()` over [`PackagesHost`]: `"[]"` when the host throws.
pub fn list(host: &mut dyn PackagesHost) -> String {
    match host.installed_packages() {
        Some(entries) => list_from_entries(&entries),
        None => "[]".to_string(),
    }
}

/// The bounds `Canvas`/`Drawable` get for an icon: `(0, 0, ICON_PX, ICON_PX)`.
pub fn icon_bounds() -> (i32, i32, i32, i32) {
    (0, 0, ICON_PX, ICON_PX)
}

/// `RemotePackages.icon(pkg)` result handling: a failed lookup / drawing /
/// compression gives `None` (the caller answers 404/no icon); `Ok(bytes)`
/// is the PNG payload.
pub fn icon_result(result: Result<Vec<u8>, ()>) -> Option<Vec<u8>> {
    result.ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: Option<&str>, label: Result<&str, ()>) -> RemotePackage {
        RemotePackage {
            package_name: name.map(str::to_string),
            has_application_info: true,
            label: label.map(str::to_string),
            version_name: Some("1.2".into()),
            version_code: 42,
            is_system: false,
            uid: 10001,
        }
    }

    #[test]
    fn list_shape_skip_and_fallbacks() {
        let entries = vec![
            RemotePackage {
                package_name: Some("com.a".into()),
                has_application_info: true,
                label: Ok("App A".into()),
                version_name: None,
                version_code: 7,
                is_system: true,
                uid: 1000,
            },
            // label RuntimeException -> package name
            pkg(Some("com.b"), Err(())),
            // null packageName -> skipped
            pkg(None, Ok("X")),
            // null applicationInfo -> skipped
            RemotePackage {
                has_application_info: false,
                ..pkg(Some("com.c"), Ok("C"))
            },
            pkg(Some("com.d"), Ok("")),
        ];
        assert_eq!(
            list_from_entries(&entries),
            r#"[{"packageName":"com.a","appLabel":"App A","versionName":"","versionCode":7,"isSystem":true,"uid":1000},{"packageName":"com.b","appLabel":"com.b","versionName":"1.2","versionCode":42,"isSystem":false,"uid":10001},{"packageName":"com.d","appLabel":"","versionName":"1.2","versionCode":42,"isSystem":false,"uid":10001}]"#
        );
        assert_eq!(list_from_entries(&[]), "[]");
    }

    struct FakeHost(Option<Vec<RemotePackage>>);
    impl PackagesHost for FakeHost {
        fn installed_packages(&mut self) -> Option<Vec<RemotePackage>> {
            self.0.take()
        }
    }

    #[test]
    fn list_host_failure_gives_empty_array() {
        assert_eq!(list(&mut FakeHost(None)), "[]");
        assert_eq!(
            list(&mut FakeHost(Some(vec![pkg(Some("com.a"), Ok("A"))]))),
            r#"[{"packageName":"com.a","appLabel":"A","versionName":"1.2","versionCode":42,"isSystem":false,"uid":10001}]"#
        );
    }

    #[test]
    fn icon_constants_and_result() {
        assert_eq!(ICON_PX, 96);
        assert_eq!(ICON_PNG_QUALITY, 100);
        assert_eq!(icon_bounds(), (0, 0, 96, 96));
        assert_eq!(icon_result(Ok(vec![1, 2, 3])), Some(vec![1, 2, 3]));
        assert_eq!(icon_result(Err(())), None);
    }
}
