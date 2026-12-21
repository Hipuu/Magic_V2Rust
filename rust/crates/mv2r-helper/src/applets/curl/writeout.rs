//! `-w/--write-out` formatting.
//!
//! Supports the variables the daemon and scripts rely on (`%{http_code}`,
//! `%{size_download}`, `%{time_total}`, ...) plus a few cheap extras. Unknown
//! variables produce curl's warning and expand to nothing.

/// Everything `-w` can observe about one transfer.
#[derive(Clone, Debug, Default)]
pub struct TransferStats {
    pub status: Option<u16>,
    pub exit_code: i32,
    pub size_download: u64,
    pub size_upload: u64,
    pub size_header: u64,
    pub time_total: f64,
    pub time_starttransfer: f64,
    pub url_effective: String,
    pub num_redirects: u32,
    pub content_type: String,
    pub http_version: String,
    pub scheme: String,
    pub headers: Vec<(String, String)>,
    pub error_msg: String,
}

impl TransferStats {
    fn header_value(&self, name: &str) -> String {
        let wanted = name.to_ascii_lowercase();
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case(&wanted) {
                return v.clone();
            }
        }
        String::new()
    }

    fn variable(&self, name: &str) -> Option<String> {
        Some(match name {
            "http_code" | "response_code" => format!("{:03}", self.status.unwrap_or(0)),
            "size_download" => self.size_download.to_string(),
            "size_upload" => self.size_upload.to_string(),
            "size_header" => self.size_header.to_string(),
            "time_total" => format!("{:.6}", self.time_total),
            "time_starttransfer" => format!("{:.6}", self.time_starttransfer),
            "url_effective" => self.url_effective.clone(),
            "num_redirects" => self.num_redirects.to_string(),
            "content_type" => self.content_type.clone(),
            "http_version" => self.http_version.clone(),
            "scheme" => self.scheme.clone(),
            "exitcode" => self.exit_code.to_string(),
            "errormsg" => self.error_msg.clone(),
            "speed_download" => {
                let speed = if self.time_total > 0.0 {
                    self.size_download as f64 / self.time_total
                } else {
                    0.0
                };
                (speed as u64).to_string()
            }
            _ => return None,
        })
    }
}

/// Expands a `--write-out` format string. Unknown `%{var}` names are appended
/// to `warnings` (formatted like curl's own warning) and expand to nothing.
pub fn expand_write_out(fmt: &str, st: &TransferStats, warnings: &mut Vec<String>) -> String {
    let chars: Vec<char> = fmt.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            match chars[i + 1] {
                'n' => {
                    out.push('\n');
                    i += 2;
                    continue;
                }
                'r' => {
                    out.push('\r');
                    i += 2;
                    continue;
                }
                't' => {
                    out.push('\t');
                    i += 2;
                    continue;
                }
                '\\' => {
                    out.push('\\');
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        if c != '%' {
            out.push(c);
            i += 1;
            continue;
        }
        if i + 1 >= chars.len() {
            out.push('%');
            i += 1;
            continue;
        }
        if chars[i + 1] == '%' {
            out.push('%');
            i += 2;
            continue;
        }
        if chars[i + 1] == '{' {
            if let Some(rel_end) = chars[i + 2..].iter().position(|&x| x == '}') {
                let end = i + 2 + rel_end;
                let name: String = chars[i + 2..end].iter().collect();
                match st.variable(&name) {
                    Some(v) => out.push_str(&v),
                    None => warnings.push(format!("curl: unknown --write-out variable: '{name}'")),
                }
                i = end + 1;
                continue;
            }
        }
        if chars[i..].starts_with(&['%', 'h', 'e', 'a', 'd', 'e', 'r', '{']) {
            if let Some(rel_end) = chars[i + 7..].iter().position(|&x| x == '}') {
                let end = i + 7 + rel_end;
                let name: String = chars[i + 7..end].iter().collect();
                out.push_str(&st.header_value(&name));
                i = end + 1;
                continue;
            }
        }
        out.push('%');
        i += 1;
    }
    out
}
