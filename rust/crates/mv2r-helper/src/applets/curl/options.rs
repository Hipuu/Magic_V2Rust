//! Command-line parsing for the `curl` applet.
//!
//! Supported options are parsed strictly: an unknown option, a missing
//! parameter or a malformed value fails with curl's option-error exit code 2
//! instead of being ignored.

use std::time::Duration;

/// Default User-Agent, matching curl's own `curl/8.x` prefix and the
/// Android `HttpBridge` replacement.
pub const DEFAULT_USER_AGENT: &str = "curl/8.5.0";

/// Allowed URL schemes (`--proto`, `--proto-redir`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtoSet {
    pub http: bool,
    pub https: bool,
}

impl Default for ProtoSet {
    fn default() -> Self {
        Self {
            http: true,
            https: true,
        }
    }
}

impl ProtoSet {
    pub fn allows(&self, scheme: &str) -> bool {
        match scheme {
            "http" => self.http,
            "https" => self.https,
            _ => false,
        }
    }
}

/// One `-H/--header` argument. `value == None` removes the header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderArg {
    pub name: String,
    pub value: Option<String>,
}

/// How `-d/--data*` interprets its argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataKind {
    /// `-d` / `--data`: `@file` reads the file and strips CR/LF.
    Data,
    /// `--data-raw`: literal (no `@file` handling).
    Raw,
    /// `--data-binary`: `@file` reads the raw bytes.
    Binary,
    /// `--data-urlencode`: URL-encodes content / file contents.
    UrlEncode,
}

/// Parsed command line.
#[derive(Clone, Debug)]
pub struct Options {
    pub urls: Vec<String>,
    pub outputs: Vec<String>,
    pub silent: bool,
    pub show_error: bool,
    pub fail: bool,
    pub fail_with_body: bool,
    pub location: bool,
    pub max_redirs: i64,
    pub max_time: Option<Duration>,
    pub connect_timeout: Option<Duration>,
    pub user_agent: Option<String>,
    pub headers: Vec<HeaderArg>,
    pub warnings: Vec<String>,
    pub write_out: Option<String>,
    pub max_filesize: Option<u64>,
    pub proto: ProtoSet,
    pub proto_redir: ProtoSet,
    pub cacert: Option<String>,
    pub capath: Option<String>,
    pub doh_url: Option<String>,
    pub insecure: bool,
    pub proxy: Option<String>,
    pub head: bool,
    pub compressed: bool,
    pub data: Vec<Vec<u8>>,
    pub method: Option<String>,
    pub user: Option<String>,
    pub version: bool,
    pub help: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            urls: Vec::new(),
            outputs: Vec::new(),
            silent: false,
            show_error: false,
            fail: false,
            fail_with_body: false,
            location: false,
            max_redirs: 50,
            max_time: None,
            connect_timeout: None,
            user_agent: None,
            headers: Vec::new(),
            warnings: Vec::new(),
            write_out: None,
            max_filesize: None,
            proto: ProtoSet::default(),
            proto_redir: ProtoSet::default(),
            cacert: None,
            capath: None,
            doh_url: None,
            insecure: false,
            proxy: None,
            head: false,
            compressed: false,
            data: Vec::new(),
            method: None,
            user: None,
            version: false,
            help: false,
        }
    }
}

/// A fatal command-line error (curl prints it to stderr and exits `code`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliError {
    pub code: i32,
    pub message: String,
    pub show_help: bool,
}

impl CliError {
    fn option(name: &str, reason: &str) -> Self {
        Self {
            code: 2,
            message: format!("curl: option {name}: {reason}"),
            show_help: true,
        }
    }

    fn other(code: i32, message: String) -> Self {
        Self {
            code,
            message,
            show_help: false,
        }
    }
}

/// Parses `args` where `args[0]` is the applet name (`curl`).
pub fn parse_args(args: &[String]) -> Result<Options, CliError> {
    let mut p = Parser {
        args: args.iter().skip(1).cloned().collect(),
        pos: 0,
        opts: Options::default(),
    };
    p.parse()?;
    Ok(p.opts)
}

struct Parser {
    args: Vec<String>,
    pos: usize,
    opts: Options,
}

impl Parser {
    fn parse(&mut self) -> Result<(), CliError> {
        let mut end_of_options = false;
        while self.pos < self.args.len() {
            let arg = self.args[self.pos].clone();
            self.pos += 1;
            if end_of_options || arg == "-" || !arg.starts_with('-') {
                self.opts.urls.push(arg);
                continue;
            }
            if arg == "--" {
                end_of_options = true;
                continue;
            }
            if let Some(long) = arg.strip_prefix("--") {
                let (name, inline) = match long.split_once('=') {
                    Some((n, v)) => (n.to_string(), Some(v.to_string())),
                    None => (long.to_string(), None),
                };
                self.parse_long(&name, inline)?;
                continue;
            }
            // Short option cluster: -sSL, -m0.5, -o file, ...
            let chars: Vec<char> = arg[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                let c = chars[j];
                j += 1;
                let takes_value = matches!(c, 'm' | 'A' | 'H' | 'o' | 'w' | 'X' | 'd' | 'u' | 'x');
                let attached = if takes_value {
                    if j < chars.len() {
                        let rest: String = chars[j..].iter().collect();
                        j = chars.len();
                        Some(rest)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let short = format!("-{c}");
                match c {
                    's' => self.opts.silent = true,
                    'S' => self.opts.show_error = true,
                    'f' => self.opts.fail = true,
                    'L' => self.opts.location = true,
                    'I' => self.opts.head = true,
                    'k' => self.opts.insecure = true,
                    'q' => {} // no .curlrc exists to disable
                    'V' => self.opts.version = true,
                    'h' => self.opts.help = true,
                    'm' => {
                        let v = self.value(&short, attached)?;
                        self.set_max_time(&short, &v, true)?;
                    }
                    'A' => {
                        let v = self.value(&short, attached)?;
                        self.opts.user_agent = Some(v);
                    }
                    'H' => {
                        let v = self.value(&short, attached)?;
                        self.add_header(&v);
                    }
                    'o' => {
                        let v = self.value(&short, attached)?;
                        self.opts.outputs.push(v);
                    }
                    'w' => {
                        let v = self.value(&short, attached)?;
                        self.set_write_out(&short, v)?;
                    }
                    'X' => {
                        let v = self.value(&short, attached)?;
                        self.set_method(&short, v)?;
                    }
                    'd' => {
                        let v = self.value(&short, attached)?;
                        self.push_data(&short, DataKind::Data, v)?;
                    }
                    'u' => {
                        let v = self.value(&short, attached)?;
                        self.opts.user = Some(v);
                    }
                    'x' => {
                        let v = self.value(&short, attached)?;
                        self.set_proxy(&short, v, None)?;
                    }
                    _ => return Err(CliError::option(&short, "is unknown")),
                }
            }
        }
        Ok(())
    }

    fn value(&mut self, opt: &str, attached: Option<String>) -> Result<String, CliError> {
        if let Some(v) = attached {
            return Ok(v);
        }
        if self.pos < self.args.len() {
            let v = self.args[self.pos].clone();
            self.pos += 1;
            Ok(v)
        } else {
            Err(CliError::option(opt, "requires parameter"))
        }
    }

    fn parse_long(&mut self, name: &str, inline: Option<String>) -> Result<(), CliError> {
        let opt = format!("--{name}");
        let no_arg = |inline: &Option<String>| -> Result<(), CliError> {
            if inline.is_some() {
                Err(CliError::option(&opt, "does not allow a parameter"))
            } else {
                Ok(())
            }
        };
        match name {
            "silent" => {
                no_arg(&inline)?;
                self.opts.silent = true;
            }
            "show-error" => {
                no_arg(&inline)?;
                self.opts.show_error = true;
            }
            "fail" => {
                no_arg(&inline)?;
                self.opts.fail = true;
            }
            "fail-with-body" => {
                no_arg(&inline)?;
                self.opts.fail_with_body = true;
            }
            "location" => {
                no_arg(&inline)?;
                self.opts.location = true;
            }
            "head" => {
                no_arg(&inline)?;
                self.opts.head = true;
            }
            "insecure" => {
                no_arg(&inline)?;
                self.opts.insecure = true;
            }
            "compressed" => {
                no_arg(&inline)?;
                self.opts.compressed = true;
            }
            "version" => {
                no_arg(&inline)?;
                self.opts.version = true;
            }
            "help" => {
                no_arg(&inline)?;
                self.opts.help = true;
            }
            "disable" | "no-progress-meter" => {
                no_arg(&inline)?;
            }
            "max-time" => {
                let v = self.value(&opt, inline)?;
                self.set_max_time(&opt, &v, true)?;
            }
            "connect-timeout" => {
                let v = self.value(&opt, inline)?;
                self.set_max_time(&opt, &v, false)?;
            }
            "max-redirs" => {
                let v = self.value(&opt, inline)?;
                self.set_max_redirs(&opt, &v)?;
            }
            "max-filesize" => {
                let v = self.value(&opt, inline)?;
                self.set_max_filesize(&opt, &v)?;
            }
            "user-agent" => {
                let v = self.value(&opt, inline)?;
                self.opts.user_agent = Some(v);
            }
            "header" => {
                let v = self.value(&opt, inline)?;
                self.add_header(&v);
            }
            "output" => {
                let v = self.value(&opt, inline)?;
                self.opts.outputs.push(v);
            }
            "write-out" => {
                let v = self.value(&opt, inline)?;
                self.set_write_out(&opt, v)?;
            }
            "proto" => {
                let v = self.value(&opt, inline)?;
                self.opts.proto = parse_proto(&opt, &v, self.opts.proto)?;
            }
            "proto-redir" => {
                let v = self.value(&opt, inline)?;
                self.opts.proto_redir = parse_proto(&opt, &v, self.opts.proto_redir)?;
            }
            "cacert" => {
                self.opts.cacert = Some(self.value(&opt, inline)?);
            }
            "capath" => {
                self.opts.capath = Some(self.value(&opt, inline)?);
            }
            "doh-url" => {
                let v = self.value(&opt, inline)?;
                let lower = v.to_ascii_lowercase();
                if !lower.starts_with("http://") && !lower.starts_with("https://") {
                    return Err(CliError::option(
                        &opt,
                        "only http:// and https:// DoH URLs are supported in this build",
                    ));
                }
                if ureq::http::Uri::try_from(v.as_str()).is_err() {
                    return Err(CliError::option(&opt, "invalid DoH URL"));
                }
                self.opts.doh_url = Some(v);
            }
            "socks5" => {
                let v = self.value(&opt, inline)?;
                self.set_proxy(&opt, v, Some("socks5"))?;
            }
            "socks5-hostname" => {
                let v = self.value(&opt, inline)?;
                self.set_proxy(&opt, v, Some("socks5h"))?;
            }
            "proxy" => {
                let v = self.value(&opt, inline)?;
                self.set_proxy(&opt, v, None)?;
            }
            "data" => {
                let v = self.value(&opt, inline)?;
                self.push_data(&opt, DataKind::Data, v)?;
            }
            "data-raw" => {
                let v = self.value(&opt, inline)?;
                self.push_data(&opt, DataKind::Raw, v)?;
            }
            "data-binary" => {
                let v = self.value(&opt, inline)?;
                self.push_data(&opt, DataKind::Binary, v)?;
            }
            "data-urlencode" => {
                let v = self.value(&opt, inline)?;
                self.push_data(&opt, DataKind::UrlEncode, v)?;
            }
            "request" => {
                let v = self.value(&opt, inline)?;
                self.set_method(&opt, v)?;
            }
            "user" => {
                self.opts.user = Some(self.value(&opt, inline)?);
            }
            "url" => {
                let v = self.value(&opt, inline)?;
                self.opts.urls.push(v);
            }
            _ => return Err(CliError::option(&opt, "is unknown")),
        }
        Ok(())
    }

    fn set_max_time(&mut self, opt: &str, raw: &str, global: bool) -> Result<(), CliError> {
        let secs: f64 = raw
            .trim()
            .parse()
            .map_err(|_| CliError::option(opt, "expected a proper numerical parameter"))?;
        if !secs.is_finite() || secs < 0.0 {
            return Err(CliError::option(
                opt,
                "expected a proper numerical parameter",
            ));
        }
        let d = if secs == 0.0 {
            None
        } else {
            Some(
                Duration::try_from_secs_f64(secs)
                    .map_err(|_| CliError::option(opt, "expected a proper numerical parameter"))?,
            )
        };
        if global {
            self.opts.max_time = d;
        } else {
            self.opts.connect_timeout = d;
        }
        Ok(())
    }

    fn set_max_redirs(&mut self, opt: &str, raw: &str) -> Result<(), CliError> {
        let n: i64 = raw
            .trim()
            .parse()
            .map_err(|_| CliError::option(opt, "expected a proper numerical parameter"))?;
        self.opts.max_redirs = n;
        Ok(())
    }

    fn set_max_filesize(&mut self, opt: &str, raw: &str) -> Result<(), CliError> {
        let n: u64 = raw
            .trim()
            .parse()
            .map_err(|_| CliError::option(opt, "expected a proper numerical parameter"))?;
        self.opts.max_filesize = if n == 0 { None } else { Some(n) };
        Ok(())
    }

    fn set_method(&mut self, opt: &str, raw: String) -> Result<(), CliError> {
        if ureq::http::Method::from_bytes(raw.as_bytes()).is_err() {
            return Err(CliError::option(opt, "expected a proper method name"));
        }
        self.opts.method = Some(raw);
        Ok(())
    }

    fn set_write_out(&mut self, _opt: &str, raw: String) -> Result<(), CliError> {
        let format = if let Some(path) = raw.strip_prefix('@') {
            std::fs::read_to_string(path).map_err(|_| {
                CliError::other(
                    26,
                    format!(
                        "curl: (26) Failed to open/read local data from file/application: {path}"
                    ),
                )
            })?
        } else {
            raw
        };
        self.opts.write_out = Some(format);
        Ok(())
    }

    fn set_proxy(
        &mut self,
        opt: &str,
        raw: String,
        forced_scheme: Option<&str>,
    ) -> Result<(), CliError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CliError::option(opt, "expected a proper parameter"));
        }
        let canonical = match forced_scheme {
            Some(scheme) => {
                if let Some((given, _)) = trimmed.split_once("://") {
                    let given_lower = given.to_ascii_lowercase();
                    if given_lower != "socks5" && given_lower != "socks5h" {
                        return Err(CliError::option(
                            opt,
                            &format!("unsupported proxy scheme \"{given}\" in this build"),
                        ));
                    }
                    let _ = scheme;
                    trimmed.to_string()
                } else {
                    format!("{scheme}://{trimmed}")
                }
            }
            None => {
                if let Some((given, _)) = trimmed.split_once("://") {
                    let given_lower = given.to_ascii_lowercase();
                    if !matches!(
                        given_lower.as_str(),
                        "socks5" | "socks5h" | "http" | "https"
                    ) {
                        return Err(CliError::option(
                            opt,
                            &format!("unsupported proxy scheme \"{given}\" in this build"),
                        ));
                    }
                    trimmed.to_string()
                } else {
                    format!("http://{trimmed}")
                }
            }
        };
        let canonical = match canonical.split_once("://") {
            Some((scheme, rest)) => format!("{}://{rest}", scheme.to_ascii_lowercase()),
            None => canonical,
        };
        if ureq::Proxy::new(&canonical).is_err() {
            return Err(CliError::option(opt, "invalid proxy URL"));
        }
        self.opts.proxy = Some(canonical);
        Ok(())
    }

    fn add_header(&mut self, raw: &str) {
        let Some((name, value)) = raw.split_once(':') else {
            self.opts.warnings.push(format!(
                "Warning: The provided HTTP header '{raw}' does not look like a header?"
            ));
            return;
        };
        let name = name.trim();
        let Ok(header_name) = ureq::http::header::HeaderName::from_bytes(name.as_bytes()) else {
            self.opts.warnings.push(format!(
                "Warning: The provided HTTP header '{raw}' does not look like a header?"
            ));
            return;
        };
        let value = value.trim();
        if value.is_empty() {
            self.opts.headers.push(HeaderArg {
                name: header_name.as_str().to_string(),
                value: None,
            });
        } else {
            if ureq::http::header::HeaderValue::from_str(value).is_err() {
                self.opts.warnings.push(format!(
                    "Warning: The provided HTTP header '{raw}' does not look like a header?"
                ));
                return;
            }
            self.opts.headers.push(HeaderArg {
                name: header_name.as_str().to_string(),
                value: Some(value.to_string()),
            });
        }
    }

    fn read_local_data(path: &str, opt: &str) -> Result<Vec<u8>, CliError> {
        let _ = opt;
        if path == "-" {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut std::io::stdin(), &mut buf).map_err(|_| {
                CliError::other(
                    26,
                    "curl: (26) Failed to open/read local data from file/application".to_string(),
                )
            })?;
            return Ok(buf);
        }
        std::fs::read(path).map_err(|_| {
            CliError::other(
                26,
                format!("curl: (26) Failed to open/read local data from file/application: {path}"),
            )
        })
    }

    fn push_data(&mut self, opt: &str, kind: DataKind, raw: String) -> Result<(), CliError> {
        let bytes = match kind {
            DataKind::Raw => raw.into_bytes(),
            DataKind::Data => {
                if let Some(path) = raw.strip_prefix('@') {
                    let mut data = Self::read_local_data(path, opt)?;
                    data.retain(|&b| b != b'\r' && b != b'\n');
                    data
                } else {
                    raw.into_bytes()
                }
            }
            DataKind::Binary => {
                if let Some(path) = raw.strip_prefix('@') {
                    Self::read_local_data(path, opt)?
                } else {
                    raw.into_bytes()
                }
            }
            DataKind::UrlEncode => return self.push_data_urlencode(raw),
        };
        self.opts.data.push(bytes);
        Ok(())
    }

    /// `--data-urlencode` forms: `content`, `=content`, `name=content`,
    /// `@filename`, `name@filename`.
    fn push_data_urlencode(&mut self, raw: String) -> Result<(), CliError> {
        let encoded = if let Some(path) = raw.strip_prefix('@') {
            let data = Self::read_local_data(path, "--data-urlencode")?;
            urlencode_bytes(&data)
        } else if let Some((name, content)) = raw.split_once('=') {
            format!("{name}={}", urlencode_bytes(content.as_bytes()))
        } else if let Some((name, path)) = raw.split_once('@') {
            let data = Self::read_local_data(path, "--data-urlencode")?;
            format!("{name}={}", urlencode_bytes(&data))
        } else {
            urlencode_bytes(raw.as_bytes())
        };
        self.opts.data.push(encoded.into_bytes());
        Ok(())
    }
}

fn urlencode_bytes(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(data.len() * 3);
    for &b in data {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Parses curl's `--proto` / `--proto-redir` list syntax (`=http,https`,
/// `-all,+https`, ...). Only `http` and `https` are supported by this applet;
/// requesting any other protocol is an explicit option error rather than
/// being silently ignored.
pub fn parse_proto(opt: &str, value: &str, mut set: ProtoSet) -> Result<ProtoSet, CliError> {
    if value.is_empty() {
        return Err(CliError::option(opt, "expected a proper parameter"));
    }
    for token in value.split(',') {
        if token.is_empty() {
            return Err(CliError::option(opt, "expected a proper parameter"));
        }
        let (modifier, rest) = match token.as_bytes()[0] {
            b'=' => ('=', &token[1..]),
            b'+' => ('+', &token[1..]),
            b'-' => ('-', &token[1..]),
            _ => ('+', token),
        };
        if rest.is_empty() {
            return Err(CliError::option(opt, "expected a proper parameter"));
        }
        if modifier == '=' {
            set.http = false;
            set.https = false;
        }
        let name = rest.to_ascii_lowercase();
        let apply = |set: &mut ProtoSet, on: bool| match name.as_str() {
            "all" | "http,https" => {
                set.http = on;
                set.https = on;
            }
            "http" => set.http = on,
            "https" => set.https = on,
            _ => {}
        };
        if !matches!(name.as_str(), "all" | "http" | "https") {
            if modifier == '-' {
                // Removing a protocol this build never supported is a no-op.
                continue;
            }
            return Err(CliError::option(
                opt,
                &format!("unsupported protocol \"{rest}\" in this build"),
            ));
        }
        apply(&mut set, modifier != '-');
    }
    Ok(set)
}
