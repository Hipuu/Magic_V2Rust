//! Protocol logic of `UidLookupServer.java`: the non-root helper that answers
//! xray's "which app owns this connection?" questions over an abstract unix
//! socket (`MV_UID_SOCK`).
//!
//! Wire format (one request line, one reply line, ASCII):
//!
//! ```text
//! request : tcp|udp SRC_IP SRC_PORT DST_IP DST_PORT
//! reply   : UID            (-1 = the system does not know the socket)
//!         | err MESSAGE
//! ```
//!
//! The socket server (`LocalServerSocket`, peer credentials via
//! `LocalSocket.getPeerCredentials()`) and `ConnectivityManager
//! .getConnectionOwnerUid` stay platform glue: [`handle_request`] takes the
//! peer check result and an owner-lookup callback. Error wording, the
//! single-space split of Java's `String.split(" ")`, the numeric-only address
//! check and the API-level gate are reproduced.

/// Abstract socket name prefix: `mv-uid-<pid>-<nanoTime>`.
pub const SOCKET_PREFIX: &str = "mv-uid-";
/// `OsConstants.IPPROTO_TCP` / `IPPROTO_UDP`.
pub const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_UDP: i32 = 17;
/// `Build.VERSION_CODES.Q` (Android 10): first release with
/// `getConnectionOwnerUid`.
pub const MIN_SDK_FOR_LOOKUP: i32 = 29;
/// `LocalSocket.setSoTimeout(2000)`.
pub const READ_TIMEOUT_MS: u64 = 2000;

/// `UidLookupServer` constructor socket name.
pub fn socket_name(pid: i32, nano_time: i64) -> String {
    format!("{SOCKET_PREFIX}{pid}-{nano_time}")
}

/// A parsed lookup request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupRequest {
    pub proto: i32,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
}

/// Why a request line was rejected (the reply is `err <text>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestError {
    EmptyRequest,
    NeedsAndroid10,
    BadRequest,
    BadProtocol,
    BadAddress,
    /// Java exception simple name from `InetAddress.getByName` / port
    /// parsing / `InetSocketAddress` (e.g. `UnknownHostException`,
    /// `NumberFormatException`, `IllegalArgumentException`).
    Exception(&'static str),
}

impl RequestError {
    /// The message part after `err `.
    pub fn message(&self) -> &str {
        match self {
            RequestError::EmptyRequest => "empty request",
            RequestError::NeedsAndroid10 => "needs Android 10",
            RequestError::BadRequest => "bad request",
            RequestError::BadProtocol => "bad protocol",
            RequestError::BadAddress => "bad address",
            RequestError::Exception(name) => name,
        }
    }
}

/// `UidLookupServer.isNumeric`: non-empty and only `:`, `.` or a hex digit.
pub fn is_numeric(a: &str) -> bool {
    !a.is_empty()
        && a.chars()
            .all(|c| c == ':' || c == '.' || c.is_ascii_hexdigit())
}

fn parse_port(text: &str) -> Result<u16, RequestError> {
    // Integer.parseInt: optional sign, decimal digits, i32 range.
    let parsed: i32 = text
        .parse()
        .map_err(|_| RequestError::Exception("NumberFormatException"))?;
    // InetSocketAddress(InetAddress, port) checks 0..=65535 -> IllegalArgumentException.
    u16::try_from(parsed).map_err(|_| RequestError::Exception("IllegalArgumentException"))
}

fn parse_address(text: &str) -> Result<String, RequestError> {
    // Only literals can pass is_numeric, so this never does a DNS lookup.
    text.parse::<std::net::IpAddr>()
        .map(|ip| ip.to_string())
        .map_err(|_| RequestError::Exception("UnknownHostException"))
}

/// `UidLookupServer.lookup` up to (not including) `getConnectionOwnerUid`.
/// `line` is the raw request line without the newline (`None` on EOF).
pub fn parse_request(line: Option<&str>, sdk_int: i32) -> Result<LookupRequest, RequestError> {
    let Some(line) = line else {
        return Err(RequestError::EmptyRequest);
    };
    if sdk_int < MIN_SDK_FOR_LOOKUP {
        return Err(RequestError::NeedsAndroid10);
    }
    // Java: line.trim().split(" ") -- a literal single space separator, so
    // repeated spaces produce empty fields.
    let trimmed = line.trim();
    let f: Vec<&str> = trimmed.split(' ').collect();
    if f.len() != 5 {
        return Err(RequestError::BadRequest);
    }
    let proto = match f[0] {
        "tcp" => IPPROTO_TCP,
        "udp" => IPPROTO_UDP,
        _ => return Err(RequestError::BadProtocol),
    };
    if !is_numeric(f[1]) || !is_numeric(f[3]) {
        return Err(RequestError::BadAddress);
    }
    // Java evaluates the constructor arguments left to right: local address,
    // local port, remote address, remote port.
    let local_ip = parse_address(f[1])?;
    let local_port = parse_port(f[2])?;
    let remote_ip = parse_address(f[3])?;
    let remote_port = parse_port(f[4])?;
    Ok(LookupRequest {
        proto,
        local_ip,
        local_port,
        remote_ip,
        remote_port,
    })
}

/// Formats one reply line (without the trailing `\n` the Java server adds
/// when writing).
pub fn reply_line(line: Option<&str>, sdk_int: i32, peer_is_owner: bool, owner_uid: i64) -> String {
    if !peer_is_owner {
        return "err forbidden".to_string();
    }
    match parse_request(line, sdk_int) {
        Ok(_req) => owner_uid.to_string(),
        Err(e) => format!("err {}", e.message()),
    }
}

/// `handle` for a request whose connection comes from a peer with
/// `peer_uid`; `lookup` stands for `ConnectivityManager.getConnectionOwnerUid`
/// and returns `Err(<Java exception simple name>)` on failure.
pub fn handle_request(
    line: Option<&str>,
    sdk_int: i32,
    peer_uid: i32,
    my_uid: i32,
    lookup: impl FnOnce(&LookupRequest) -> Result<i64, &'static str>,
) -> String {
    handle_request_with(line, sdk_int, peer_uid, my_uid, |req| {
        lookup(req).map_err(str::to_string)
    })
}

/// [`handle_request`] with an owned error text (the Android JNI handler
/// obtains the Java exception simple name from `getConnectionOwnerUid` at
/// runtime).
pub fn handle_request_with(
    line: Option<&str>,
    sdk_int: i32,
    peer_uid: i32,
    my_uid: i32,
    lookup: impl FnOnce(&LookupRequest) -> Result<i64, String>,
) -> String {
    if peer_uid != my_uid {
        return "err forbidden".to_string();
    }
    match parse_request(line, sdk_int) {
        Err(e) => format!("err {}", e.message()),
        Ok(req) => match lookup(&req) {
            Ok(uid) => uid.to_string(),
            Err(name) => format!("err {name}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_name_and_numeric_check() {
        assert_eq!(socket_name(4321, 987654321), "mv-uid-4321-987654321");
        assert!(is_numeric("192.168.1.10"));
        assert!(is_numeric("2001:db8::1"));
        assert!(is_numeric("::ffff:1.2.3.4"));
        assert!(is_numeric("abcDEF0123::")); // hex digits only (Java quirk)
        assert!(!is_numeric(""));
        assert!(!is_numeric("1.2.3.4%wlan0"));
        assert!(!is_numeric("example.com"));
        assert!(!is_numeric("1.2.3.4 "));
    }

    #[test]
    fn parse_request_accepts_valid_tcp_and_udp() {
        let req = parse_request(Some("tcp 10.0.0.2 40000 1.1.1.1 443\n"), 29).unwrap();
        assert_eq!(
            req,
            LookupRequest {
                proto: IPPROTO_TCP,
                local_ip: "10.0.0.2".into(),
                local_port: 40000,
                remote_ip: "1.1.1.1".into(),
                remote_port: 443,
            }
        );
        let req = parse_request(Some("  udp 2001:db8::1 53 ::1 5353  "), 34).unwrap();
        assert_eq!(
            req,
            LookupRequest {
                proto: IPPROTO_UDP,
                local_ip: "2001:db8::1".into(),
                local_port: 53,
                remote_ip: "::1".into(),
                remote_port: 5353,
            }
        );
        // Brackets and zone ids are not numeric characters.
        assert_eq!(
            parse_request(Some("udp [2001:db8::1] 53 ::1 5353"), 34),
            Err(RequestError::BadAddress)
        );
    }

    #[test]
    fn parse_request_error_order_and_wording() {
        assert_eq!(parse_request(None, 34), Err(RequestError::EmptyRequest));
        assert_eq!(parse_request(Some(""), 34), Err(RequestError::BadRequest));
        assert_eq!(
            parse_request(Some("tcp 10.0.0.2 1 1.1.1.1 443"), 28),
            Err(RequestError::NeedsAndroid10)
        );
        assert_eq!(
            parse_request(Some("   "), 34),
            Err(RequestError::BadRequest)
        );
        assert_eq!(
            parse_request(Some("tcp 10.0.0.2 40000 1.1.1.1"), 34),
            Err(RequestError::BadRequest)
        );
        // Double spaces split into empty fields -> 5 fields? "tcp","10.0.0.2","40000","1.1.1.1","443" only with single spaces.
        assert_eq!(
            parse_request(Some("tcp  10.0.0.2 40000 1.1.1.1 443"), 34),
            Err(RequestError::BadRequest)
        );
        assert_eq!(
            parse_request(Some("icmp 10.0.0.2 1 1.1.1.1 443"), 34),
            Err(RequestError::BadProtocol)
        );
        assert_eq!(
            parse_request(Some("TCP 10.0.0.2 1 1.1.1.1 443"), 34),
            Err(RequestError::BadProtocol)
        );
        assert_eq!(
            parse_request(Some("tcp example.com 1 1.1.1.1 443"), 34),
            Err(RequestError::BadAddress)
        );
        assert!(parse_request(Some("tcp 10.0.0.2 1 1.1.1.1 443"), 34).is_ok());
        // Numeric but not an IP literal.
        assert_eq!(
            parse_request(Some("tcp 1.2.3.999 1 1.1.1.1 443"), 34),
            Err(RequestError::Exception("UnknownHostException"))
        );
        assert_eq!(
            parse_request(Some("tcp 10.0.0.2 x 1.1.1.1 443"), 34),
            Err(RequestError::Exception("NumberFormatException"))
        );
        assert_eq!(
            parse_request(Some("tcp 10.0.0.2 70000 1.1.1.1 443"), 34),
            Err(RequestError::Exception("IllegalArgumentException"))
        );
        assert_eq!(
            parse_request(Some("tcp 10.0.0.2 443 1.1.1.1 -1"), 34),
            Err(RequestError::Exception("IllegalArgumentException"))
        );
        // Address errors come before port errors (left-to-right argument evaluation).
        assert_eq!(
            parse_request(Some("tcp 1.2.3.999 70000 1.1.1.1 443"), 34),
            Err(RequestError::Exception("UnknownHostException"))
        );
    }

    #[test]
    fn reply_lines_and_handle_request() {
        assert_eq!(reply_line(None, 34, false, 1000), "err forbidden");
        assert_eq!(reply_line(None, 34, true, 1000), "err empty request");
        assert_eq!(
            reply_line(Some("tcp 10.0.0.2 1 1.1.1.1 443"), 28, true, 1),
            "err needs Android 10"
        );
        assert_eq!(
            reply_line(Some("tcp 10.0.0.2 1 1.1.1.1 443"), 34, true, 10042),
            "10042"
        );

        // Peer UID check happens before the request is even parsed.
        let mut called = false;
        let reply = handle_request(Some("bad"), 34, 10001, 10000, |_| {
            called = true;
            Ok(5)
        });
        assert_eq!(reply, "err forbidden");
        assert!(!called);

        let reply = handle_request(
            Some("tcp 10.0.0.2 40000 1.1.1.1 443"),
            34,
            10000,
            10000,
            |req| {
                assert_eq!(req.proto, IPPROTO_TCP);
                assert_eq!(req.remote_port, 443);
                Ok(10123)
            },
        );
        assert_eq!(reply, "10123");

        let reply = handle_request(Some("udp 10.0.0.2 40000 1.1.1.1 53"), 34, 7, 7, |_| {
            Err("SecurityException")
        });
        assert_eq!(reply, "err SecurityException");

        let reply = handle_request(Some("tcp 10.0.0.2 40000 1.1.1.1 443"), 34, 7, 7, |_| Ok(-1));
        assert_eq!(reply, "-1");

        // Owned error text variant.
        let reply = handle_request_with(Some("udp 10.0.0.2 40000 1.1.1.1 53"), 34, 7, 7, |_| {
            Err("SecurityException".to_string())
        });
        assert_eq!(reply, "err SecurityException");
        let reply = handle_request_with(Some("bad"), 34, 1, 2, |_| Ok(1));
        assert_eq!(reply, "err forbidden");
    }
}
