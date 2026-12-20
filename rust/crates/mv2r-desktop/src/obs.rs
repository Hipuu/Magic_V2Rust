//! Observatory probe (`obs.go`): a tiny gRPC-over-h2c client that parses the
//! protobuf answer of `ObservatoryService.GetOutboundStatus` into
//! `<tag>\t<alive 0|1>\t<delay ms>` lines.

use crate::util::ensure_tls_provider;
use std::time::{Duration, Instant};
use tokio::time::Instant as TokioInstant;

/// `pbWalk` calls `f` for every field of a protobuf message (varint and
/// length-delimited fields only; anything else stops the walk like the Go
/// code).
pub fn pb_walk<F: FnMut(u64, u64, &[u8])>(mut b: &[u8], mut f: F) {
    while !b.is_empty() {
        let Some((key, n)) = read_uvarint(b) else {
            return;
        };
        b = &b[n..];
        let Some((v, n)) = read_uvarint(b) else {
            return;
        };
        b = &b[n..];
        let sub: &[u8];
        if key & 7 == 2 {
            let len = v as usize;
            if v > b.len() as u64 {
                return;
            }
            sub = &b[..len];
            b = &b[len..];
        } else if key & 7 != 0 {
            return;
        } else {
            sub = &[];
        }
        f(key >> 3, v, sub);
    }
}

fn read_uvarint(b: &[u8]) -> Option<(u64, usize)> {
    if b.is_empty() {
        return None;
    }
    let mut x: u64 = 0;
    let mut s: u32 = 0;
    for (i, &byte) in b.iter().enumerate() {
        if i == 9 {
            if byte > 1 {
                return None;
            }
            return Some((x | ((byte as u64) << s), i + 1));
        }
        x |= ((byte & 0x7f) as u64) << s;
        if byte < 0x80 {
            return Some((x, i + 1));
        }
        s += 7;
    }
    None
}

/// Parse a gRPC-framed observatory reply (5-byte gRPC header + protobuf).
pub fn parse_observatory_body(b: &[u8]) -> Result<String, String> {
    if b.len() < 5 {
        return Err("no observatory answer".to_string());
    }
    let mut out = String::new();
    pb_walk(&b[5..], |f, _v, result| {
        if f != 1 {
            return;
        }
        pb_walk(result, |f2, _v2, st| {
            if f2 != 1 {
                return;
            }
            let mut alive: u64 = 0;
            let mut delay: u64 = 0;
            let mut tag = String::new();
            pb_walk(st, |f3, v, s| match f3 {
                1 => alive = v,
                2 => delay = v,
                4 => tag = String::from_utf8_lossy(s).into_owned(),
                _ => {}
            });
            out.push_str(&format!("{tag}\t{alive}\t{delay}\n"));
        });
    });
    Ok(out)
}

const OBS_PATH: &str = "/xray.core.app.observatory.command.ObservatoryService/GetOutboundStatus";

async fn observatory_until(addr: &str, deadline: Option<TokioInstant>) -> Result<String, String> {
    ensure_tls_provider();
    let client = reqwest::Client::builder()
        .http2_prior_knowledge()
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;
    let url = format!("http://{addr}{OBS_PATH}");
    let fut = async {
        let res = client
            .post(&url)
            .header("Content-Type", "application/grpc")
            .header("TE", "trailers")
            .body(vec![0u8; 5])
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let mut res = res;
        let limit = 1usize << 20;
        let mut b: Vec<u8> = Vec::new();
        while b.len() < limit {
            match res.chunk().await {
                Ok(Some(chunk)) => {
                    let take = chunk.len().min(limit - b.len());
                    b.extend_from_slice(&chunk[..take]);
                }
                Ok(None) => break,
                Err(_) => return Err("no observatory answer".to_string()),
            }
        }
        parse_observatory_body(&b)
    };
    match deadline {
        Some(d) => match tokio::time::timeout_at(d, fut).await {
            Ok(r) => r,
            Err(_) => Err("context deadline exceeded".to_string()),
        },
        None => fut.await,
    }
}

/// `observatory`: asks a probe engine for `GetOutboundStatus` and returns
/// `<tag>\t<alive 0|1>\t<delay ms>` lines, like the Android obsprobe applet.
pub async fn observatory(addr: &str) -> Result<String, String> {
    observatory_until(addr, None).await
}

/// `waitObservatory`: polls until the outbound "proxy" has a result or the
/// time is up, returning the last successful answer (or "").
pub async fn wait_observatory(addr: &str, wait: Duration) -> String {
    let deadline = TokioInstant::now() + wait;
    let wall_deadline = Instant::now() + wait;
    let mut out = String::new();
    while Instant::now() < wall_deadline {
        if let Ok(o) = observatory_until(addr, Some(deadline)).await {
            out = o;
            if out.starts_with("proxy\t") || out.contains("\nproxy\t") {
                return out;
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if v == 0 {
                break;
            }
        }
    }

    fn key(field: u64, wire: u64, out: &mut Vec<u8>) {
        varint((field << 3) | wire, out);
    }

    fn bytes_field(field: u64, data: &[u8], out: &mut Vec<u8>) {
        key(field, 2, out);
        varint(data.len() as u64, out);
        out.extend_from_slice(data);
    }

    fn varint_field(field: u64, value: u64, out: &mut Vec<u8>) {
        key(field, 0, out);
        varint(value, out);
    }

    fn status(tag: &str, alive: u64, delay: u64) -> Vec<u8> {
        let mut st = Vec::new();
        varint_field(1, alive, &mut st);
        varint_field(2, delay, &mut st);
        bytes_field(4, tag.as_bytes(), &mut st);
        st
    }

    fn grpc_body(statuses: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0u8; 5];
        for st in statuses {
            let mut inner = Vec::new();
            // outer field 1 { inner field 1 = status }
            let mut wrapper = Vec::new();
            bytes_field(1, st, &mut wrapper);
            bytes_field(1, &wrapper, &mut inner);
            out.extend_from_slice(&inner);
        }
        out
    }

    #[test]
    fn pb_walk_handles_varint_and_length_delimited_fields() {
        let mut b = Vec::new();
        varint_field(3, 150, &mut b);
        bytes_field(4, b"hello", &mut b);
        varint_field(1, 0, &mut b);
        let mut seen = Vec::new();
        pb_walk(&b, |f, v, sub| seen.push((f, v, sub.to_vec())));
        assert_eq!(
            seen,
            vec![(3, 150, vec![]), (4, 5, b"hello".to_vec()), (1, 0, vec![]),]
        );
    }

    #[test]
    fn pb_walk_stops_on_truncated_or_fixed_width_fields() {
        let mut seen = Vec::new();
        // length extends past buffer
        pb_walk(&[0x0a, 0x05, b'a'], |f, v, _| seen.push((f, v)));
        assert!(seen.is_empty());
        // fixed64 (wire type 1) is not varint/length-delimited
        let mut any = false;
        pb_walk(&[0x09, 0, 0, 0, 0, 0, 0, 0, 0], |_, _, _| any = true);
        assert!(!any);
        // missing value after key
        let mut any = false;
        pb_walk(&[0x08], |_, _, _| any = true);
        assert!(!any);
        // continuation bit overflow (10 bytes > max)
        let overflow = [0xffu8; 10];
        let mut any = false;
        pb_walk(&overflow, |_, _, _| any = true);
        assert!(!any);
    }

    #[test]
    fn parse_observatory_body_emits_tsv_lines_in_order() {
        let body = grpc_body(&[status("proxy", 1, 123), status("direct", 0, 0)]);
        assert_eq!(
            parse_observatory_body(&body).unwrap(),
            "proxy\t1\t123\ndirect\t0\t0\n"
        );
    }

    #[test]
    fn parse_observatory_body_ignores_other_fields_and_short_bodies() {
        assert_eq!(
            parse_observatory_body(b"").unwrap_err(),
            "no observatory answer"
        );
        assert_eq!(
            parse_observatory_body(b"\0\0\0\0").unwrap_err(),
            "no observatory answer"
        );
        assert_eq!(parse_observatory_body(b"\0\0\0\0\0").unwrap(), "");
        // unknown outer field 2 and unknown inner field 9 are ignored
        let mut body = vec![0u8; 5];
        bytes_field(2, b"ignored", &mut body);
        let mut inner = Vec::new();
        bytes_field(9, &status("x", 1, 1), &mut inner);
        bytes_field(1, &inner, &mut body);
        assert_eq!(parse_observatory_body(&body).unwrap(), "");
    }
}
