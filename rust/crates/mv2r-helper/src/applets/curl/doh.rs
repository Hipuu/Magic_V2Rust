//! DNS-over-HTTPS resolver (`--doh-url`) and the tiny DNS wire codec it needs.
//!
//! The resolver is installed on the ureq agent, so it covers the initial URL,
//! post-redirect hosts and (for `--socks5`) the local target lookup. IP
//! literals bypass DoH, which keeps the daemon's direct `subupdate` path
//! (which always passes `--doh-url`) usable on loopback addresses without any
//! network lookup.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::NextTimeout;

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;

/// A ureq resolver that answers every non-literal host name with DoH POST
/// queries (A, then AAAA) sent through its own `ureq::Agent`.
#[derive(Debug)]
pub struct DohResolver {
    url: String,
    agent: ureq::Agent,
}

impl DohResolver {
    pub fn new(url: String, agent: ureq::Agent) -> Self {
        Self { url, agent }
    }

    fn query(&self, host: &str, qtype: u16) -> Result<Vec<IpAddr>, ureq::Error> {
        static NEXT_ID: AtomicU16 = AtomicU16::new(0x4d56);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let query = build_query(id, host, qtype).map_err(|_| ureq::Error::HostNotFound)?;
        let request = ureq::http::Request::builder()
            .method("POST")
            .uri(self.url.as_str())
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(query)
            .map_err(ureq::Error::Http)?;
        let mut response = self.agent.run(request)?;
        if response.status() != ureq::http::StatusCode::OK {
            return Err(ureq::Error::HostNotFound);
        }
        let body = response
            .body_mut()
            .with_config()
            .limit(65_535)
            .read_to_vec()?;
        parse_response(&body, id).map_err(|_| ureq::Error::HostNotFound)
    }
}

impl Resolver for DohResolver {
    fn resolve(
        &self,
        uri: &Uri,
        _config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        if !timeout.after.is_not_happening() && *timeout.after == Duration::ZERO {
            return Err(ureq::Error::Timeout(timeout.reason));
        }
        let host = uri.host().ok_or(ureq::Error::HostNotFound)?;
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let port = uri
            .port_u16()
            .or_else(|| match uri.scheme_str() {
                Some("https") => Some(443),
                Some("http") => Some(80),
                Some("socks4") | Some("socks4a") | Some("socks5") | Some("socks5h") => Some(1080),
                _ => None,
            })
            .ok_or(ureq::Error::HostNotFound)?;

        let mut addrs = ResolvedSocketAddrs::from_fn(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        if let Ok(ip) = bare.parse::<IpAddr>() {
            let _ = addrs.try_push(SocketAddr::new(ip, port));
            return Ok(addrs);
        }

        let mut ips = Vec::new();
        if let Ok(v4) = self.query(bare, DNS_TYPE_A) {
            ips.extend(v4);
        }
        if let Ok(v6) = self.query(bare, DNS_TYPE_AAAA) {
            ips.extend(v6);
        }
        ips.sort_by_key(|ip| ip.is_ipv6());
        ips.dedup();
        for ip in ips {
            if addrs.try_push(SocketAddr::new(ip, port)).is_err() {
                break;
            }
        }
        if addrs.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(addrs)
    }
}

impl fmt::Display for DohResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "doh({})", self.url)
    }
}

/// Builds a standard recursive (RD=1) DNS query for `name`/`qtype`.
pub fn build_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("invalid DNS name".into());
    }
    let mut q = Vec::with_capacity(trimmed.len() + 18);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // flags: RD
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    q.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    q.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    q.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid DNS label".into());
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    Ok(q)
}

/// Parses a DNS response, returning every IN A/AAAA address it carries.
/// A non-zero RCODE (NXDOMAIN, SERVFAIL, ...) is reported as an empty set.
pub fn parse_response(resp: &[u8], expect_id: u16) -> Result<Vec<IpAddr>, String> {
    if resp.len() < 12 {
        return Err("short DNS response".into());
    }
    let id = u16::from_be_bytes([resp[0], resp[1]]);
    if id != expect_id {
        return Err("DNS id mismatch".into());
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if flags & 0x8000 == 0 {
        return Err("not a DNS response".into());
    }
    let rcode = flags & 0x000f;
    if rcode != 0 {
        return Ok(Vec::new());
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        pos = skip_name(resp, pos)?;
        if pos + 4 > resp.len() {
            return Err("truncated DNS question".into());
        }
        pos += 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        pos = skip_name(resp, pos)?;
        if pos + 10 > resp.len() {
            return Err("truncated DNS answer".into());
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let class = u16::from_be_bytes([resp[pos + 2], resp[pos + 3]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            return Err("truncated DNS rdata".into());
        }
        if class == 1 {
            if rtype == DNS_TYPE_A && rdlen == 4 {
                out.push(IpAddr::V4(Ipv4Addr::new(
                    resp[pos],
                    resp[pos + 1],
                    resp[pos + 2],
                    resp[pos + 3],
                )));
            } else if rtype == DNS_TYPE_AAAA && rdlen == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&resp[pos..pos + 16]);
                out.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
        }
        pos += rdlen;
    }
    Ok(out)
}

/// Skips a possibly-compressed DNS name, returning the offset after it.
fn skip_name(msg: &[u8], mut pos: usize) -> Result<usize, String> {
    let mut jumps = 0usize;
    loop {
        if pos >= msg.len() {
            return Err("truncated DNS name".into());
        }
        let len = msg[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if len & 0xc0 == 0xc0 {
            if pos + 1 >= msg.len() {
                return Err("truncated DNS pointer".into());
            }
            return Ok(pos + 2);
        }
        if len & 0xc0 != 0 {
            return Err("invalid DNS label type".into());
        }
        pos += 1 + len as usize;
        jumps += 1;
        if jumps > 128 {
            return Err("DNS name too long".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_response(id: u16, ip: [u8; 4]) -> Vec<u8> {
        let query = build_query(id, "example.test", DNS_TYPE_A).unwrap();
        let mut resp = Vec::new();
        resp.extend_from_slice(&query);
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1; // ANCOUNT
        resp.extend_from_slice(&[0xc0, 0x0c]); // name pointer to question
        resp.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&ip);
        resp
    }

    #[test]
    fn query_encoding() {
        let q = build_query(0x1234, "sub.example.test", DNS_TYPE_AAAA).unwrap();
        assert_eq!(&q[..2], &[0x12, 0x34]);
        assert_eq!(&q[2..4], &[0x01, 0x00]);
        assert_eq!(&q[4..6], &[0, 1]);
        assert_eq!(&q[12..16], &[3, b's', b'u', b'b']);
        assert_eq!(*q.last().unwrap(), 1);
        assert_eq!(&q[q.len() - 4..q.len() - 2], &DNS_TYPE_AAAA.to_be_bytes());
        assert!(build_query(1, "", 1).is_err());
        assert!(build_query(1, "a..b", 1).is_err());
    }

    #[test]
    fn response_parsing_a_and_aaaa() {
        let resp = sample_response(7, [127, 0, 0, 1]);
        let ips = parse_response(&resp, 7).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);
        assert!(parse_response(&resp, 8).is_err());

        // Build an AAAA answer for the same question.
        let mut v6 = build_query(9, "example.test", DNS_TYPE_AAAA).unwrap();
        v6[2] = 0x81;
        v6[3] = 0x80;
        v6[7] = 1;
        v6.extend_from_slice(&[0xc0, 0x0c]);
        v6.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
        v6.extend_from_slice(&1u16.to_be_bytes());
        v6.extend_from_slice(&60u32.to_be_bytes());
        v6.extend_from_slice(&16u16.to_be_bytes());
        v6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let ips = parse_response(&v6, 9).unwrap();
        assert_eq!(ips.len(), 1);
        assert!(ips[0].is_ipv6());
    }

    #[test]
    fn nxdomain_is_empty_and_truncated_fails() {
        let mut resp = build_query(3, "nope.test", DNS_TYPE_A).unwrap();
        resp[2] = 0x81;
        resp[3] = 0x83; // NXDOMAIN
        assert!(parse_response(&resp, 3).unwrap().is_empty());
        assert!(parse_response(&resp[..11], 3).is_err());

        // Truncated answer in a NOERROR response is rejected.
        let good = sample_response(4, [1, 2, 3, 4]);
        assert!(parse_response(&good, 4).is_ok());
        assert!(parse_response(&good[..good.len() - 1], 4).is_err());
    }
}
