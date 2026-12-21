//! Port of `AdbCert.java`: minimal self-signed X.509 v3 certificate
//! (RSA, SHA256withRSA) written as DER by hand.
//!
//! adbd's TLS pairing / connect only needs the client to present a
//! certificate for the RSA key it paired with; the platform has no public API
//! to build one and a bundled BouncyCastle clashes with the stripped copy in
//! the boot classpath, so the ASN.1 structures are encoded here exactly like
//! the Java class:
//!
//! ```text
//! Certificate  ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
//! tbsCertificate ::= SEQUENCE {
//!     [0] EXPLICIT INTEGER 2 (v3),
//!     serialNumber INTEGER (16 random bytes, positive, odd),
//!     signature AlgorithmIdentifier (sha256WithRSAEncryption + NULL),
//!     issuer Name (CN=<commonName> UTF8String),
//!     validity SEQUENCE { UTCTime | GeneralizedTime, ... },
//!     subject Name (same as issuer),
//!     subjectPublicKeyInfo (the key's X.509 DER)
//! }
//! ```
//!
//! Dates before 2050-01-01 are UTCTime (`yyMMddHHmmssZ`), from 2050 on
//! GeneralizedTime (`yyyyMMddHHmmssZ`), both UTC. Signing uses the pure-Rust
//! `rsa` crate (RSASSA-PKCS1-v1_5 with SHA-256); the DER builder itself takes
//! any signer closure and is tested with a fake one plus an RSA end-to-end
//! test that parses the output and verifies the signature.

use base64::Engine as _;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::EncodePublicKey;
use rsa::PrivateKey;

/// `2050-01-01T00:00:00Z` in milliseconds since the epoch: UTCTime ends at 2049.
pub const GENERALIZED_TIME_FROM_MS: i64 = 2_524_608_000_000;

// ------------------------------------------------------------------ DER primitives

/// `AdbCert.tlv`: tag byte, definite length (short form, `0x81`, `0x82`, or
/// `0x83` for 3-byte lengths — the Java code never emits more than 3 length
/// bytes), content.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 5);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else if len < 0x10000 {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

/// `AdbCert.oid`: object identifier from its components. The first two
/// components are packed into one byte (`a*40 + b`); every following
/// component is base-128 little-endian with the continuation bit on all but
/// the last byte, using Java's `int` shift loop.
pub fn oid(components: &[i32]) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    if components.len() >= 2 {
        body.push((components[0] * 40 + components[1]) as u8);
    }
    for &v in components.iter().skip(2) {
        let mut n = 1;
        let mut t = v >> 7;
        while t > 0 {
            n += 1;
            t >>= 7;
        }
        for k in (0..n).rev() {
            let part = (v >> (7 * k)) & 0x7f;
            body.push(if k > 0 {
                (part | 0x80) as u8
            } else {
                part as u8
            });
        }
    }
    tlv(0x06, &body)
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(total);
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

/// `AdbCert.seq`.
pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &cat(parts))
}

/// `AdbCert.set`.
pub fn set(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x31, &cat(parts))
}

// ------------------------------------------------------------------ time

/// Civil UTC date-time from Unix epoch milliseconds (floor division, so
/// negative timestamps before 1970 work like `java.util.Date`).
pub fn epoch_ms_to_utc(ms: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = ms.div_euclid(86_400_000);
    let rem = ms.rem_euclid(86_400_000);
    let secs = rem / 1000;
    let (y, m, d) = civil_from_days(days);
    (
        y,
        m,
        d,
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        (secs % 60) as u32,
    )
}

/// Howard Hinnant's `civil_from_days`.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

/// `AdbCert.time`: UTCTime (`0x17`, `yyMMddHHmmssZ`) before 2050-01-01 and
/// GeneralizedTime (`0x18`, `yyyyMMddHHmmssZ`) from there on, UTC.
pub fn der_time(ms: i64) -> Vec<u8> {
    let (y, mo, d, h, mi, s) = epoch_ms_to_utc(ms);
    if ms >= GENERALIZED_TIME_FROM_MS {
        let text = format!("{y:04}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z");
        tlv(0x18, text.as_bytes())
    } else {
        let text = format!("{:02}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z", y.rem_euclid(100));
        tlv(0x17, text.as_bytes())
    }
}

// ------------------------------------------------------------------ certificate

/// The shared `sha256WithRSAEncryption` AlgorithmIdentifier
/// (`1.2.840.113549.1.1.11` + NULL parameters).
fn sig_alg() -> Vec<u8> {
    seq(&[&oid(&[1, 2, 840, 113_549, 1, 1, 11]), &[0x05, 0x00]])
}

/// `AdbCert.selfSigned` name: `CN=<commonName>` as UTF8String.
fn name(common_name: &str) -> Vec<u8> {
    seq(&[&set(&[&seq(&[
        &oid(&[2, 5, 4, 3]),
        &tlv(0x0c, common_name.as_bytes()),
    ])])])
}

/// `AdbCert.selfSigned` serial number: 16 random bytes, positive and odd
/// (`serial[0] = (serial[0] & 0x7f) | 0x01`), already a minimal DER INTEGER
/// content.
pub fn new_serial() -> [u8; 16] {
    let mut serial = [0u8; 16];
    let _ = getrandom::fill(&mut serial);
    serial[0] = (serial[0] & 0x7f) | 0x01;
    serial
}

/// The TBSCertificate bytes that are signed.
pub fn build_tbs(
    common_name: &str,
    serial: &[u8; 16],
    spki_der: &[u8],
    not_before_ms: i64,
    not_after_ms: i64,
) -> Vec<u8> {
    let alg = sig_alg();
    let nm = name(common_name);
    let validity = seq(&[&der_time(not_before_ms), &der_time(not_after_ms)]);
    let version = tlv(0xa0, &tlv(0x02, &[0x02])); // [0] EXPLICIT v3 (2)
    let serial_tlv = tlv(0x02, serial);
    seq(&[&version, &serial_tlv, &alg, &nm, &validity, &nm, spki_der])
}

/// Signer callback for [`build_self_signed`]: receives the TBSCertificate
/// DER bytes and returns the raw signature bytes.
pub type CertSigner<'a> = &'a mut dyn FnMut(&[u8]) -> Result<Vec<u8>, String>;

/// `AdbCert.selfSigned` DER structure with an injected signer: `sign(tbs)`
/// returns the raw RSA signature bytes (without the BIT STRING wrapper).
pub fn build_self_signed(
    sign: CertSigner<'_>,
    common_name: &str,
    serial: &[u8; 16],
    spki_der: &[u8],
    not_before_ms: i64,
    not_after_ms: i64,
) -> Result<Vec<u8>, String> {
    let tbs = build_tbs(common_name, serial, spki_der, not_before_ms, not_after_ms);
    let signature = sign(&tbs)?;
    let mut bits = Vec::with_capacity(signature.len() + 1);
    bits.push(0x00); // BIT STRING: 0 unused bits
    bits.extend_from_slice(&signature);
    let alg = sig_alg();
    Ok(seq(&[&tbs, &alg, &tlv(0x03, &bits)]))
}

/// SubjectPublicKeyInfo DER of an RSA public key.
pub fn spki_der(key: &PrivateKey) -> Result<Vec<u8>, String> {
    key.to_public_key()
        .to_public_key_der()
        .map(|doc| doc.as_bytes().to_vec())
        .map_err(|e| e.to_string())
}

/// `AdbCert.selfSigned(KeyPair kp, String commonName, long notBeforeMs, long notAfterMs)`:
/// SHA256withRSA self-signed X.509 v3 certificate, DER. `serial` plays the
/// random serial `SecureRandom` fills in (see [`new_serial`]).
pub fn self_signed(
    key: &PrivateKey,
    common_name: &str,
    serial: &[u8; 16],
    not_before_ms: i64,
    not_after_ms: i64,
) -> Result<Vec<u8>, String> {
    let spki = spki_der(key)?;
    build_self_signed(
        &mut |tbs| {
            key.pkcs1v15_sign::<rsa::sha2::Sha256>(tbs)
                .map_err(|e| e.to_string())
        },
        common_name,
        serial,
        &spki,
        not_before_ms,
        not_after_ms,
    )
}

/// Convenience: [`self_signed`] with a fresh random [`new_serial`] (the exact
/// behaviour of the Java method, which generates the serial itself).
pub fn self_signed_random_serial(
    key: &PrivateKey,
    common_name: &str,
    not_before_ms: i64,
    not_after_ms: i64,
) -> Result<Vec<u8>, String> {
    self_signed(key, common_name, &new_serial(), not_before_ms, not_after_ms)
}

/// Decodes a PKCS#1 DER RSA private key (helper for the Android glue that
/// keeps the pairing key as DER) using the same crate that signs.
pub fn private_key_from_pkcs1_der(der: &[u8]) -> Result<PrivateKey, String> {
    PrivateKey::from_pkcs1_der(der).map_err(|e| e.to_string())
}

/// Decodes a base64 PKCS#1 DER RSA private key.
pub fn private_key_from_pkcs1_base64(b64: &str) -> Result<PrivateKey, String> {
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|e| e.to_string())?;
    private_key_from_pkcs1_der(&der)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs8::DecodePublicKey;
    use std::cell::RefCell;

    /// 1024-bit RSA test key, PKCS#1 DER base64 (generated once for tests).
    const TEST_KEY_B64: &str = "MIICXgIBAAKBgQC+mLWGu4ziMUfQPOcwnH5gVf4VHdEQFBKrEX2TdqqXulQ1TctIR8cOgboSrVJuVbhWsylmqAvOh+/KBjKXW4WbagiSOfUk8gp75d/yKvJaFiN1vMgfQhaa6miSI2WXngeLWfXhw3Uk8Vsv0bwD4+AihninpE3UwQTJK14ItN2ARQIDAQABAoGBAJSRGqacWTQTr+O9JYT553SWc0johgcfbnHUX2tsC4vb3TnzmuqLsLk5G97lJaUFwnwqibIQeauSwLJcZGEhISHsbHCXYOQ/TCkIme5Z4fsAhqae9zX8ruDjckMYVUkTMoTMTlGFjakaxf2rDZftuJ7J2UKZpme+mN106Dy9z0RhAkEA4k6opIYAIn1fu6/vhbhZrlj9ymQNwzQIQly5wv6Wzkgov6D+HfZ/1QMTZJosGY8BHJo8Ic8oyTaN0e3fQCrqnQJBANeak7Ttby/V3y3TbXimWHNeXrjbhZoaEx5LzmGStZSC9ugmmyygl8njdPHk4tfzJZnBkqsLvduwfBiPFpF1B8kCQCzc6xGyftRXhmLuvc0EfsLRYX591zybVAfT2f+N+Ndr9qgGglnuQ+k2cuG+rn9imhXRfZo2Nx+scPDs9xUBbQECQQCfhBZUfncNBUeiOBN+eFRoxyF906z9Xt1WRO/k8Q63Wk4jZKzaT9b93/PeJGJRM+xV3goN0xodOG4YHYWtCNFBAkEAzNqYU8qvKu/gF9wim6i0xClqNHiq/0rzWT1liCcpAEvDBueuhmd7E8DOIgXq1hH3TcB3GcM37HjCGhl1lMYXPQ==";

    fn test_key() -> PrivateKey {
        private_key_from_pkcs1_base64(TEST_KEY_B64).unwrap()
    }

    /// Minimal DER reader for tests: returns `(tag, content, rest_after_tlv)`.
    fn read_tlv(data: &[u8]) -> (u8, &[u8], &[u8]) {
        assert!(data.len() >= 2, "short DER");
        let tag = data[0];
        let first = data[1];
        let (len, header) = if first < 0x80 {
            (first as usize, 2)
        } else if first == 0x81 {
            (data[2] as usize, 3)
        } else if first == 0x82 {
            (((data[2] as usize) << 8) | data[3] as usize, 4)
        } else if first == 0x83 {
            (
                ((data[2] as usize) << 16) | ((data[3] as usize) << 8) | data[4] as usize,
                5,
            )
        } else {
            panic!("unsupported length form {first:#x}");
        };
        assert!(data.len() >= header + len, "truncated DER content");
        (tag, &data[header..header + len], &data[header + len..])
    }

    fn children(mut data: &[u8]) -> Vec<(u8, &[u8])> {
        let mut out = Vec::new();
        while !data.is_empty() {
            let (tag, content, rest) = read_tlv(data);
            out.push((tag, content));
            data = rest;
        }
        out
    }

    #[test]
    fn der_tlv_length_forms_and_oids() {
        assert_eq!(tlv(0x02, &[1, 2, 3]), vec![0x02, 0x03, 1, 2, 3]);
        assert_eq!(tlv(0x04, &[]), vec![0x04, 0x00]);
        // 0x80 -> 0x81 0x80
        let v = tlv(0x04, &[0u8; 0x80]);
        assert_eq!(&v[..3], &[0x04, 0x81, 0x80]);
        assert_eq!(v.len(), 3 + 0x80);
        // 0x100 -> 0x82 0x01 0x00
        let v = tlv(0x04, &[0u8; 0x100]);
        assert_eq!(&v[..4], &[0x04, 0x82, 0x01, 0x00]);
        assert_eq!(v.len(), 4 + 0x100);
        // 0x10000 -> 0x83 0x01 0x00 0x00
        let v = tlv(0x04, &[0u8; 0x10000]);
        assert_eq!(&v[..5], &[0x04, 0x83, 0x01, 0x00, 0x00]);
        assert_eq!(v.len(), 5 + 0x10000);

        // OIDs used by AdbCert, exact DER bytes.
        assert_eq!(
            oid(&[1, 2, 840, 113_549, 1, 1, 11]),
            vec![0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]
        );
        assert_eq!(oid(&[2, 5, 4, 3]), vec![0x06, 0x03, 0x55, 0x04, 0x03]);
        // Multi-byte arc: 1.2.3.128 -> 2a 03 81 00.
        assert_eq!(
            oid(&[1, 2, 3, 128]),
            vec![0x06, 0x04, 0x2a, 0x03, 0x81, 0x00]
        );
        assert_eq!(seq(&[&[1, 2], &[3]]), vec![0x30, 0x03, 1, 2, 3]);
        assert_eq!(set(&[&[1], &[2, 3]]), vec![0x31, 0x03, 1, 2, 3]);
    }

    #[test]
    fn epoch_and_time_encoding() {
        assert_eq!(epoch_ms_to_utc(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(epoch_ms_to_utc(946_684_800_000), (2000, 1, 1, 0, 0, 0));
        // Leap day 2000-02-29T12:34:56Z.
        assert_eq!(epoch_ms_to_utc(951_827_696_000), (2000, 2, 29, 12, 34, 56));
        assert_eq!(epoch_ms_to_utc(2_147_483_648_000), (2038, 1, 19, 3, 14, 8));
        assert_eq!(
            epoch_ms_to_utc(GENERALIZED_TIME_FROM_MS),
            (2050, 1, 1, 0, 0, 0)
        );
        // Before 1970 (floor division) / sub-second ms truncated.
        assert_eq!(epoch_ms_to_utc(-1), (1969, 12, 31, 23, 59, 59));
        assert_eq!(epoch_ms_to_utc(-1000), (1969, 12, 31, 23, 59, 59));
        assert_eq!(epoch_ms_to_utc(1_999), (1970, 1, 1, 0, 0, 1));

        let t = der_time(0);
        assert_eq!(t[0], 0x17);
        assert_eq!(&t[2..], b"700101000000Z");
        let t = der_time(946_684_800_000);
        assert_eq!(&t[2..], b"000101000000Z");
        let t = der_time(-1000);
        assert_eq!(&t[2..], b"691231235959Z");
        // 2049-12-31T23:59:59Z is still UTCTime; 2050-01-01T00:00:00Z switches.
        let last_utc = GENERALIZED_TIME_FROM_MS - 1000;
        let t = der_time(last_utc);
        assert_eq!(t[0], 0x17);
        assert_eq!(&t[2..], b"491231235959Z");
        let t = der_time(GENERALIZED_TIME_FROM_MS);
        assert_eq!(t[0], 0x18);
        assert_eq!(&t[2..], b"20500101000000Z");
        // A far-future date keeps 4-digit year formatting.
        let t = der_time(4_102_444_800_000); // 2100-01-01T00:00:00Z
        assert_eq!(t[0], 0x18);
        assert_eq!(&t[2..], b"21000101000000Z");
    }

    #[test]
    fn serial_is_positive_odd_16_bytes() {
        let a = new_serial();
        let b = new_serial();
        assert_eq!(a.len(), 16);
        assert_eq!(a[0] & 0x80, 0, "high bit clear -> positive DER INTEGER");
        assert_eq!(
            a[0] & 0x01,
            1,
            "low bit set -> minimal DER INTEGER (non-zero)"
        );
        assert_ne!(a, b);
    }

    #[test]
    fn der_structure_with_fake_signer() {
        let serial = [0x12u8; 16];
        let spki = tlv(0x30, b"SPKI-BYTES");
        let nb = 1_700_000_000_000i64; // 2023-11-14T22:13:20Z
        let na = 2_524_608_001_000i64; // 2050-01-01T00:00:01Z (GeneralizedTime)
        let seen: RefCell<Vec<u8>> = RefCell::new(Vec::new());
        let der = build_self_signed(
            &mut |tbs| {
                *seen.borrow_mut() = tbs.to_vec();
                Ok(vec![0xde, 0xad, 0xbe, 0xef])
            },
            "CN with / slash",
            &serial,
            &spki,
            nb,
            na,
        )
        .unwrap();

        // Outer Certificate: SEQUENCE of tbs, algorithm, BIT STRING; no trailing bytes.
        let (tag, content, rest) = read_tlv(&der);
        assert_eq!(tag, 0x30);
        assert!(rest.is_empty());
        let cert = children(content);
        assert_eq!(cert.len(), 3);
        let (tbs_tag, tbs_content) = cert[0];
        assert_eq!(tbs_tag, 0x30);
        // The signer receives the complete TBSCertificate TLV (tag + length + content).
        let tbs_full = build_tbs("CN with / slash", &serial, &spki, nb, na);
        assert_eq!(
            &seen.borrow()[..],
            &tbs_full[..],
            "signer receives the exact TBS bytes"
        );
        assert_eq!(&tbs_full[..], &tlv(0x30, tbs_content)[..]);

        // AlgorithmIdentifier: sha256WithRSAEncryption + NULL.
        assert_eq!(cert[1].0, 0x30);
        let alg = children(cert[1].1);
        assert_eq!(alg.len(), 2);
        assert_eq!(alg[0].0, 0x06);
        assert_eq!(alg[1].0, 0x05);
        assert_eq!(alg[1].1, &[] as &[u8]);
        // Signature BIT STRING: 0 unused bits + raw signature.
        assert_eq!(cert[2].0, 0x03);
        assert_eq!(cert[2].1, &[0x00, 0xde, 0xad, 0xbe, 0xef]);

        // TBS fields.
        let tbs = children(tbs_content);
        assert_eq!(tbs.len(), 7);
        // [0] EXPLICIT version v3 (INTEGER 2).
        assert_eq!(tbs[0].0, 0xa0);
        assert_eq!(children(tbs[0].1), vec![(0x02u8, &[0x02u8][..])]);
        // serial
        assert_eq!(tbs[1].0, 0x02);
        assert_eq!(tbs[1].1, &serial);
        // signature algorithm equals outer
        assert_eq!(tbs[2].0, 0x30);
        assert_eq!(tbs[2].1, cert[1].1);
        // issuer == subject; CN is a UTF8String inside SEQUENCE/SET/SEQUENCE.
        assert_eq!(tbs[3], tbs[5]);
        let issuer = children(tbs[3].1);
        assert_eq!(issuer.len(), 1);
        assert_eq!(issuer[0].0, 0x31);
        let rdn = children(issuer[0].1);
        assert_eq!(rdn.len(), 1);
        assert_eq!(rdn[0].0, 0x30);
        let atv = children(rdn[0].1);
        assert_eq!(atv.len(), 2);
        assert_eq!(atv[0].0, 0x06);
        assert_eq!(atv[0].1, &[0x55, 0x04, 0x03]);
        assert_eq!(atv[1].0, 0x0c);
        assert_eq!(atv[1].1, "CN with / slash".as_bytes());
        // validity: UTCTime for 2023, GeneralizedTime for 2050.
        assert_eq!(tbs[4].0, 0x30);
        let validity = children(tbs[4].1);
        assert_eq!(validity.len(), 2);
        assert_eq!(validity[0].0, 0x17);
        assert_eq!(validity[0].1, b"231114221320Z");
        assert_eq!(validity[1].0, 0x18);
        assert_eq!(validity[1].1, b"20500101000001Z");
        // SPKI is the key's X.509 DER verbatim (a SEQUENCE whose content is the
        // SPKI body).
        assert_eq!(tbs[6].0, 0x30);
        let (_, spki_content, _) = read_tlv(&spki);
        assert_eq!(tbs[6].1, spki_content);
        assert_eq!(spki_content, b"SPKI-BYTES");

        // Signer errors propagate.
        let err = build_self_signed(&mut |_| Err("no key".into()), "cn", &serial, &spki, 0, 1);
        assert_eq!(err, Err("no key".to_string()));
    }

    #[test]
    fn rsa_self_signed_certificate_verifies() {
        let key = test_key();
        let serial = [0x42u8; 16];
        let nb = 1_700_000_000_000i64;
        let na = 1_800_000_000_000i64;
        let der = self_signed(&key, "com.huskydg.magicv2ray adb", &serial, nb, na).unwrap();

        let (tag, content, rest) = read_tlv(&der);
        assert_eq!(tag, 0x30);
        assert!(rest.is_empty());
        let cert = children(content);
        assert_eq!(cert.len(), 3);
        assert_eq!(cert[0].0, 0x30);
        assert_eq!(cert[1].0, 0x30);
        assert_eq!(cert[2].0, 0x03);
        let sig_bits = cert[2].1;
        assert_eq!(sig_bits[0], 0);
        let signature = &sig_bits[1..];
        assert_eq!(signature.len(), 128, "1024-bit RSA signature");

        // The public key IS the key pair's public key. The signed bytes are the
        // complete TBSCertificate TLV (SEQUENCE tag + length + content).
        let tbs_full = tlv(0x30, cert[0].1);
        let public = key.to_public_key();
        public
            .pkcs1v15_verify::<rsa::sha2::Sha256>(&tbs_full, signature)
            .expect("signature verifies over the TBS bytes");
        // Tampered TBS fails; tampered signature fails.
        let mut tampered = tbs_full.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x01;
        assert!(public
            .pkcs1v15_verify::<rsa::sha2::Sha256>(&tampered, signature)
            .is_err());
        let mut bad_sig = signature.to_vec();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0x01;
        assert!(public
            .pkcs1v15_verify::<rsa::sha2::Sha256>(&tbs_full, &bad_sig)
            .is_err());

        // SPKI embedded in TBS equals the public key's SPKI DER and parses back.
        let tbs = children(cert[0].1);
        let expected_spki = spki_der(&key).unwrap();
        let (expected_spki_tag, expected_spki_content, _) = read_tlv(&expected_spki);
        assert_eq!(tbs[6].0, expected_spki_tag);
        assert_eq!(tbs[6].1, expected_spki_content);
        // The embedded SPKI is a valid SubjectPublicKeyInfo for the same key.
        let spki_full = tlv(tbs[6].0, tbs[6].1);
        assert_eq!(spki_full, expected_spki);
        let parsed = rsa::PublicKey::from_public_key_der(&spki_full).unwrap();
        assert_eq!(parsed, public);

        // PKCS#1 v1.5 is deterministic: the same TBS + key yields the same cert.
        let der2 = self_signed(&key, "com.huskydg.magicv2ray adb", &serial, nb, na).unwrap();
        assert_eq!(der, der2);
        // A different common name changes the certificate.
        let der3 = self_signed(&key, "other", &serial, nb, na).unwrap();
        assert_ne!(der, der3);
        // Random serial helper: same CN/key/dates but a fresh serial.
        let a = self_signed_random_serial(&key, "adb", nb, na).unwrap();
        let b = self_signed_random_serial(&key, "adb", nb, na).unwrap();
        assert_ne!(a, b);
        let ca = children(read_tlv(&a).1);
        let tbs_a = children(ca[0].1);
        assert_eq!(tbs_a[1].1.len(), 16);
        assert_eq!(tbs_a[1].1[0] & 0x81, 0x01);

        // Bad PKCS#1 DER gives an error, not a panic.
        assert!(private_key_from_pkcs1_der(b"not a key").is_err());
        assert!(private_key_from_pkcs1_base64("!!!").is_err());
    }
}
